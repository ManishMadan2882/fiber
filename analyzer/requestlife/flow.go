package requestlife

import (
	"go/token"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// cellWrite is request data written at path in a root. store is set only
// for a definite write, a *ssa.Store or *ssa.MapUpdate, which a later
// definite write kills.
type cellWrite struct {
	store ssa.Instruction
	src   *source
	path  string
}

type cellKey struct {
	root  ssa.Value
	store ssa.Instruction
	path  string
}

type loadAt struct {
	load *ssa.UnOp
	path string
}

// overwrite is a definite write to path in a root, at pos in its block.
type overwrite struct {
	path string
	pos  int
}

// indexAccesses indexes loads and stores by root.
func (tr *tracker) indexAccesses() {
	for _, instr := range tr.instrs {
		switch i := instr.(type) {
		case *ssa.UnOp:
			if i.Op != token.MUL {
				continue
			}
			for _, loc := range tr.locations(i.X) {
				tr.loadsAt[loc.root] = append(tr.loadsAt[loc.root], loadAt{load: i, path: loc.path})
			}
		case *ssa.Store:
			for _, loc := range tr.locations(i.Addr) {
				tr.storesAt[loc.root] = append(tr.storesAt[loc.root], i)
			}
		default:
		}
	}
}

// taintCells records request data written through addr and taints the loads
// and closures that can observe it. store is nil for writes into a container.
func (tr *tracker) taintCells(addr ssa.Value, suffix string, store *ssa.Store, src *source) {
	locs := tr.locations(addr)
	for _, loc := range locs {
		if _, ok := loc.root.(*ssa.Global); ok {
			continue // reported as a leak, not tracked as a cell
		}
		loc.path = joinPath(loc.path, suffix)
		w := cellWrite{src: src, path: loc.path}
		if store != nil && len(locs) == 1 && tr.definite(store, loc) {
			w.store = store
		}
		key := cellKey{root: loc.root, store: w.store, path: w.path}
		if tr.cellSeen[key] {
			continue
		}
		tr.cellSeen[key] = true
		tr.cells[loc.root] = append(tr.cells[loc.root], w)
		for _, at := range tr.loadsAt[loc.root] {
			if !overlaps(at.path, w.path) || !tr.visible(w, at.load, loc.root) {
				continue
			}
			if _, done := tr.val[at.load]; done {
				// Already tainted, but more of its fields may be now.
				tr.followLoad(at.load, src)
			} else {
				tr.taint(at.load, src)
			}
		}
		if loc.root.Referrers() == nil {
			continue
		}
		for _, instr := range *loc.root.Referrers() {
			switch r := instr.(type) {
			case *ssa.MakeClosure:
				if tr.visible(w, r, loc.root) && tr.readsIn(r, loc.root, w) {
					tr.taint(r, src)
				}
			case *ssa.Slice:
				// Variadic arguments are packed this way.
				tr.taint(r, src)
			default:
			}
		}
	}
}

// followLoad propagates a load again once more of its fields hold request data.
func (tr *tracker) followLoad(load *ssa.UnOp, src *source) {
	for _, instr := range *load.Referrers() {
		switch r := instr.(type) {
		case *ssa.Field:
			if tr.selectsRequest(load, r.Type()) && tr.fieldObserved(load, r.Field) {
				tr.taint(r, src)
			}
		case *ssa.Store:
			if r.Val == load && !tr.copyCells(r, load) {
				tr.taintCells(r.Addr, "", r, src)
			}
		default:
		}
	}
}

// copyCells copies the writes recorded for the variable load reads into the
// store's destination, field by field. It reports whether it copied any.
func (tr *tracker) copyCells(store *ssa.Store, load *ssa.UnOp) bool {
	locs := tr.locations(load.X)
	for _, loc := range locs {
		if loc.path == anyPath {
			return false
		}
	}
	copied := false
	for _, loc := range locs {
		for _, w := range tr.cells[loc.root] {
			if !overlaps(w.path, loc.path) || !tr.visible(w, load, loc.root) {
				continue
			}
			suffix := ""
			if strings.HasPrefix(w.path, loc.path) {
				suffix = w.path[len(loc.path):]
			}
			tr.taintCells(store.Addr, suffix, store, w.src)
			copied = true
		}
	}
	return copied
}

// fieldObserved reports whether selecting field from v can read request data.
func (tr *tracker) fieldObserved(v ssa.Value, field int) bool {
	load, ok := v.(*ssa.UnOp)
	if !ok || load.Op != token.MUL {
		return true
	}
	for _, loc := range tr.locations(load.X) {
		if loc.path == anyPath || len(tr.cells[loc.root]) == 0 {
			return true
		}
		path := joinPath(loc.path, strconv.Itoa(field)+"/")
		for _, w := range tr.cells[loc.root] {
			if overlaps(w.path, path) && tr.visible(w, load, loc.root) {
				return true
			}
		}
	}
	return false
}

// definite reports whether write replaces everything at loc: a direct write
// to a local variable, or to a constant index or key of a slice or map, in
// the function creating it. A container that reaches a call or a closure may
// have its elements moved, so writes to them are never definite.
func (tr *tracker) definite(write ssa.Instruction, loc location) bool {
	created := creation(loc.root)
	if created == nil || write.Parent() != created.Parent() || loc.path == anyPath ||
		strings.Contains(loc.path, anyIndex+"/") {
		return false
	}
	return !strings.ContainsAny(loc.path, "[{") || !tr.shared(loc.root)
}

// shared reports whether root, or an address into it, is used other than by
// indexing, loading, storing to it and publishing it in a package-level
// variable.
func (tr *tracker) shared(root ssa.Value) bool {
	if shared, ok := tr.sharedRoots[root]; ok {
		return shared
	}
	tr.sharedRoots[root] = true
	seen := make(map[ssa.Value]bool)
	var uses func(v ssa.Value) bool
	uses = func(v ssa.Value) bool {
		if seen[v] || v.Referrers() == nil {
			return false
		}
		seen[v] = true
		for _, instr := range *v.Referrers() {
			switch r := instr.(type) {
			case *ssa.Index, *ssa.Lookup, *ssa.Range, *ssa.UnOp, *ssa.BinOp, *ssa.DebugRef:
			case *ssa.IndexAddr, *ssa.FieldAddr, *ssa.Slice, *ssa.SliceToArrayPointer, *ssa.ChangeType,
				*ssa.MakeInterface, *ssa.ChangeInterface, *ssa.Phi:
				if derived, ok := instr.(ssa.Value); ok && uses(derived) {
					return true
				}
			case *ssa.MapUpdate:
				if r.Map != v {
					return true
				}
			case *ssa.Store:
				if r.Val == v && slices.ContainsFunc(tr.locations(r.Addr), local) {
					return true
				}
			case *ssa.Call:
				builtin, ok := r.Call.Value.(*ssa.Builtin)
				if !ok || builtin.Name() != "len" && builtin.Name() != "cap" {
					return true
				}
			default:
				return true
			}
		}
		return false
	}
	shared := uses(root)
	tr.sharedRoots[root] = shared
	return shared
}

func local(loc location) bool {
	_, global := loc.root.(*ssa.Global)
	return !global
}

// creation returns the instruction creating root when it is a local variable
// or a slice or map made in place.
func creation(root ssa.Value) ssa.Instruction {
	switch r := root.(type) {
	case *ssa.Alloc:
		return r
	case *ssa.MakeSlice:
		return r
	case *ssa.MakeMap:
		return r
	default:
		return nil
	}
}

// updateLocation returns the entry a map update writes: the map, and its
// constant key as the path.
func (tr *tracker) updateLocation(u *ssa.MapUpdate) (location, bool) {
	key, ok := u.Key.(*ssa.Const)
	if !ok || key.Value == nil {
		return location{}, false
	}
	return location{root: tr.canonical(u.Map), path: "{" + key.Value.ExactString() + "}/"}, true
}

// visible reports whether instr, which reads or captures root, can observe w.
func (tr *tracker) visible(w cellWrite, instr ssa.Instruction, root ssa.Value) bool {
	if w.store == nil {
		return true
	}
	fn := w.store.Parent()
	if mc, ok := instr.(*ssa.MakeClosure); ok && mc.Parent() == fn {
		return tr.captures(w, root, mc)
	}
	if instr.Parent() == fn {
		return tr.reaches(w, root, instr)
	}
	// Decided by the outermost closure the variable's function creates.
	child := instr.Parent()
	for child != nil && child.Parent() != fn {
		child = child.Parent()
	}
	mc := tr.makers[child]
	return mc != nil && tr.captures(w, root, mc)
}

// captures reports whether the closure mc can observe w: at its calls when it
// is called in place, otherwise at its creation or any later point before the
// variable is created again.
func (tr *tracker) captures(w cellWrite, root ssa.Value, mc *ssa.MakeClosure) bool {
	if calls := calledInPlace(mc); calls != nil {
		return slices.ContainsFunc(calls, func(call *ssa.Call) bool { return tr.reaches(w, root, call) })
	}
	return tr.reaches(w, root, mc) || tr.runsAfter(mc, w.store, root)
}

// reaches reports whether w can still be in place when instr runs.
func (tr *tracker) reaches(w cellWrite, root ssa.Value, instr ssa.Instruction) bool {
	b := instr.Block()
	from := 0
	switch {
	case b == w.store.Block() && tr.pos[w.store] < tr.pos[instr]:
		from = tr.pos[w.store] + 1
	case !tr.liveBlocks(w, root)[b]:
		return false
	default:
	}
	return tr.firstKill(root, b, from, w.path) >= tr.pos[instr]
}

// liveBlocks returns the blocks w can be live into.
func (tr *tracker) liveBlocks(w cellWrite, root ssa.Value) map[*ssa.BasicBlock]bool {
	key := cellKey{root: root, store: w.store, path: w.path}
	if live, ok := tr.live[key]; ok {
		return live
	}
	live := make(map[*ssa.BasicBlock]bool)
	tr.live[key] = live
	b := w.store.Block()
	if tr.firstKill(root, b, tr.pos[w.store]+1, w.path) < len(b.Instrs) {
		return live
	}
	forEachSuccessor(b, func(blk *ssa.BasicBlock) bool {
		live[blk] = true
		return tr.firstKill(root, blk, 0, w.path) == len(blk.Instrs)
	})
	return live
}

// runsAfter reports whether to can execute after from without first running
// the instruction that creates the variable root again.
func (tr *tracker) runsAfter(from, to ssa.Instruction, root ssa.Value) bool {
	alloc := creation(root)
	if alloc == nil {
		return true
	}
	b := from.Block()
	stop := len(b.Instrs)
	if alloc.Block() == b && tr.pos[alloc] > tr.pos[from] {
		stop = tr.pos[alloc]
	}
	if to.Block() == b && tr.pos[to] > tr.pos[from] && tr.pos[to] < stop {
		return true
	}
	if stop < len(b.Instrs) {
		return false
	}
	limit, ok := tr.entered(b, alloc)[to.Block()]
	return ok && tr.pos[to] < limit
}

// entered returns the blocks reachable from b before alloc runs again, each
// with the position execution reaches in it.
func (tr *tracker) entered(b *ssa.BasicBlock, alloc ssa.Instruction) map[*ssa.BasicBlock]int {
	key := enteredKey{block: b, alloc: alloc}
	if limits, ok := tr.enteredFrom[key]; ok {
		return limits
	}
	limits := make(map[*ssa.BasicBlock]int)
	forEachSuccessor(b, func(blk *ssa.BasicBlock) bool {
		limits[blk] = len(blk.Instrs)
		if alloc.Block() == blk {
			limits[blk] = tr.pos[alloc]
			return false
		}
		return true
	})
	tr.enteredFrom[key] = limits
	return limits
}

type enteredKey struct {
	block *ssa.BasicBlock
	alloc ssa.Instruction
}

// published reports whether the data store writes into loc is still in place
// when the variable is published at at, or written after it. A nil at means
// published from the start.
func (tr *tracker) published(store ssa.Instruction, loc location, at ssa.Instruction) bool {
	if at == nil || !tr.definite(store, loc) {
		return true
	}
	if tr.runsAfter(at, store, loc.root) {
		return true
	}
	// A copied value is only as request-scoped as the fields it carried.
	writes := []cellWrite{{store: store, path: loc.path}}
	var recorded []cellWrite
	for _, w := range tr.cells[loc.root] {
		if w.store == store {
			recorded = append(recorded, w)
		}
	}
	if len(recorded) > 0 {
		writes = recorded
	}
	return slices.ContainsFunc(writes, func(w cellWrite) bool { return tr.visible(w, at, loc.root) })
}

// forEachSuccessor walks the blocks reachable from b, descending while visit
// returns true.
func forEachSuccessor(b *ssa.BasicBlock, visit func(*ssa.BasicBlock) bool) {
	seen := make(map[*ssa.BasicBlock]bool)
	stack := slices.Clone(b.Succs)
	for len(stack) > 0 {
		blk := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[blk] {
			continue
		}
		seen[blk] = true
		if visit(blk) {
			stack = append(stack, blk.Succs...)
		}
	}
}

// firstKill returns the position of the first definite write in b, at or
// after from, that covers path in root, or len(b.Instrs) if there is none.
func (tr *tracker) firstKill(root ssa.Value, b *ssa.BasicBlock, from int, path string) int {
	kills, ok := tr.kills[root]
	if !ok {
		kills = tr.overwrites(root)
		tr.kills[root] = kills
	}
	for _, k := range kills[b] {
		if k.pos >= from && strings.HasPrefix(path, k.path) {
			return k.pos
		}
	}
	return len(b.Instrs)
}

// overwrites collects the definite writes to root per block, in order.
func (tr *tracker) overwrites(root ssa.Value) map[*ssa.BasicBlock][]overwrite {
	out := make(map[*ssa.BasicBlock][]overwrite)
	created := creation(root)
	if created == nil {
		return out
	}
	for _, b := range created.Parent().Blocks {
		for i, instr := range b.Instrs {
			var locs []location
			switch w := instr.(type) {
			case *ssa.Store:
				locs = tr.locations(w.Addr)
			case *ssa.MapUpdate:
				if loc, ok := tr.updateLocation(w); ok {
					locs = []location{loc}
				}
			default:
			}
			if len(locs) == 1 && locs[0].root == root && tr.definite(instr, locs[0]) {
				out[b] = append(out[b], overwrite{pos: i, path: locs[0].path})
			}
		}
	}
	return out
}

// closureSource returns the source of request data the function value v
// carries, directly or through a captured variable.
func (tr *tracker) closureSource(v ssa.Value) *source {
	if src := tr.val[v]; src != nil {
		return src
	}
	mc, ok := v.(*ssa.MakeClosure)
	if !ok {
		return nil
	}
	for _, binding := range mc.Bindings {
		if src := tr.bindingSource(mc, binding); src != nil {
			return src
		}
	}
	return nil
}

func (tr *tracker) bindingSource(mc *ssa.MakeClosure, b ssa.Value) *source {
	if src := tr.val[b]; src != nil {
		return src
	}
	root := tr.canonical(b)
	for _, w := range tr.cells[root] {
		if tr.visible(w, mc, root) && tr.readsIn(mc, root, w) {
			return w.src
		}
	}
	return nil
}

// readsIn reports whether mc may read w: it loads an overlapping path, or
// passes the variable's address on without loading it.
func (tr *tracker) readsIn(mc *ssa.MakeClosure, root ssa.Value, w cellWrite) bool {
	fn, ok := mc.Fn.(*ssa.Function)
	if !ok {
		return true
	}
	loads := false
	for _, at := range tr.loadsAt[root] {
		if !within(at.load.Parent(), fn) {
			continue
		}
		if overlaps(at.path, w.path) {
			return true
		}
		loads = true
	}
	return !loads
}

// within reports whether fn is outer or nested in it.
func within(fn, outer *ssa.Function) bool {
	for ; fn != nil; fn = fn.Parent() {
		if fn == outer {
			return true
		}
	}
	return false
}
