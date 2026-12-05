package requestlife

import (
	"go/token"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// cellWrite records request-scoped data written into a location. store is
// set for a definite write — one that replaces everything at path, see
// definite — which later definite writes overwrite in turn; other writes are
// visible everywhere.
type cellWrite struct {
	store *ssa.Store
	src   *source
	path  string
}

type cellKey struct {
	root  ssa.Value
	store *ssa.Store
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

// indexAccesses records the loads and stores of each root, which both
// passes look up by root.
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

// taintCells records request-scoped data written through addr, at suffix
// below the locations addr resolves to, and taints every load that can
// observe the write, in this function and in closures sharing the variable.
// store is the writing instruction, or nil for writes into a container read
// from the variable.
func (tr *tracker) taintCells(addr ssa.Value, suffix string, store *ssa.Store, src *source) {
	locs := tr.locations(addr)
	for _, loc := range locs {
		if _, ok := loc.root.(*ssa.Global); ok {
			continue // reported as a leak, not tracked as a cell
		}
		loc.path = joinPath(loc.path, suffix)
		w := cellWrite{src: src, path: loc.path}
		if store != nil && len(locs) == 1 && definite(store, loc) {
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
				// Already request-scoped: what it copies or selects may
				// have grown.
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
				// A slice over the tainted cell carries its contents:
				// this is how variadic arguments are packed.
				tr.taint(r, src)
			default:
			}
		}
	}
}

// followLoad propagates a request-scoped load into the field selections and
// whole-value copies that depend on which of its fields hold request data.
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

// copyCells handles a store of a whole value loaded from another variable,
// which is also how go/ssa moves a composite literal into its variable: the
// request data written into the source's fields is written into the same
// fields of the destination, so the copy stays field-sensitive. It reports
// false when the loaded value carries request data from elsewhere.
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

// fieldObserved reports whether selecting field from the value v reads
// request data. For a value loaded from a variable whose fields are tracked,
// only a field some visible write reached does; any other value is treated
// as request data throughout.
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

// definite reports whether store, writing to loc, replaces everything at
// loc: a store to a local variable or one of its fields, in the variable's
// own function. Element writes and writes through pointers may hit any of
// several locations, so they never replace one.
func definite(store *ssa.Store, loc location) bool {
	alloc, ok := loc.root.(*ssa.Alloc)
	return ok && store.Parent() == alloc.Parent() && loc.path != anyPath && !strings.Contains(loc.path, "[]")
}

// visible reports whether instr, which reads root or captures it, can
// observe the write w. A definite write is visible in its own function while
// no later definite write covers it; code in a closure sees what the closure
// observes, see captures.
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
	// instr runs in a closure nested in the variable's function: what it
	// sees is decided by the outermost closure that function creates.
	child := instr.Parent()
	for child != nil && child.Parent() != fn {
		child = child.Parent()
	}
	mc := tr.makers[child]
	return mc != nil && tr.captures(w, root, mc)
}

// captures reports whether the closure mc can observe the definite write w.
// A closure called in place sees what reaches its calls. Any other closure
// may run at any later point: it sees what reaches its creation, and what is
// written after it while the variable is still the same one — a loop that
// runs the variable's declaration again creates a fresh variable.
func (tr *tracker) captures(w cellWrite, root ssa.Value, mc *ssa.MakeClosure) bool {
	if calls := calledInPlace(mc); calls != nil {
		return slices.ContainsFunc(calls, func(call *ssa.Call) bool { return tr.reaches(w, root, call) })
	}
	return tr.reaches(w, root, mc) || tr.runsAfter(mc, w.store, root)
}

// reaches reports whether the data w wrote can still be in place when instr
// executes: some path leads from the write to instr without a definite write
// covering it.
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

// liveBlocks returns the blocks the data w wrote may still be in place at
// entry to.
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
	alloc, ok := root.(*ssa.Alloc)
	if !ok {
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

// entered returns the blocks control can enter after leaving b without
// running alloc, each with the position execution reaches in it: alloc's,
// or the end of the block.
func (tr *tracker) entered(b *ssa.BasicBlock, alloc *ssa.Alloc) map[*ssa.BasicBlock]int {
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
	alloc *ssa.Alloc
}

// published reports whether the request data store writes into loc is in
// place when the variable is published at the instruction at, or is written
// after it: a copy assigned over it before the variable escapes means the
// data never leaves the handler. A nil at stands for a variable that
// outlives the handler from the start.
func (tr *tracker) published(store *ssa.Store, loc location, at ssa.Instruction) bool {
	if at == nil || !definite(store, loc) {
		return true
	}
	if tr.runsAfter(at, store, loc.root) {
		return true
	}
	// What the taint pass recorded for the store takes precedence: a whole
	// value copied in is only as request-scoped as the fields it carried.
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

// forEachSuccessor visits the blocks reachable from b — b itself only when a
// loop leads back to it — and descends into the successors of a block while
// visit returns true.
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

// overwrites collects the definite writes to root, block by block in
// instruction order.
func (tr *tracker) overwrites(root ssa.Value) map[*ssa.BasicBlock][]overwrite {
	out := make(map[*ssa.BasicBlock][]overwrite)
	alloc, ok := root.(*ssa.Alloc)
	if !ok {
		return out
	}
	for _, b := range alloc.Parent().Blocks {
		for i, instr := range b.Instrs {
			store, ok := instr.(*ssa.Store)
			if !ok {
				continue
			}
			if locs := tr.locations(store.Addr); len(locs) == 1 && locs[0].root == root && definite(store, locs[0]) {
				out[b] = append(out[b], overwrite{pos: i, path: locs[0].path})
			}
		}
	}
	return out
}

// closureSource returns the source of request data the function value v
// carries: v itself, or a variable a closure binds whose request data the
// closure can read.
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

// bindingSource resolves taint for a binding of the closure mc, which is
// either a value or the address of a captured variable.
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

// readsIn reports whether the closure mc may read the data w wrote into
// root: it loads an overlapping path, or uses the variable without loading
// it at all, passing its address on.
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
