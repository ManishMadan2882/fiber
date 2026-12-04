package requestlife

import (
	"go/token"
	"go/types"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// source records where request-scoped data entered the function, for the
// diagnostic and its related information entry.
type source struct {
	label   string
	pos     token.Pos
	derived bool // method result (true) or a carrier value such as fiber.Ctx itself
}

func (s *source) subject() string {
	if s.derived {
		return "result of " + s.label
	}
	return s.label
}

// witness explains why a location outlives the handler. name is set for the
// global kind, label for the callback kind. indirect means the location is
// reached through at least one escaped container rather than being the
// package-level variable itself.
type witness struct {
	name     string
	label    string
	kind     witnessKind
	indirect bool
}

type witnessKind uint8

const (
	escapeGlobal witnessKind = iota
	escapeGoroutine
	escapeState
	escapeCallback
)

// reach renders the witness as a clause describing memory the sink location
// is part of, for leaks that go through an escaped container.
func (w *witness) reach() string {
	switch w.kind {
	case escapeGlobal:
		return "memory reachable from package-level variable " + w.name
	case escapeGoroutine:
		return "memory captured by a goroutine"
	case escapeState:
		return "memory retained by the application State"
	case escapeCallback:
		return "memory captured by " + w.label
	default:
		return "memory that outlives the handler"
	}
}

// location is a storage location an address may refer to: a root variable or
// container, and the path of field selections and element accesses leading
// into it. A path through a pointer load is unknown, since the pointer may
// lead anywhere.
type location struct {
	root ssa.Value
	path string
}

const anyPath = "?"

// overlaps reports whether two paths into the same root can share memory:
// one contains the other, or either is unknown.
func overlaps(a, b string) bool {
	return a == anyPath || b == anyPath || strings.HasPrefix(a, b) || strings.HasPrefix(b, a)
}

// cellWrite records request-scoped data written into a location. store is
// set for a write of the whole variable in its own function, the one kind of
// write later writes overwrite; other writes are visible everywhere.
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

// tracker performs the per-function-tree analysis: a taint pass over the
// value graph finds everything derived from request-scoped data, an escape
// pass finds every location that provably outlives the handler, and the
// report scan in requestlife.go looks for instructions that move the former
// into the latter.
type tracker struct {
	c *contract

	funcs  []*ssa.Function
	instrs []ssa.Instruction
	loads  []*ssa.UnOp

	val      map[ssa.Value]*source     // request-scoped values
	cells    map[ssa.Value][]cellWrite // request-scoped data written into address-taken variables and containers
	cellSeen map[cellKey]bool
	loadLocs map[*ssa.UnOp][]location
	link     map[ssa.Value]ssa.Value // free variable -> captured variable in the parent

	escapedRoots map[ssa.Value]*witness // variables and containers that outlive the handler
	escapedVals  map[ssa.Value]*witness // escaped values with no creating instruction in view

	work []ssa.Value
}

// newTracker flattens fn and its anonymous functions into one analysis unit,
// so taint and escapes follow values across closure boundaries.
func newTracker(c *contract, fn *ssa.Function) *tracker {
	tr := &tracker{
		c:            c,
		val:          make(map[ssa.Value]*source),
		cells:        make(map[ssa.Value][]cellWrite),
		cellSeen:     make(map[cellKey]bool),
		loadLocs:     make(map[*ssa.UnOp][]location),
		link:         make(map[ssa.Value]ssa.Value),
		escapedRoots: make(map[ssa.Value]*witness),
		escapedVals:  make(map[ssa.Value]*witness),
	}
	tr.collect(fn)
	return tr
}

func (tr *tracker) collect(fn *ssa.Function) {
	tr.funcs = append(tr.funcs, fn)
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			tr.instrs = append(tr.instrs, instr)
			switch v := instr.(type) {
			case *ssa.UnOp:
				if v.Op == token.MUL {
					tr.loads = append(tr.loads, v)
				}
			case *ssa.MakeClosure:
				if closure, ok := v.Fn.(*ssa.Function); ok {
					for i, binding := range v.Bindings {
						tr.link[closure.FreeVars[i]] = binding
					}
				}
			default:
			}
		}
	}
	for _, anon := range fn.AnonFuncs {
		tr.collect(anon)
	}
}

// --- taint pass -------------------------------------------------------------

// seedTaint marks every parameter of a context type — the handler's own
// context, or the receiver of a custom context method — and propagates until
// fixpoint. Request-scoped data is whatever is reachable from those: a
// context the code constructed itself, as tests do, manages its own lifetime.
func (tr *tracker) seedTaint() {
	for _, fn := range tr.funcs {
		for _, p := range fn.Params {
			if tr.c.isCarrier(p.Type()) {
				tr.taint(p, &source{pos: p.Pos(), label: carrierLabel(p.Type())})
			}
		}
	}
	for len(tr.work) > 0 {
		v := tr.work[len(tr.work)-1]
		tr.work = tr.work[:len(tr.work)-1]
		tr.propagate(v)
	}
}

func (tr *tracker) taint(v ssa.Value, src *source) {
	if _, ok := tr.val[v]; ok || !taintable(v.Type()) {
		return
	}
	tr.val[v] = src
	tr.work = append(tr.work, v)
}

// taintable keeps taint on values that can reference request memory. Errors
// are exempt even though they are interfaces: the error result next to a
// request-scoped one carries nothing worth tracking, and flagging a stored
// error would be noise.
func taintable(t types.Type) bool {
	if types.Identical(t, errorType) {
		return false
	}
	return aliasable(t)
}

var errorType = types.Universe.Lookup("error").Type()

// propagate taints the values derived from v. Operations that copy the bytes
// out of request memory — string/[]byte conversions, string concatenation,
// calls to functions such as strings.Clone — deliberately stop the taint,
// which is what makes a reported path a proven one.
func (tr *tracker) propagate(v ssa.Value) {
	refs := v.Referrers()
	if refs == nil {
		return
	}
	src := tr.val[v]
	for _, instr := range *refs {
		switch r := instr.(type) {
		case *ssa.Phi, *ssa.MakeInterface, *ssa.ChangeInterface, *ssa.ChangeType, *ssa.Range,
			*ssa.Extract, *ssa.Slice, *ssa.TypeAssert, *ssa.Index, *ssa.IndexAddr, *ssa.Next:
			// The instruction's value aliases v: its only other operands
			// (slice bounds, array indices) are integers, which taint never
			// reaches.
			tr.taintResult(instr, src)
		case *ssa.Field:
			if tr.selectsRequest(v, r.Type()) {
				tr.taint(r, src)
			}
		case *ssa.FieldAddr:
			if elem, ok := r.Type().Underlying().(*types.Pointer); ok && tr.selectsRequest(v, elem.Elem()) {
				tr.taint(r, src)
			}
		case *ssa.Lookup:
			if r.X == v {
				// A tainted map yields tainted values; a tainted key does
				// not taint what it looks up.
				tr.taint(r, src)
			}
		case *ssa.UnOp:
			if r.Op == token.MUL || r.Op == token.ARROW {
				// Loading through a pointer into request-scoped data, such
				// as a field of *multipart.Form, or receiving from a channel
				// that carries request-scoped values.
				tr.taint(r, src)
			}
		case *ssa.Convert:
			if aliasPreservingConvert(r) {
				tr.taint(r, src)
			}
		case *ssa.MakeClosure:
			tr.taintClosure(r, v, src)
		case *ssa.Store:
			if r.Val == v {
				tr.taintCells(r.Addr, r, src)
			}
		case *ssa.MapUpdate:
			if r.Key == v || r.Value == v {
				tr.taintContainer(r.Map, src)
			}
		case *ssa.Send:
			if r.X == v {
				tr.taintContainer(r.Chan, src)
			}
		case *ssa.Call:
			tr.taintCall(r, v, src)
		default:
		}
	}
}

// selectsRequest reports whether selecting a field of type field from the
// request-scoped value v yields request-scoped data. Every field of request
// data is, but a context's own fields are only when they belong to the
// request, see contract.requestField.
func (tr *tracker) selectsRequest(v ssa.Value, field types.Type) bool {
	return !tr.c.isCarrier(v.Type()) || tr.c.requestField(field)
}

func (tr *tracker) taintResult(instr ssa.Instruction, src *source) {
	if v, ok := instr.(ssa.Value); ok {
		tr.taint(v, src)
	}
}

// taintClosure taints a closure one of whose bindings is request-scoped, and
// seeds the matching free variable so the taint is visible inside the
// closure body.
func (tr *tracker) taintClosure(mc *ssa.MakeClosure, bound ssa.Value, src *source) {
	tr.taint(mc, src)
	fn, ok := mc.Fn.(*ssa.Function)
	if !ok {
		return
	}
	for i, binding := range mc.Bindings {
		if binding == bound {
			tr.taint(fn.FreeVars[i], src)
		}
	}
}

// taintCells records request-scoped data written through addr, and taints
// every load that can observe the write, in this function and in closures
// sharing the variable. store is the writing instruction, or nil for writes
// into a container read from the variable.
func (tr *tracker) taintCells(addr ssa.Value, store *ssa.Store, src *source) {
	for _, loc := range tr.locations(addr) {
		if _, ok := loc.root.(*ssa.Global); ok {
			continue // reported as a leak, not tracked as a cell
		}
		w := cellWrite{src: src, path: loc.path}
		if alloc, ok := loc.root.(*ssa.Alloc); ok && store != nil && store.Addr == alloc {
			w.store = store
		}
		key := cellKey{root: loc.root, store: w.store, path: w.path}
		if tr.cellSeen[key] {
			continue
		}
		tr.cellSeen[key] = true
		tr.cells[loc.root] = append(tr.cells[loc.root], w)
		for _, load := range tr.loads {
			if tr.observes(load, loc.root, w) {
				tr.taint(load, src)
			}
		}
		refs := loc.root.Referrers()
		if refs == nil {
			continue
		}
		for _, instr := range *refs {
			switch r := instr.(type) {
			case *ssa.MakeClosure:
				if visible(w, r, loc.root) {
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

func (tr *tracker) observes(load *ssa.UnOp, root ssa.Value, w cellWrite) bool {
	locs, ok := tr.loadLocs[load]
	if !ok {
		locs = tr.locations(load.X)
		tr.loadLocs[load] = locs
	}
	for _, loc := range locs {
		if loc.root == root && overlaps(loc.path, w.path) && visible(w, load, root) {
			return true
		}
	}
	return false
}

// visible reports whether instr, which reads root or captures it, can
// observe the write w. A whole-variable write is visible in its own function
// while no other write to the variable intervenes; a closure over the
// variable sees every write that reaches its creation or happens after it,
// since the closure may run at any later point.
func visible(w cellWrite, instr ssa.Instruction, root ssa.Value) bool {
	if w.store == nil {
		return true
	}
	if instr.Parent() == w.store.Parent() {
		if _, ok := instr.(*ssa.MakeClosure); ok && reachable(instr, w.store) {
			return true
		}
		return reaches(w.store, instr)
	}
	refs := root.Referrers()
	if refs == nil {
		return false
	}
	for _, ref := range *refs {
		if mc, ok := ref.(*ssa.MakeClosure); ok && (reaches(w.store, mc) || reachable(mc, w.store)) {
			return true
		}
	}
	return false
}

// reaches reports whether the value s stores can still be in the variable
// when instr executes: some path leads from s to instr without another store
// to the variable.
func reaches(s *ssa.Store, instr ssa.Instruction) bool {
	overwrites := func(i ssa.Instruction) bool {
		other, ok := i.(*ssa.Store)
		return ok && other.Addr == s.Addr
	}
	b := s.Block()
	for _, i := range b.Instrs[index(s)+1:] {
		if i == instr {
			return true
		}
		if overwrites(i) {
			return false
		}
	}
	seen := make(map[*ssa.BasicBlock]bool)
	stack := append([]*ssa.BasicBlock(nil), b.Succs...)
	for len(stack) > 0 {
		blk := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[blk] {
			continue
		}
		seen[blk] = true
		killed := false
		for _, i := range blk.Instrs {
			if i == instr {
				return true
			}
			if overwrites(i) {
				killed = true
				break
			}
		}
		if !killed {
			stack = append(stack, blk.Succs...)
		}
	}
	return false
}

// reachable reports whether to can execute after from in the same function.
func reachable(from, to ssa.Instruction) bool {
	b := from.Block()
	if b == to.Block() && index(from) < index(to) {
		return true
	}
	seen := make(map[*ssa.BasicBlock]bool)
	stack := append([]*ssa.BasicBlock(nil), b.Succs...)
	for len(stack) > 0 {
		blk := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if blk == to.Block() {
			return true
		}
		if !seen[blk] {
			seen[blk] = true
			stack = append(stack, blk.Succs...)
		}
	}
	return false
}

func index(instr ssa.Instruction) int {
	for i, other := range instr.Block().Instrs {
		if other == instr {
			return i
		}
	}
	return -1
}

// taintContainer marks a map, slice or channel as holding request-scoped
// data. When the container was read from a variable, the variable is tainted
// too, so other reads of it see the taint.
func (tr *tracker) taintContainer(v ssa.Value, src *source) {
	tr.taint(v, src)
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		tr.taintCells(load.X, nil, src)
	}
}

// taintCall follows request-scoped data through a call: accessors invoked on
// a request-scoped context or fasthttp object return request memory,
// functions that reslice their first argument return a view of it, a call
// handing back a context type for a request-scoped value — c.Req(),
// app.AcquireCtx(fctx) — keeps it request-scoped, and append and copy move
// references between slices.
func (tr *tracker) taintCall(call *ssa.Call, v ssa.Value, src *source) {
	common := call.Common()
	if recv, label, ok := tr.c.requestScopedCall(common); ok && recv == v {
		tr.taint(call, &source{pos: call.Pos(), label: label, derived: true})
		return
	}
	if recv, label, ok := fasthttpDerived(common); ok && recv == v {
		tr.taint(call, &source{pos: call.Pos(), label: label, derived: true})
		return
	}
	if substringCall(common) && common.Args[0] == v {
		tr.taint(call, src)
		return
	}
	if tr.c.isCarrier(call.Type()) {
		tr.taint(call, &source{pos: call.Pos(), label: carrierLabel(call.Type())})
		return
	}
	tr.taintBuiltin(call, v, src)
}

// taintBuiltin handles append and copy. append may alias its first argument,
// and appending reference-typed elements stores them in the result; both
// keep the data request-scoped. Appending or copying plain bytes copies them
// out of request memory and is a sanitizer.
func (tr *tracker) taintBuiltin(call *ssa.Call, v ssa.Value, src *source) {
	builtin, ok := call.Call.Value.(*ssa.Builtin)
	if !ok {
		return
	}
	switch builtin.Name() {
	case "append":
		if call.Call.Args[0] == v || refElements(call.Type()) {
			tr.taint(call, src)
		}
	case "copy":
		if len(call.Call.Args) == 2 && call.Call.Args[1] == v && refElements(call.Call.Args[0].Type()) {
			tr.taintContainer(call.Call.Args[0], src)
		}
	default:
	}
}

func refElements(t types.Type) bool {
	slice, ok := t.Underlying().(*types.Slice)
	return ok && aliasable(slice.Elem())
}

func aliasPreservingConvert(c *ssa.Convert) bool {
	// Conversions between strings and byte or rune slices copy; the
	// slice-to-array-pointer form is the one Convert that still aliases.
	_, toPointer := c.Type().Underlying().(*types.Pointer)
	_, fromSlice := c.X.Type().Underlying().(*types.Slice)
	return toPointer && fromSlice
}

func (tr *tracker) taintOf(v ssa.Value) *source {
	return tr.val[v]
}

// bindingSource resolves taint for a binding of the closure mc, which is
// either a value or the address of a captured variable.
func (tr *tracker) bindingSource(mc *ssa.MakeClosure, b ssa.Value) *source {
	if src := tr.val[b]; src != nil {
		return src
	}
	root := tr.canonical(b)
	for _, w := range tr.cells[root] {
		if visible(w, mc, root) {
			return w.src
		}
	}
	return nil
}

// --- escape pass ------------------------------------------------------------

// seedEscapes finds every location that provably outlives the handler:
// package-level variables are escaped by definition, and the fixpoint loop
// grows the set with containers stored into escaped locations, handed to
// goroutines, put in the app State or passed to post-handler callbacks.
func (tr *tracker) seedEscapes() {
	for changed := true; changed; {
		changed = false
		for _, instr := range tr.instrs {
			switch r := instr.(type) {
			case *ssa.Store:
				if w := tr.addrWitness(r.Addr); w != nil {
					changed = tr.escape(r.Val, w) || changed
				}
			case *ssa.MapUpdate:
				if w := tr.containerWitness(r.Map); w != nil {
					changed = tr.escape(r.Key, w) || changed
					changed = tr.escape(r.Value, w) || changed
				}
			case *ssa.Send:
				if w := tr.containerWitness(r.Chan); w != nil {
					changed = tr.escape(r.X, w) || changed
				}
			case *ssa.Go:
				w := &witness{kind: escapeGoroutine}
				for _, v := range goOperands(r.Common()) {
					changed = tr.escape(v, w) || changed
				}
			case ssa.CallInstruction:
				changed = tr.escapeCallSinks(r.Common()) || changed
			default:
			}
		}
	}
}

func (tr *tracker) escapeCallSinks(call *ssa.CallCommon) bool {
	if v, ok := stateSet(call); ok {
		return tr.escape(v, &witness{kind: escapeState})
	}
	if v, label, ok := tr.c.postHandlerCallback(call); ok {
		return tr.escape(v, &witness{kind: escapeCallback, label: label})
	}
	return false
}

func goOperands(call *ssa.CallCommon) []ssa.Value {
	operands := call.Args
	if call.IsInvoke() || call.StaticCallee() == nil {
		// The receiver of a go c.Method() call, or a dynamically chosen
		// function value, escapes with the goroutine as well.
		operands = append([]ssa.Value{call.Value}, operands...)
	}
	return operands
}

// escape marks v as outliving the handler and walks back through the
// aliasing operations to the variables and containers it came from, so later
// writes into them are recognized as leaks. It reports whether anything new
// escaped. Closure bindings are deliberately not followed: the goroutine and
// callback reports at the launch site already cover them, and a closure
// stored elsewhere is tracked by the taint pass. The stored witness is
// marked indirect, since anything found through it is at least one container
// away from the escape itself.
func (tr *tracker) escape(v ssa.Value, w *witness) bool {
	if _, ok := tr.escapedVals[v]; ok {
		return false
	}
	if !w.indirect {
		reached := *w
		reached.indirect = true
		w = &reached
	}
	tr.escapedVals[v] = w
	switch x := v.(type) {
	case *ssa.Alloc, *ssa.MakeMap, *ssa.MakeSlice, *ssa.MakeChan, *ssa.FreeVar:
		tr.escapedRoots[tr.canonical(x)] = w
	case *ssa.Phi:
		for _, edge := range x.Edges {
			tr.escape(edge, w)
		}
	case *ssa.Slice:
		tr.escape(x.X, w)
	case *ssa.MakeInterface:
		tr.escape(x.X, w)
	case *ssa.ChangeInterface:
		tr.escape(x.X, w)
	case *ssa.ChangeType:
		tr.escape(x.X, w)
	case *ssa.TypeAssert:
		tr.escape(x.X, w)
	case *ssa.Convert:
		if aliasPreservingConvert(x) {
			tr.escape(x.X, w)
		}
	default:
	}
	return true
}

// addrWitness explains why writing through addr outlives the handler, or
// returns nil when it does not provably do so.
func (tr *tracker) addrWitness(addr ssa.Value) *witness {
	for _, loc := range tr.locations(addr) {
		if g, ok := loc.root.(*ssa.Global); ok {
			return &witness{kind: escapeGlobal, name: globalName(g, tr.c.pass.Pkg)}
		}
		if w, ok := tr.escapedRoots[loc.root]; ok {
			return w
		}
	}
	return nil
}

// containerWitness explains why the contents of a map, slice or channel
// value outlive the handler.
func (tr *tracker) containerWitness(v ssa.Value) *witness {
	if w, ok := tr.escapedVals[v]; ok {
		return w
	}
	if w, ok := tr.escapedRoots[tr.canonical(v)]; ok {
		return w
	}
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		return tr.addrWitness(load.X)
	}
	return nil
}

// locations resolves the storage locations an address may refer to: the walk
// steps through field and index selection, slicing and pointer loads, and
// follows every edge of a phi, since a leak on one path is still a leak.
func (tr *tracker) locations(addr ssa.Value) []location {
	var out []location
	seen := make(map[location]bool)
	var walk func(v ssa.Value, path string)
	walk = func(v ssa.Value, path string) {
		if seen[location{v, path}] {
			return
		}
		seen[location{v, path}] = true
		switch x := v.(type) {
		case *ssa.FieldAddr:
			walk(x.X, joinPath(strconv.Itoa(x.Field)+"/", path))
		case *ssa.IndexAddr:
			walk(x.X, joinPath("[]/", path))
		case *ssa.Slice:
			walk(x.X, path)
		case *ssa.UnOp:
			if x.Op == token.MUL {
				walk(x.X, anyPath)
				return
			}
			out = append(out, location{tr.canonical(v), path})
		case *ssa.Phi:
			for _, edge := range x.Edges {
				walk(edge, path)
			}
		default:
			out = append(out, location{tr.canonical(v), path})
		}
	}
	walk(addr, "")
	return out
}

func joinPath(step, rest string) string {
	if rest == anyPath {
		return anyPath
	}
	return step + rest
}

// canonical maps a free variable to the variable it captures, so a cell
// tainted in a closure and read in its parent — or the other way around — is
// one cell.
func (tr *tracker) canonical(v ssa.Value) ssa.Value {
	for {
		next, ok := tr.link[v]
		if !ok {
			return v
		}
		v = next
	}
}

func globalName(g *ssa.Global, from *types.Package) string {
	if g.Pkg != nil && g.Pkg.Pkg != from {
		return g.Pkg.Pkg.Name() + "." + g.Name()
	}
	return g.Name()
}
