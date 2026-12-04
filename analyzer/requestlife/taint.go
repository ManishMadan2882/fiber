package requestlife

import (
	"go/token"
	"go/types"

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

	val  map[ssa.Value]*source   // request-scoped values
	cell map[ssa.Value]*source   // address-taken variables holding request-scoped data
	link map[ssa.Value]ssa.Value // free variable -> captured variable in the parent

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
		cell:         make(map[ssa.Value]*source),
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

// optsOut reports whether the tree calls Abandon or ScheduleReclaim: the
// author has taken manual control of the request lifetime, so the pooling
// contract this analyzer enforces no longer applies.
func (tr *tracker) optsOut() bool {
	for _, instr := range tr.instrs {
		call, ok := instr.(ssa.CallInstruction)
		if ok && releaseCall(call.Common()) {
			return true
		}
	}
	return false
}

// callsAny reports whether the tree makes a static call to one of the given
// functions, which lets the opt-out spread through package-local helpers.
func (tr *tracker) callsAny(fns map[*ssa.Function]bool) bool {
	for _, instr := range tr.instrs {
		call, ok := instr.(ssa.CallInstruction)
		if !ok {
			continue
		}
		if callee := call.Common().StaticCallee(); callee != nil && fns[callee] {
			return true
		}
	}
	return false
}

// --- taint pass -------------------------------------------------------------

// seedTaint marks every carrier-typed value and every result of a
// request-scoped method call, then propagates until fixpoint.
func (tr *tracker) seedTaint() {
	for _, fn := range tr.funcs {
		for _, p := range fn.Params {
			tr.seedCarrier(p)
		}
		for _, fv := range fn.FreeVars {
			tr.seedCarrier(fv)
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if v, ok := instr.(ssa.Value); ok {
					tr.seedCarrier(v)
				}
				call, ok := instr.(ssa.CallInstruction)
				if !ok {
					continue
				}
				if label, ok := tr.c.requestScopedCall(call.Common()); ok {
					if v := call.Value(); v != nil {
						tr.taint(v, &source{pos: instr.Pos(), label: label, derived: true})
					}
				}
			}
		}
	}
	for len(tr.work) > 0 {
		v := tr.work[len(tr.work)-1]
		tr.work = tr.work[:len(tr.work)-1]
		tr.propagate(v)
	}
}

func (tr *tracker) seedCarrier(v ssa.Value) {
	if tr.c.isCarrier(v.Type()) {
		tr.taint(v, &source{pos: v.Pos(), label: carrierLabel(v.Type())})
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
			*ssa.Extract, *ssa.Slice, *ssa.TypeAssert, *ssa.Index, *ssa.Field,
			*ssa.FieldAddr, *ssa.IndexAddr, *ssa.Next:
			// The instruction's value aliases v: its only other operands
			// (slice bounds, array indices) are integers, which taint never
			// reaches.
			tr.taintResult(instr, src)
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
				tr.taintCells(r.Addr, src)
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
			tr.taintBuiltin(r, v, src)
			tr.taintFasthttpDerived(r, v)
		default:
		}
	}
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

// taintCells records that the variables addr can refer to now hold
// request-scoped data, and re-taints every load that reads them, in this
// function and in closures sharing the variable.
func (tr *tracker) taintCells(addr ssa.Value, src *source) {
	for _, root := range tr.roots(addr) {
		if _, ok := root.(*ssa.Global); ok {
			continue // reported as a leak, not tracked as a cell
		}
		if _, ok := tr.cell[root]; ok {
			continue
		}
		tr.cell[root] = src
		for _, load := range tr.loads {
			for _, lr := range tr.roots(load.X) {
				if lr == root {
					tr.taint(load, src)
				}
			}
		}
		if refs := root.Referrers(); refs != nil {
			for _, instr := range *refs {
				switch r := instr.(type) {
				case *ssa.MakeClosure:
					tr.taintClosure(r, root, src)
				case *ssa.Slice:
					// A slice over the tainted cell carries its contents:
					// this is how variadic arguments are packed.
					tr.taint(r, src)
				default:
				}
			}
		}
	}
}

// taintContainer marks a map, slice or channel as holding request-scoped
// data. When the container was read from a variable, the variable is tainted
// too, so other reads of it see the taint.
func (tr *tracker) taintContainer(v ssa.Value, src *source) {
	tr.taint(v, src)
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		tr.taintCells(load.X, src)
	}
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

// taintFasthttpDerived taints the result of a pooled-fasthttp method once
// its receiver is known to be request-scoped: fasthttp results alias the
// receiver's buffers, so provenance carries over with a fresh source at the
// call site.
func (tr *tracker) taintFasthttpDerived(call *ssa.Call, v ssa.Value) {
	recv, label, ok := fasthttpDerived(call.Common())
	if ok && recv == v {
		tr.taint(call, &source{pos: call.Pos(), label: label, derived: true})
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

// bindingSource resolves taint for a closure binding, which is either a
// value or the address of a captured variable.
func (tr *tracker) bindingSource(b ssa.Value) *source {
	if src := tr.val[b]; src != nil {
		return src
	}
	return tr.cell[tr.canonical(b)]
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
	for _, root := range tr.roots(addr) {
		if g, ok := root.(*ssa.Global); ok {
			return &witness{kind: escapeGlobal, name: globalName(g, tr.c.pass.Pkg)}
		}
		if w, ok := tr.escapedRoots[root]; ok {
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

// roots resolves the storage locations an address may refer to: the walk
// steps through field and index selection, slicing and pointer loads, and
// follows every edge of a phi, since a leak on one path is still a leak.
func (tr *tracker) roots(addr ssa.Value) []ssa.Value {
	var out []ssa.Value
	seen := make(map[ssa.Value]bool)
	var walk func(v ssa.Value)
	walk = func(v ssa.Value) {
		if seen[v] {
			return
		}
		seen[v] = true
		switch x := v.(type) {
		case *ssa.FieldAddr:
			walk(x.X)
		case *ssa.IndexAddr:
			walk(x.X)
		case *ssa.Slice:
			walk(x.X)
		case *ssa.UnOp:
			if x.Op == token.MUL {
				walk(x.X)
				return
			}
			out = append(out, tr.canonical(v))
		case *ssa.Phi:
			for _, edge := range x.Edges {
				walk(edge)
			}
		default:
			out = append(out, tr.canonical(v))
		}
	}
	walk(addr)
	return out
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
