package requestlife

import (
	"go/token"
	"go/types"
	"slices"

	"golang.org/x/tools/go/ssa"
)

// source records where request data entered, for the diagnostic.
type source struct {
	label   string
	pos     token.Pos
	derived bool // a method result rather than the context itself
}

func (s *source) subject() string {
	if s.derived {
		return "result of " + s.label
	}
	return s.label
}

// findTaint seeds every context parameter and propagates to a fixpoint.
func (tr *tracker) findTaint() {
	for _, fn := range tr.funcs {
		for _, p := range fn.Params {
			if tr.c.isCarrier(p.Type()) {
				tr.taint(p, &source{pos: p.Pos(), label: typeLabel(p.Type())})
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

// taintable reports whether taint is kept on a value of type t. Errors and
// the cancel functions of derived contexts are exempt.
func taintable(t types.Type) bool {
	return !types.Identical(t, errorType) && !isNamed(t, "context", "CancelFunc") &&
		!isNamed(t, "context", "CancelCauseFunc") && aliasable(t)
}

var errorType = types.Universe.Lookup("error").Type()

// propagate taints the values derived from v. Copies such as conversions,
// concatenation and strings.Clone end the taint.
func (tr *tracker) propagate(v ssa.Value) {
	refs := v.Referrers()
	if refs == nil {
		return
	}
	src := tr.val[v]
	for _, instr := range *refs {
		switch r := instr.(type) {
		case *ssa.Phi, *ssa.MakeInterface, *ssa.ChangeInterface, *ssa.ChangeType, *ssa.Range,
			*ssa.Extract, *ssa.Slice, *ssa.SliceToArrayPointer, *ssa.TypeAssert, *ssa.Index,
			*ssa.IndexAddr, *ssa.Next:
			if result, ok := instr.(ssa.Value); ok {
				tr.taint(result, src)
			}
		case *ssa.Field:
			if tr.selectsRequest(v, r.Type()) && tr.fieldObserved(v, r.Field) {
				tr.taint(r, src)
			}
		case *ssa.FieldAddr:
			if elem, ok := r.Type().Underlying().(*types.Pointer); ok && tr.selectsRequest(v, elem.Elem()) {
				tr.taint(r, src)
			}
		case *ssa.Lookup:
			if r.X == v {
				tr.taint(r, src)
			}
		case *ssa.UnOp:
			if r.Op == token.MUL || r.Op == token.ARROW {
				tr.taint(r, src)
			}
		case *ssa.MakeClosure:
			tr.taintClosure(r, v, src)
		case *ssa.Store:
			if r.Val != v {
				continue
			}
			if load, ok := v.(*ssa.UnOp); !ok || load.Op != token.MUL || !tr.copyCells(r, load) {
				tr.taintCells(r.Addr, "", r, src)
			}
		case *ssa.MapUpdate:
			if r.Key == v || r.Value == v {
				tr.taintContainer(r.Map, src)
			}
		case *ssa.Send:
			if r.X == v {
				tr.taintContainer(r.Chan, src)
			}
		case *ssa.Select:
			tr.taintSelect(r, v, src)
		case *ssa.Call:
			tr.taintCall(r, v, src)
		default:
		}
	}
}

// selectsRequest reports whether a field of type field selected from v is
// request data, see requestField and holdsFiles.
func (tr *tracker) selectsRequest(v ssa.Value, field types.Type) bool {
	if inPackage(namedType(v.Type()), "mime/multipart") {
		return holdsFiles(field)
	}
	return !tr.c.isCarrier(v.Type()) || tr.c.requestField(field)
}

// taintClosure taints mc and the free variable bound to bound.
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

// taintSelect follows v through the send and receive cases of sel.
func (tr *tracker) taintSelect(sel *ssa.Select, v ssa.Value, src *source) {
	recv := 0
	for _, st := range sel.States {
		if st.Dir == types.SendOnly {
			if st.Send == v {
				tr.taintContainer(st.Chan, src)
			}
			continue
		}
		// The result tuple is (index, recvOk, one value per receive case).
		index := 2 + recv
		recv++
		if st.Chan != v {
			continue
		}
		for _, ref := range *sel.Referrers() {
			if extract, ok := ref.(*ssa.Extract); ok && extract.Index == index {
				tr.taint(extract, src)
			}
		}
	}
}

// taintContainer taints a container and the variable it was loaded from.
func (tr *tracker) taintContainer(v ssa.Value, src *source) {
	tr.taint(v, src)
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		tr.taintCells(load.X, "", nil, src)
	}
}

// taintCall follows v through a call into its result, a bound destination,
// a copied container or a callee in the tree.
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
	if out, label, ok := bindCall(common); ok && common.Args[0] == v {
		tr.taintBound(out, &source{pos: call.Pos(), label: "data bound by " + label})
		return
	}
	if aliasingCall(common) && common.Args[0] == v {
		tr.taint(call, src)
		return
	}
	if copyCall(common) {
		if common.Args[1] == v {
			tr.taintContainer(common.Args[0], src)
		}
		return
	}
	if common.Value == v && isIterator(v.Type()) {
		// The body of a range-over-func loop is the yield function.
		tr.taintYield(common, src)
		return
	}
	if tr.c.isCarrier(call.Type()) {
		tr.taint(call, &source{pos: call.Pos(), label: typeLabel(call.Type())})
		return
	}
	if callee := common.StaticCallee(); callee != nil && slices.Contains(tr.funcs, callee) {
		for i, arg := range common.Args {
			if arg == v && i < len(callee.Params) {
				tr.taint(callee.Params[i], src)
			}
		}
		return
	}
	tr.taintBuiltin(call, v, src)
}

func (tr *tracker) taintYield(call *ssa.CallCommon, src *source) {
	for _, arg := range call.Args {
		yield, ok := arg.(*ssa.Function)
		if mc, isClosure := arg.(*ssa.MakeClosure); isClosure {
			yield, ok = mc.Fn.(*ssa.Function)
		}
		if !ok {
			continue
		}
		for _, p := range yield.Params {
			tr.taint(p, src)
		}
	}
}

// isIterator reports whether t is an iter.Seq or iter.Seq2 shaped function.
func isIterator(t types.Type) bool {
	sig, ok := t.Underlying().(*types.Signature)
	if !ok || sig.Params().Len() != 1 || sig.Results().Len() != 0 {
		return false
	}
	yield, ok := sig.Params().At(0).Type().Underlying().(*types.Signature)
	return ok && yield.Results().Len() == 1 && types.Identical(yield.Results().At(0).Type(), types.Typ[types.Bool])
}

// taintBuiltin taints the result of append when it aliases v or holds
// references.
func (tr *tracker) taintBuiltin(call *ssa.Call, v ssa.Value, src *source) {
	builtin, ok := call.Call.Value.(*ssa.Builtin)
	if ok && builtin.Name() == "append" && (call.Call.Args[0] == v || holdsReferences(call.Type())) {
		tr.taint(call, src)
	}
}

// taintBound taints the variable a binder decodes into.
func (tr *tracker) taintBound(out ssa.Value, src *source) {
	for operand := aliasOf(out); operand != nil; operand = aliasOf(out) {
		out = operand
	}
	if _, ok := out.Type().Underlying().(*types.Pointer); ok {
		tr.taintCells(out, "", nil, src)
	}
}

// leaked returns the source of request data v carries, or nil. A container
// the function created is reported at each write into it instead.
func (tr *tracker) leaked(v ssa.Value) *source {
	if ownContainer(v, make(map[ssa.Value]bool)) {
		return nil
	}
	return tr.val[v]
}

func ownContainer(v ssa.Value, seen map[ssa.Value]bool) bool {
	if seen[v] {
		return true
	}
	seen[v] = true
	switch x := v.(type) {
	case *ssa.Alloc, *ssa.MakeMap, *ssa.MakeSlice, *ssa.MakeChan:
		return true
	case *ssa.Phi:
		for _, edge := range x.Edges {
			if !ownContainer(edge, seen) {
				return false
			}
		}
		return true
	default:
		operand := aliasOf(v)
		return operand != nil && ownContainer(operand, seen)
	}
}
