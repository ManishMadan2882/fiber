package requestlife

import (
	"go/token"

	"golang.org/x/tools/go/ssa"
)

// witness explains why a location outlives the handler. name is set for the
// global and captured kinds, label for the callback kind and, for the
// captured kind, the enclosing function. indirect means the location is
// reached through at least one escaped container or pointer rather than
// being the variable itself.
type witness struct {
	name     string
	label    string
	kind     witnessKind
	indirect bool
}

type witnessKind uint8

const (
	escapeGlobal witnessKind = iota
	escapeCaptured
	escapeGoroutine
	escapeState
	escapeCallback
)

func (w *witness) reached() *witness {
	if w.indirect {
		return w
	}
	r := *w
	r.indirect = true
	return &r
}

// sink is a value an instruction moves into a location that outlives the
// handler, and the witness explaining why it does.
type sink struct {
	val  ssa.Value
	w    *witness
	kind sinkKind
}

type sinkKind uint8

const (
	sinkStore sinkKind = iota
	sinkSend
	sinkGo
	sinkState
	sinkCallback
)

// sinks lists the values instr moves into locations known to outlive the
// handler. The escape pass uses it to grow the set of such locations, the
// report scan to find request data reaching them.
func (tr *tracker) sinks(instr ssa.Instruction) []sink {
	switch i := instr.(type) {
	case *ssa.Store:
		if w := tr.addrWitness(i.Addr); w != nil {
			return []sink{{val: i.Val, w: w, kind: sinkStore}}
		}
	case *ssa.MapUpdate:
		if w := tr.containerWitness(i.Map); w != nil {
			return []sink{{val: i.Key, w: w, kind: sinkStore}, {val: i.Value, w: w, kind: sinkStore}}
		}
	case *ssa.Send:
		if w := tr.containerWitness(i.Chan); w != nil {
			return []sink{{val: i.X, w: w, kind: sinkSend}}
		}
	case *ssa.Go:
		w := &witness{kind: escapeGoroutine}
		var out []sink
		for _, v := range goOperands(i.Common()) {
			out = append(out, sink{val: v, w: w, kind: sinkGo})
		}
		return out
	case ssa.CallInstruction:
		return tr.callSinks(i.Common())
	default:
	}
	return nil
}

// callSinks lists the values a call retains: elements copied into an escaped
// slice, keys and values put in the app-lifetime State, and callbacks the
// server runs after the handler returns.
func (tr *tracker) callSinks(call *ssa.CallCommon) []sink {
	if builtin, ok := call.Value.(*ssa.Builtin); ok {
		if builtin.Name() == "copy" && refElements(call.Args[0].Type()) {
			if w := tr.containerWitness(call.Args[0]); w != nil {
				return []sink{{val: call.Args[1], w: w, kind: sinkStore}}
			}
		}
		return nil
	}
	if args, ok := stateSet(call); ok {
		w := &witness{kind: escapeState}
		return []sink{{val: args[0], w: w, kind: sinkState}, {val: args[1], w: w, kind: sinkState}}
	}
	if v, label, ok := tr.c.postHandlerCallback(call); ok {
		return []sink{{val: v, w: &witness{kind: escapeCallback, label: label}, kind: sinkCallback}}
	}
	return nil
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

// findEscapes finds every location that provably outlives the handler:
// package-level variables are escaped by definition, and so are the
// variables a handler closure captures from the function that registers it,
// which live on for as long as the router keeps the closure. The fixpoint
// loop grows the set with whatever the sinks move into escaped locations.
func (tr *tracker) findEscapes() {
	for _, fn := range tr.funcs {
		if !tr.handles(fn) || tr.perRequest(fn.Parent()) || !tr.leaves(fn) {
			continue
		}
		for _, fv := range fn.FreeVars {
			if alloc, ok := tr.canonical(fv).(*ssa.Alloc); ok {
				tr.escapedRoots[alloc] = &witness{kind: escapeCaptured, name: alloc.Comment, label: funcName(alloc.Parent())}
			}
		}
	}
	for changed := true; changed; {
		changed = false
		for _, instr := range tr.instrs {
			for _, s := range tr.sinks(instr) {
				changed = tr.escape(s.val, s.w) || changed
			}
		}
	}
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
	w = w.reached()
	tr.escapedVals[v] = w
	switch x := v.(type) {
	case *ssa.Alloc, *ssa.MakeMap, *ssa.MakeSlice, *ssa.MakeChan, *ssa.FreeVar:
		tr.escapedRoots[tr.canonical(x)] = w
	case *ssa.Phi:
		for _, edge := range x.Edges {
			tr.escape(edge, w)
		}
	case *ssa.FieldAddr, *ssa.IndexAddr:
		// The address of a field or element publishes the variable or
		// container it lies in.
		for _, loc := range tr.locations(x) {
			if _, ok := loc.root.(*ssa.Global); !ok {
				tr.escapedRoots[loc.root] = w
			}
		}
	case *ssa.Call:
		// append stores its arguments in the slice it returns.
		if builtin, ok := x.Call.Value.(*ssa.Builtin); ok && builtin.Name() == "append" {
			for _, arg := range x.Call.Args {
				tr.escape(arg, w)
			}
		}
	default:
		if operand := aliasOf(v); operand != nil {
			tr.escape(operand, w)
		}
	}
	return true
}

// addrWitness explains why writing through addr outlives the handler, or
// returns nil when it does not provably do so.
func (tr *tracker) addrWitness(addr ssa.Value) *witness {
	for _, loc := range tr.locations(addr) {
		var w *witness
		if g, ok := loc.root.(*ssa.Global); ok {
			w = &witness{kind: escapeGlobal, name: globalName(g, tr.c.pkg)}
		} else if w, ok = tr.escapedRoots[loc.root]; !ok {
			continue
		}
		if loc.path == anyPath {
			// The write goes through a pointer loaded from the variable,
			// into memory the variable merely refers to.
			w = w.reached()
		}
		return w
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
