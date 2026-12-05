package requestlife

import (
	"go/token"
	"go/types"

	"golang.org/x/tools/go/ssa"
)

// witness explains why a location outlives the handler. at is where it was
// published, nil if from the start. indirect means it is reached through an
// escaped container or pointer.
type witness struct {
	at       ssa.Instruction
	name     string
	owner    string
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

func (w *witness) publishedAt(at ssa.Instruction) *witness {
	r := *w
	r.indirect = true
	r.at = at
	return &r
}

// sink is a value an instruction moves into a location that outlives the
// handler. pos overrides the instruction's position for select cases.
type sink struct {
	val  ssa.Value
	w    *witness
	pos  token.Pos
	kind sinkKind
}

type sinkKind uint8

const (
	sinkStore   sinkKind = iota
	sinkSend             // sent on a channel
	sinkGo               // passed to a goroutine as an argument
	sinkState            // stored in the application State
	sinkCapture          // carried by a closure a goroutine or callback runs
)

// sinks lists the values instr moves into escaped locations.
func (tr *tracker) sinks(instr ssa.Instruction) []sink {
	switch i := instr.(type) {
	case *ssa.Store:
		if w := tr.addrWitness(i.Addr, i); w != nil {
			return []sink{{val: i.Val, w: w, kind: sinkStore}}
		}
	case *ssa.MapUpdate:
		if w := tr.updateWitness(i); w != nil {
			return []sink{{val: i.Key, w: w, kind: sinkStore}, {val: i.Value, w: w, kind: sinkStore}}
		}
	case *ssa.Send:
		if w := tr.containerWitness(i.Chan); w != nil {
			return []sink{{val: i.X, w: w, kind: sinkSend}}
		}
	case *ssa.Select:
		var out []sink
		for _, st := range i.States {
			if st.Dir != types.SendOnly {
				continue
			}
			if w := tr.containerWitness(st.Chan); w != nil {
				out = append(out, sink{val: st.Send, w: w, pos: st.Pos, kind: sinkSend})
			}
		}
		return out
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

// callSinks lists the values a call retains: copy sources, State entries and
// post-handler callbacks.
func (tr *tracker) callSinks(call *ssa.CallCommon) []sink {
	if copyCall(call) {
		if w := tr.containerWitness(call.Args[0]); w != nil {
			return []sink{{val: call.Args[1], w: w, kind: sinkStore}}
		}
		return nil
	}
	if args, ok := stateSet(call); ok {
		w := &witness{kind: escapeState}
		return []sink{{val: args[0], w: w, kind: sinkState}, {val: args[1], w: w, kind: sinkState}}
	}
	if v, label, ok := tr.c.postHandlerCallback(call); ok {
		return []sink{{val: v, w: &witness{kind: escapeCallback, label: label}, kind: sinkCapture}}
	}
	return nil
}

func goOperands(call *ssa.CallCommon) []ssa.Value {
	operands := call.Args
	if call.IsInvoke() || call.StaticCallee() == nil {
		// The receiver or the function value escapes too.
		operands = append([]ssa.Value{call.Value}, operands...)
	}
	return operands
}

// findEscapes finds the locations that outlive the handler: globals, the
// variables a registered handler closure captures, and whatever the sinks
// move into those.
func (tr *tracker) findEscapes() {
	tr.indexAccesses()
	for _, fn := range tr.funcs {
		if !tr.handles(fn) || tr.perRequest(fn.Parent()) || !tr.leaves(fn) {
			continue
		}
		for _, fv := range fn.FreeVars {
			if alloc, ok := tr.canonical(fv).(*ssa.Alloc); ok {
				tr.escapedRoots[alloc] = []*witness{{kind: escapeCaptured, name: alloc.Comment, owner: funcName(alloc.Parent())}}
			}
		}
	}
	for changed := true; changed; {
		changed = false
		for _, instr := range tr.instrs {
			for _, s := range tr.sinks(instr) {
				changed = tr.escape(s.val, s.w.publishedAt(instr)) || changed
			}
		}
	}
}

// escape marks v as escaped at w.at and walks back to the variables and
// containers it aliases, reporting whether that is new. Closure bindings are
// not followed: the goroutine and callback reports cover them.
func (tr *tracker) escape(v ssa.Value, w *witness) bool {
	if !addWitness(tr.escapedVals, v, w) {
		return false
	}
	switch x := v.(type) {
	case *ssa.Alloc, *ssa.MakeMap, *ssa.MakeSlice, *ssa.MakeChan, *ssa.FreeVar:
		addWitness(tr.escapedRoots, tr.canonical(x), w)
	case *ssa.Phi:
		for _, edge := range x.Edges {
			tr.escape(edge, w)
		}
	case *ssa.FieldAddr, *ssa.IndexAddr:
		for _, loc := range tr.locations(x) {
			if _, ok := loc.root.(*ssa.Global); !ok {
				addWitness(tr.escapedRoots, loc.root, w)
			}
		}
	case *ssa.UnOp:
		if x.Op == token.MUL {
			tr.escapeCopy(x, w)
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

// addWitness records w for v unless v already escaped at the same point or
// from the start.
func addWitness(m map[ssa.Value][]*witness, v ssa.Value, w *witness) bool {
	for _, old := range m[v] {
		if old.at == nil || old.at == w.at {
			return false
		}
	}
	m[v] = append(m[v], w)
	return true
}

// escapeCopy escapes the values stored in a local variable when a copy of it
// escapes.
func (tr *tracker) escapeCopy(load *ssa.UnOp, w *witness) {
	for _, loc := range tr.locations(load.X) {
		if _, ok := loc.root.(*ssa.Alloc); !ok || loc.path == anyPath {
			continue
		}
		for _, store := range tr.storesAt[loc.root] {
			for _, at := range tr.locations(store.Addr) {
				if at.root != loc.root || !overlaps(at.path, loc.path) {
					continue
				}
				write := cellWrite{path: at.path}
				if tr.definite(store, at) {
					write.store = store
				}
				if tr.visible(write, load, loc.root) {
					tr.escape(store.Val, w.publishedAt(load))
				}
			}
		}
	}
}

// addrWitness returns why a write through addr outlives the handler, or nil.
// A store into a variable published later must pass published.
func (tr *tracker) addrWitness(addr ssa.Value, store *ssa.Store) *witness {
	for _, loc := range tr.locations(addr) {
		ws := tr.escapedRoots[loc.root]
		if g, ok := loc.root.(*ssa.Global); ok {
			ws = []*witness{{kind: escapeGlobal, name: globalName(g, tr.c.pkg)}}
		}
		for _, w := range ws {
			if store != nil && !tr.published(store, loc, w.at) {
				continue
			}
			if loc.path == anyPath {
				// A write through a pointer loaded from the variable.
				return w.reached()
			}
			return w
		}
	}
	return nil
}

// updateWitness returns why the entry u writes outlives the handler, or nil.
// An update of a constant key must pass published.
func (tr *tracker) updateWitness(u *ssa.MapUpdate) *witness {
	loc, constant := tr.updateLocation(u)
	for _, w := range tr.containerWitnesses(u.Map) {
		if !constant || tr.published(u, loc, w.at) {
			return w
		}
	}
	return nil
}

// containerWitness returns why the contents of a container outlive the
// handler, or nil.
func (tr *tracker) containerWitness(v ssa.Value) *witness {
	if ws := tr.containerWitnesses(v); len(ws) > 0 {
		return ws[0]
	}
	return nil
}

func (tr *tracker) containerWitnesses(v ssa.Value) []*witness {
	if ws := tr.escapedVals[v]; len(ws) > 0 {
		return ws
	}
	if ws := tr.escapedRoots[tr.canonical(v)]; len(ws) > 0 {
		return ws
	}
	if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
		if w := tr.addrWitness(load.X, nil); w != nil {
			return []*witness{w}
		}
	}
	return nil
}
