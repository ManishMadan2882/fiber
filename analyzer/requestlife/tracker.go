package requestlife

import (
	"go/token"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// tracker analyzes a top-level function together with its function literals.
// The escape pass finds the locations that outlive the handler, the taint
// pass finds request data, and report matches the two.
type tracker struct {
	c *contract

	pos    map[ssa.Instruction]int            // index of each instruction in its block
	link   map[ssa.Value]ssa.Value            // free variable -> captured variable in the parent
	makers map[*ssa.Function]*ssa.MakeClosure // closure -> the instruction creating it
	locs   map[ssa.Value][]location           // locations memo

	val      map[ssa.Value]*source     // request-scoped values
	cells    map[ssa.Value][]cellWrite // request-scoped data written into variables and containers
	cellSeen map[cellKey]bool
	loadsAt  map[ssa.Value][]loadAt                        // loads by the root they read
	storesAt map[ssa.Value][]*ssa.Store                    // stores by the root they write
	kills    map[ssa.Value]map[*ssa.BasicBlock][]overwrite // definite writes by root, per block
	live     map[cellKey]map[*ssa.BasicBlock]bool          // blocks a write is live into

	enteredFrom map[enteredKey]map[*ssa.BasicBlock]int // runsAfter memo
	sharedRoots map[ssa.Value]bool                     // shared memo

	escapedRoots map[ssa.Value][]*witness // variables and containers that outlive the handler, by publication point
	escapedVals  map[ssa.Value][]*witness // escaped values, by publication point

	funcs  []*ssa.Function // the top-level function first, then its literals
	instrs []ssa.Instruction
	work   []ssa.Value // taint worklist
}

func newTracker(c *contract, fn *ssa.Function) *tracker {
	tr := &tracker{
		c:            c,
		pos:          make(map[ssa.Instruction]int),
		link:         make(map[ssa.Value]ssa.Value),
		makers:       make(map[*ssa.Function]*ssa.MakeClosure),
		locs:         make(map[ssa.Value][]location),
		val:          make(map[ssa.Value]*source),
		cells:        make(map[ssa.Value][]cellWrite),
		cellSeen:     make(map[cellKey]bool),
		loadsAt:      make(map[ssa.Value][]loadAt),
		storesAt:     make(map[ssa.Value][]*ssa.Store),
		enteredFrom:  make(map[enteredKey]map[*ssa.BasicBlock]int),
		sharedRoots:  make(map[ssa.Value]bool),
		kills:        make(map[ssa.Value]map[*ssa.BasicBlock][]overwrite),
		live:         make(map[cellKey]map[*ssa.BasicBlock]bool),
		escapedRoots: make(map[ssa.Value][]*witness),
		escapedVals:  make(map[ssa.Value][]*witness),
	}
	tr.collect(fn)
	return tr
}

func (tr *tracker) collect(fn *ssa.Function) {
	tr.funcs = append(tr.funcs, fn)
	for _, b := range fn.Blocks {
		for i, instr := range b.Instrs {
			tr.instrs = append(tr.instrs, instr)
			tr.pos[instr] = i
			mc, ok := instr.(*ssa.MakeClosure)
			if !ok {
				continue
			}
			if closure, ok := mc.Fn.(*ssa.Function); ok {
				tr.makers[closure] = mc
				for i, binding := range mc.Bindings {
					tr.link[closure.FreeVars[i]] = binding
				}
			}
		}
	}
	for _, anon := range fn.AnonFuncs {
		tr.collect(anon)
	}
}

// canonical maps a free variable to the variable it captures.
func (tr *tracker) canonical(v ssa.Value) ssa.Value {
	for {
		next, ok := tr.link[v]
		if !ok {
			return v
		}
		v = next
	}
}

// handles reports whether fn takes a context parameter.
func (tr *tracker) handles(fn *ssa.Function) bool {
	return slices.ContainsFunc(fn.Params, func(p *ssa.Parameter) bool { return tr.c.isCarrier(p.Type()) })
}

// seeded reports whether any function of the tree takes a context.
func (tr *tracker) seeded() bool {
	return slices.ContainsFunc(tr.funcs, tr.handles)
}

// perRequest reports whether fn takes a context or is nested in a function
// that does.
func (tr *tracker) perRequest(fn *ssa.Function) bool {
	for ; fn != nil; fn = fn.Parent() {
		if tr.handles(fn) {
			return true
		}
	}
	return false
}

// leaves reports whether the closure fn is used other than by calling it in
// place, as a registered handler is.
func (tr *tracker) leaves(fn *ssa.Function) bool {
	mc := tr.makers[fn]
	if mc == nil || mc.Referrers() == nil {
		return false
	}
	return slices.ContainsFunc(*mc.Referrers(), func(ref ssa.Instruction) bool { return !callsInPlace(mc, ref) })
}

// calledInPlace returns the calls of a closure that is only called where it
// is created, or nil.
func calledInPlace(mc *ssa.MakeClosure) []*ssa.Call {
	if mc.Referrers() == nil {
		return nil
	}
	var calls []*ssa.Call
	for _, ref := range *mc.Referrers() {
		call, ok := ref.(*ssa.Call)
		if !ok || !callsInPlace(mc, ref) {
			return nil
		}
		calls = append(calls, call)
	}
	return calls
}

func callsInPlace(mc *ssa.MakeClosure, ref ssa.Instruction) bool {
	var call *ssa.CallCommon
	switch r := ref.(type) {
	case *ssa.Call:
		call = &r.Call
	case *ssa.Defer:
		call = &r.Call
	default:
		return false
	}
	return call.Value == mc && !slices.Contains(call.Args, ssa.Value(mc))
}

// aliasOf returns the operand whose memory v shares when v merely converts,
// reslices or reboxes it, or nil.
func aliasOf(v ssa.Value) ssa.Value {
	switch x := v.(type) {
	case *ssa.Slice:
		return x.X
	case *ssa.SliceToArrayPointer:
		return x.X
	case *ssa.MakeInterface:
		return x.X
	case *ssa.ChangeInterface:
		return x.X
	case *ssa.ChangeType:
		return x.X
	case *ssa.TypeAssert:
		return x.X
	default:
		return nil
	}
}

// location is a root variable or container and a path into it. A path
// through a pointer load is anyPath. An element step is "[i]/" for a constant
// index and "[]/" for any other.
type location struct {
	root ssa.Value
	path string
}

const anyPath = "?"

// overlaps reports whether two paths into the same root can share memory:
// one contains the other, or either is unknown.
func overlaps(a, b string) bool {
	if a == anyPath || b == anyPath {
		return true
	}
	for a != "" && b != "" {
		var stepA, stepB string
		stepA, a, _ = strings.Cut(a, "/")
		stepB, b, _ = strings.Cut(b, "/")
		if stepA != stepB && stepA != anyIndex && stepB != anyIndex {
			return false
		}
	}
	return true
}

const anyIndex = "[]"

func indexStep(index ssa.Value) string {
	if c, ok := index.(*ssa.Const); ok && c.Value != nil {
		return "[" + c.Value.ExactString() + "]/"
	}
	return anyIndex + "/"
}

func joinPath(step, rest string) string {
	if rest == anyPath {
		return anyPath
	}
	return step + rest
}

// locations resolves the locations addr may refer to, following every phi
// edge.
func (tr *tracker) locations(addr ssa.Value) []location {
	if locs, ok := tr.locs[addr]; ok {
		return locs
	}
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
			walk(x.X, joinPath(indexStep(x.Index), path))
		case *ssa.Slice:
			if low, ok := x.Low.(*ssa.Const); x.Low != nil && (!ok || low.Int64() != 0) {
				// Indices into the slice are shifted from those of x.
				if step, rest, ok := strings.Cut(path, "/"); ok && strings.HasPrefix(step, "[") {
					path = anyIndex + "/" + rest
				}
			}
			walk(x.X, path)
		case *ssa.Phi:
			for _, edge := range x.Edges {
				walk(edge, path)
			}
		default:
			if load, ok := v.(*ssa.UnOp); ok && load.Op == token.MUL {
				walk(load.X, anyPath)
				return
			}
			out = append(out, location{tr.canonical(v), path})
		}
	}
	walk(addr, "")
	tr.locs[addr] = out
	return out
}
