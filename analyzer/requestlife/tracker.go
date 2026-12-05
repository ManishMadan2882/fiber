package requestlife

import (
	"go/token"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// tracker analyzes one top-level function together with the function
// literals it contains, so values are followed across closure boundaries.
// The escape pass (escape.go) finds the locations that provably outlive the
// handler, the taint pass (taint.go, flow.go) finds everything derived from
// request-scoped data, and the report scan (report.go) looks for the
// instructions that move the latter into the former.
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

	escapedRoots map[ssa.Value]*witness // variables and containers that outlive the handler
	escapedVals  map[ssa.Value]*witness // escaped values with no creating instruction in view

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
		kills:        make(map[ssa.Value]map[*ssa.BasicBlock][]overwrite),
		live:         make(map[cellKey]map[*ssa.BasicBlock]bool),
		escapedRoots: make(map[ssa.Value]*witness),
		escapedVals:  make(map[ssa.Value]*witness),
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

// canonical maps a free variable to the variable it captures, so a variable
// written in a closure and read in its parent — or the other way around — is
// one root.
func (tr *tracker) canonical(v ssa.Value) ssa.Value {
	for {
		next, ok := tr.link[v]
		if !ok {
			return v
		}
		v = next
	}
}

// handles reports whether fn takes a context parameter, which makes it a
// handler, middleware or custom context method.
func (tr *tracker) handles(fn *ssa.Function) bool {
	return slices.ContainsFunc(fn.Params, func(p *ssa.Parameter) bool { return tr.c.isCarrier(p.Type()) })
}

// seeded reports whether the tree has a context parameter, without which it
// holds no request-scoped data to report.
func (tr *tracker) seeded() bool {
	return slices.ContainsFunc(tr.funcs, tr.handles)
}

// perRequest reports whether fn runs once per request: it handles one, or is
// nested in a function that does. The variables of such a function die with
// the request, whatever captures them.
func (tr *tracker) perRequest(fn *ssa.Function) bool {
	for ; fn != nil; fn = fn.Parent() {
		if tr.handles(fn) {
			return true
		}
	}
	return false
}

// leaves reports whether the closure fn is used other than by calling or
// deferring it in place: passed on, returned or stored, as a handler being
// registered is.
func (tr *tracker) leaves(fn *ssa.Function) bool {
	mc := tr.makers[fn]
	if mc == nil || mc.Referrers() == nil {
		return false
	}
	return slices.ContainsFunc(*mc.Referrers(), func(ref ssa.Instruction) bool { return !callsInPlace(mc, ref) })
}

// calledInPlace returns the calls of a closure that is only ever called
// right where it is created, or nil if the closure is used otherwise.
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

func joinPath(step, rest string) string {
	if rest == anyPath {
		return anyPath
	}
	return step + rest
}

// locations resolves the storage locations an address may refer to: the walk
// steps through field and index selection, slicing and pointer loads, and
// follows every edge of a phi, since a leak on one path is still a leak.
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
			walk(x.X, joinPath("[]/", path))
		case *ssa.Slice:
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
