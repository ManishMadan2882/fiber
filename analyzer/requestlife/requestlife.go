package requestlife

import (
	"errors"
	"go/token"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"
)

// Analyzer reports request-scoped Fiber data that escapes its handler.
var Analyzer = &analysis.Analyzer{
	Name:     "requestlife",
	Doc:      doc,
	URL:      "https://docs.gofiber.io/intro#zero-allocation",
	Requires: []*analysis.Analyzer{buildssa.Analyzer},
	Run:      run,
}

const doc = `report request-scoped fiber data that escapes its handler

Values obtained from a fiber.Ctx — the context itself and the strings, byte
slices and maps its request-scoped methods return — alias pooled memory that
Fiber reuses for the next request once the handler returns. The analyzer
reports statically proven paths on which such a value outlives the handler:
stores to package-level variables and to containers reachable from them,
hand-offs to goroutines, writes to the application State, and captures by
stream writers or hijack handlers that run after the handler returns.
Copy the data first (strings.Clone, bytes.Clone) or enable the Immutable
setting; a function that calls Abandon or ScheduleReclaim manages the
request lifetime itself and is not checked.`

var errNoSSA = errors.New("requestlife: buildssa result missing")

func run(pass *analysis.Pass) (any, error) {
	ssaInput, ok := pass.ResultOf[buildssa.Analyzer].(*buildssa.SSA)
	if !ok {
		return nil, errNoSSA
	}
	c := newContract(pass)
	if c == nil {
		return nil, nil //nolint:nilnil // an analyzer without a ResultType returns nil, nil; the package cannot see fiber or fasthttp
	}
	var roots []*ssa.Function
	trees := make(map[*ssa.Function]*tracker)
	for _, fn := range ssaInput.SrcFuncs {
		if fn.Parent() != nil {
			continue // anonymous functions are analyzed with their parent
		}
		roots = append(roots, fn)
		trees[fn] = newTracker(c, fn)
	}
	released := releasedTrees(trees)
	for _, fn := range roots {
		if released[fn] {
			continue
		}
		tr := trees[fn]
		tr.seedEscapes()
		tr.seedTaint()
		report(tr)
	}
	return nil, nil //nolint:nilnil // an analyzer without a ResultType returns nil, nil
}

// releasedTrees finds the functions that opt out of the pooling contract by
// calling Abandon or ScheduleReclaim — directly, or through another function
// of the package, the way the timeout middleware launches its handler
// goroutine in one function and arms the reclaim in another. Those functions
// manage the request lifetime themselves and are not reported on.
func releasedTrees(trees map[*ssa.Function]*tracker) map[*ssa.Function]bool {
	released := make(map[*ssa.Function]bool)
	for fn, tr := range trees {
		if tr.optsOut() {
			released[fn] = true
		}
	}
	for changed := true; changed; {
		changed = false
		for fn, tr := range trees {
			if released[fn] || !tr.callsAny(released) {
				continue
			}
			released[fn] = true
			changed = true
		}
	}
	return released
}

// report scans for the instructions that move request-scoped data into a
// location that outlives the handler and emits one diagnostic per proven
// leak, with the position of the leak and the source of the data.
func report(tr *tracker) {
	r := reporter{tr: tr, seen: make(map[reportKey]bool)}
	for _, instr := range tr.instrs {
		switch i := instr.(type) {
		case *ssa.Store:
			r.store(i.Pos(), tr.taintOf(i.Val), tr.addrWitness(i.Addr))
		case *ssa.MapUpdate:
			w := tr.containerWitness(i.Map)
			r.store(i.Pos(), tr.taintOf(i.Key), w)
			r.store(i.Pos(), tr.taintOf(i.Value), w)
		case *ssa.Send:
			r.send(i.Pos(), tr.taintOf(i.X), tr.containerWitness(i.Chan))
		case *ssa.Go:
			r.goroutine(i)
		case ssa.CallInstruction:
			r.callSinks(i)
		default:
		}
	}
}

type reportKey struct {
	leak   token.Pos
	source token.Pos
}

type reporter struct {
	tr   *tracker
	seen map[reportKey]bool
}

func (r *reporter) store(pos token.Pos, src *source, w *witness) {
	if src == nil || w == nil {
		return
	}
	if w.kind == escapeGlobal && !w.indirect {
		r.emit(pos, src, "stored in package-level variable "+w.name)
		return
	}
	r.emit(pos, src, "stored in "+w.reach())
}

func (r *reporter) send(pos token.Pos, src *source, w *witness) {
	if src == nil || w == nil {
		return
	}
	if w.kind == escapeGlobal {
		r.emit(pos, src, "sent on a channel reachable from package-level variable "+w.name)
		return
	}
	r.emit(pos, src, "sent on a channel in "+w.reach())
}

// goroutine reports request-scoped arguments handed to a go statement and
// request-scoped variables captured by the goroutine's closure.
func (r *reporter) goroutine(g *ssa.Go) {
	call := g.Common()
	for _, v := range goOperands(call) {
		if src := r.tr.taintOf(v); src != nil {
			r.emit(g.Pos(), src, "passed to a goroutine")
		}
	}
	if mc, ok := call.Value.(*ssa.MakeClosure); ok {
		for _, binding := range mc.Bindings {
			if src := r.tr.bindingSource(binding); src != nil {
				r.emit(g.Pos(), src, "captured by a goroutine")
			}
		}
	}
	if src := r.tr.taintOf(call.Value); src != nil && !call.IsInvoke() {
		// A tainted function value: a closure over request data that was
		// stored in a variable before being launched.
		r.emit(g.Pos(), src, "captured by a goroutine")
	}
}

// callSinks reports request-scoped data handed to the retaining calls fiber
// itself provides: State.Set stores for the lifetime of the app, and
// SendStreamWriter and Hijack callbacks run after the handler returns.
func (r *reporter) callSinks(call ssa.CallInstruction) {
	common := call.Common()
	if v, ok := stateSet(common); ok {
		if src := r.tr.taintOf(v); src != nil {
			r.emit(call.Pos(), src, "stored in the application State")
		}
		return
	}
	v, label, ok := r.tr.c.postHandlerCallback(common)
	if !ok {
		return
	}
	if src := r.callbackSource(v); src != nil {
		r.emit(call.Pos(), src, "captured by "+label)
	}
}

func (r *reporter) callbackSource(v ssa.Value) *source {
	if src := r.tr.taintOf(v); src != nil {
		return src
	}
	if mc, ok := v.(*ssa.MakeClosure); ok {
		for _, binding := range mc.Bindings {
			if src := r.tr.bindingSource(binding); src != nil {
				return src
			}
		}
	}
	return nil
}

func (r *reporter) emit(pos token.Pos, src *source, sink string) {
	key := reportKey{leak: pos, source: src.pos}
	if r.seen[key] {
		return
	}
	r.seen[key] = true
	diag := analysis.Diagnostic{
		Pos:     pos,
		Message: src.subject() + " escapes the handler: " + sink,
	}
	if src.pos.IsValid() && src.pos != pos {
		diag.Related = []analysis.RelatedInformation{{Pos: src.pos, Message: "request-scoped value obtained here"}}
	}
	r.tr.c.pass.Report(diag)
}
