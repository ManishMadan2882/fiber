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
	URL:      "https://docs.gofiber.io/#zero-allocation",
	Requires: []*analysis.Analyzer{buildssa.Analyzer},
	Run:      run,
}

const doc = `report request-scoped fiber data that escapes its handler

Values obtained from a fiber.Ctx — the context itself and the strings, byte
slices and maps its request-scoped methods return — alias pooled memory that
Fiber reuses for the next request once the handler returns. The analyzer
reports statically proven paths on which such a value outlives the handler:
stores to package-level variables, to variables a handler closure captures
from the function registering it, and to containers reachable from either,
hand-offs to goroutines, writes to the application State, and captures by
stream writers or hijack handlers that run after the handler returns.
Copy the data first (strings.Clone, bytes.Clone); the Immutable setting
makes the values safe at run time, but configuration is invisible to the
analyzer. A function that calls Abandon or ScheduleReclaim manages the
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
	var trees []*tracker
	for _, fn := range ssaInput.SrcFuncs {
		if fn.Parent() != nil {
			continue // anonymous functions are analyzed with their parent
		}
		trees = append(trees, newTracker(c, fn))
	}
	released := releasedFuncs(trees)
	for _, tr := range trees {
		if released[tr.funcs[0]] || !tr.seeded() {
			continue
		}
		tr.seedEscapes()
		tr.seedTaint()
		report(tr, released)
	}
	return nil, nil //nolint:nilnil // an analyzer without a ResultType returns nil, nil
}

// releasedFuncs finds the functions that opt out of the pooling contract:
// those calling Abandon or ScheduleReclaim, those calling such a function of
// the package — the timeout middleware launches its handler goroutine in the
// handler closure and arms the reclaim in a helper that closure calls — and
// the closures nested in either. They manage the request lifetime themselves
// and are not reported on.
func releasedFuncs(trees []*tracker) map[*ssa.Function]bool {
	released := make(map[*ssa.Function]bool)
	for changed := true; changed; {
		changed = false
		for _, tr := range trees {
			for _, fn := range tr.funcs {
				if released[fn] || !released[fn.Parent()] && !callsRelease(fn, released) {
					continue
				}
				released[fn] = true
				changed = true
			}
		}
	}
	return released
}

func callsRelease(fn *ssa.Function, released map[*ssa.Function]bool) bool {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			call, ok := instr.(ssa.CallInstruction)
			if !ok {
				continue
			}
			if releaseCall(call.Common()) || released[call.Common().StaticCallee()] {
				return true
			}
		}
	}
	return false
}

// report scans for the instructions that move request-scoped data into a
// location that outlives the handler and emits one diagnostic per proven
// leak, with the position of the leak and the source of the data.
func report(tr *tracker, released map[*ssa.Function]bool) {
	r := reporter{tr: tr, seen: make(map[reportKey]bool)}
	for _, instr := range tr.instrs {
		if released[instr.Parent()] {
			continue
		}
		switch i := instr.(type) {
		case *ssa.Store:
			if !packsVarargs(i) {
				r.store(i.Pos(), tr.leaked(i.Val), tr.addrWitness(i.Addr))
			}
		case *ssa.MapUpdate:
			w := tr.containerWitness(i.Map)
			r.store(i.Pos(), tr.leaked(i.Key), w)
			r.store(i.Pos(), tr.leaked(i.Value), w)
		case *ssa.Send:
			r.send(i.Pos(), tr.leaked(i.X), tr.containerWitness(i.Chan))
		case *ssa.Go:
			r.goroutine(i)
		case ssa.CallInstruction:
			r.callSinks(i)
		default:
		}
	}
}

// packsVarargs reports whether store fills the array behind a variadic
// argument list. The leak, if any, is where the call stores the slice.
func packsVarargs(store *ssa.Store) bool {
	ia, ok := store.Addr.(*ssa.IndexAddr)
	if !ok {
		return false
	}
	alloc, ok := ia.X.(*ssa.Alloc)
	return ok && alloc.Comment == "varargs"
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
	if variable := w.variable(); variable != "" && !w.indirect {
		r.emit(pos, src, "stored in "+variable)
		return
	}
	r.emit(pos, src, "stored in "+w.reach())
}

func (r *reporter) send(pos token.Pos, src *source, w *witness) {
	if src == nil || w == nil {
		return
	}
	if variable := w.variable(); variable != "" {
		r.emit(pos, src, "sent on a channel reachable from "+variable)
		return
	}
	r.emit(pos, src, "sent on a channel in "+w.reach())
}

// goroutine reports request-scoped arguments handed to a go statement and
// request-scoped variables captured by the goroutine's closure.
func (r *reporter) goroutine(g *ssa.Go) {
	call := g.Common()
	for _, v := range goOperands(call) {
		if src := r.tr.leaked(v); src != nil {
			r.emit(g.Pos(), src, "passed to a goroutine")
		}
	}
	if mc, ok := call.Value.(*ssa.MakeClosure); ok {
		for _, binding := range mc.Bindings {
			if src := r.tr.bindingSource(mc, binding); src != nil {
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

// callSinks reports request-scoped data copied into an escaped slice, and
// data handed to the retaining calls fiber itself provides: State.Set stores
// for the lifetime of the app, and SendStreamWriter and Hijack callbacks run
// after the handler returns.
func (r *reporter) callSinks(call ssa.CallInstruction) {
	common := call.Common()
	if builtin, ok := common.Value.(*ssa.Builtin); ok {
		if builtin.Name() == "copy" && refElements(common.Args[0].Type()) {
			r.store(call.Pos(), r.tr.leaked(common.Args[1]), r.tr.containerWitness(common.Args[0]))
		}
		return
	}
	if args, ok := stateSet(common); ok {
		for _, v := range args {
			if src := r.tr.leaked(v); src != nil {
				r.emit(call.Pos(), src, "stored in the application State")
			}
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
			if src := r.tr.bindingSource(mc, binding); src != nil {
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
