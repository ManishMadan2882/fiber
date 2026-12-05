package requestlife

import (
	"go/token"
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"
)

// report scans for the instructions that move request-scoped data into a
// location that outlives the handler and emits one diagnostic per proven
// leak, with the position of the leak and the source of the data.
func report(pass *analysis.Pass, tr *tracker, released map[*ssa.Function]bool) {
	r := reporter{pass: pass, seen: make(map[reportKey]bool)}
	for _, instr := range tr.instrs {
		if released[instr.Parent()] {
			continue
		}
		if store, ok := instr.(*ssa.Store); ok && packsVarargs(store) {
			continue // the call storing the slice is where the leak shows
		}
		for _, s := range tr.sinks(instr) {
			pos := instr.Pos()
			if s.pos.IsValid() {
				pos = s.pos
			}
			r.emit(pos, tr.leaked(s.val), s)
		}
		// Closures handed to a goroutine or a post-handler callback carry
		// the variables they capture along.
		switch i := instr.(type) {
		case *ssa.Go:
			if !i.Call.IsInvoke() {
				r.emit(i.Pos(), tr.closureSource(i.Call.Value), sink{w: &witness{kind: escapeGoroutine}, kind: sinkCapture})
			}
		case ssa.CallInstruction:
			if v, label, ok := tr.c.postHandlerCallback(i.Common()); ok {
				r.emit(i.Pos(), tr.closureSource(v), sink{w: &witness{kind: escapeCallback, label: label}, kind: sinkCapture})
			}
		default:
		}
	}
}

// packsVarargs reports whether store fills the array behind a variadic
// argument list.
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
	pass *analysis.Pass
	seen map[reportKey]bool
}

func (r *reporter) emit(pos token.Pos, src *source, s sink) {
	if src == nil {
		return
	}
	key := reportKey{leak: pos, source: src.pos}
	if r.seen[key] {
		return
	}
	r.seen[key] = true
	diag := analysis.Diagnostic{
		Pos:     pos,
		Message: src.subject() + " escapes the handler: " + s.describe(),
	}
	if src.pos.IsValid() && src.pos != pos {
		diag.Related = []analysis.RelatedInformation{{Pos: src.pos, Message: "request-scoped value obtained here"}}
	}
	r.pass.Report(diag)
}

// describe renders how the sink moves the value out of the handler.
func (s sink) describe() string {
	w := s.w
	switch s.kind {
	case sinkStore:
		if variable := w.variable(); variable != "" && !w.indirect {
			return "stored in " + variable
		}
		return "stored in " + w.reach()
	case sinkSend:
		switch {
		case w.variable() != "":
			return "sent on a channel reachable from " + w.variable()
		case w.kind == escapeGoroutine:
			return "sent on a channel shared with a goroutine"
		default:
			return "sent on a channel in " + w.reach()
		}
	case sinkGo:
		return "passed to a goroutine"
	case sinkState:
		return "stored in the application State"
	case sinkCapture:
		if w.kind == escapeGoroutine {
			return "captured by a goroutine"
		}
		return "captured by " + w.label
	default:
		return ""
	}
}

// variable renders a witness that names a variable, or "" for the kinds
// that do not.
func (w *witness) variable() string {
	switch w.kind {
	case escapeGlobal:
		return "package-level variable " + w.name
	case escapeCaptured:
		return "variable " + w.name + " captured from " + w.owner
	default:
		return ""
	}
}

// reach renders the witness as a clause describing memory the sink location
// is part of, for leaks that go through an escaped container.
func (w *witness) reach() string {
	switch w.kind {
	case escapeGlobal, escapeCaptured:
		return "memory reachable from " + w.variable()
	case escapeGoroutine:
		return "memory captured by a goroutine"
	case escapeState:
		return "memory retained by the application State"
	default:
		return "memory captured by " + w.label
	}
}

// funcName renders a function for diagnostics: its name, or for a function
// literal the named function it appears in.
func funcName(fn *ssa.Function) string {
	if fn.Parent() == nil {
		return fn.Name()
	}
	for fn.Parent() != nil {
		fn = fn.Parent()
	}
	return "a function literal in " + fn.Name()
}

func globalName(g *ssa.Global, from *types.Package) string {
	if g.Pkg != nil && g.Pkg.Pkg != from {
		return g.Pkg.Pkg.Name() + "." + g.Name()
	}
	return g.Name()
}
