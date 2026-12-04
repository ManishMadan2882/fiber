package requestlife

import (
	"errors"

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
	c := newContract(pass.Pkg)
	if c == nil {
		return nil, nil //nolint:nilnil // an analyzer without a ResultType returns nil, nil; the package cannot see fiber or fasthttp
	}
	var trees []*tracker
	for _, fn := range ssaInput.SrcFuncs {
		if fn.Parent() != nil {
			continue // function literals are analyzed with their parent
		}
		trees = append(trees, newTracker(c, fn))
	}
	released := releasedFuncs(trees)
	for _, tr := range trees {
		if released[tr.funcs[0]] || !tr.seeded() {
			continue
		}
		tr.findEscapes()
		tr.findTaint()
		report(pass, tr, released)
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
			if ok && (releaseCall(call.Common()) || released[call.Common().StaticCallee()]) {
				return true
			}
		}
	}
	return false
}
