package requestlife

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/analysistest"
	"golang.org/x/tools/go/analysis/checker"
	"golang.org/x/tools/go/packages"
)

func Test_Analyzer(t *testing.T) {
	t.Parallel()
	analysistest.Run(t, analysistest.TestData(), Analyzer, "leaks", "rawfast", "nofiber")
}

// Test_Fiber_HasNoFindings runs the analyzer over the fiber module, tests
// included, so a leak or a stale requestlife:ignore marker fails CI.
func Test_Fiber_HasNoFindings(t *testing.T) {
	t.Parallel()
	findings, err := fiberFindings()
	require.NoError(t, err)
	for _, f := range findings {
		t.Error(f)
	}
	if len(findings) > 0 {
		t.Log("copy the data (utils.CopyString, strings.Clone) or add // requestlife:ignore <reason>")
	}
}

var errLoad = errors.New("the fiber module has errors")

// fiberFindings is shared by every run of a -count loop. It stats each
// source file so the test cache, which cannot see what go list reads, is
// invalidated by any change.
var fiberFindings = sync.OnceValues(func() ([]string, error) {
	const root = "../.."
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || path == root {
			return err
		}
		if d.IsDir() && (d.Name() == "testdata" || strings.HasPrefix(d.Name(), ".") || strings.HasPrefix(d.Name(), "_")) {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		if _, err := os.Stat(path); err != nil {
			return fmt.Errorf("stat %s: %w", path, err)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk the module: %w", err)
	}
	pkgs, err := packages.Load(&packages.Config{Mode: packages.LoadAllSyntax, Tests: true, Dir: root}, "./...")
	if err != nil {
		return nil, fmt.Errorf("load the module: %w", err)
	}
	if packages.PrintErrors(pkgs) > 0 {
		return nil, errLoad
	}
	graph, err := checker.Analyze([]*analysis.Analyzer{Analyzer}, pkgs, nil)
	if err != nil {
		return nil, fmt.Errorf("analyze the module: %w", err)
	}
	var findings []string
	for act := range graph.All() {
		if act.Analyzer != Analyzer {
			continue
		}
		for _, d := range act.Diagnostics {
			// A file of a package is analyzed again with its tests.
			f := act.Package.Fset.Position(d.Pos).String() + ": " + d.Message
			if !slices.Contains(findings, f) {
				findings = append(findings, f)
			}
		}
	}
	slices.Sort(findings)
	return findings, nil
})
