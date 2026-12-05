package requestlife

import (
	"go/ast"
	"go/token"
	"strings"
	"unicode"

	"golang.org/x/tools/go/analysis"
)

const ignoreMarker = "requestlife:ignore"

// ignore is a requestlife:ignore marker and the source range it silences:
// the function whose doc comment holds it, the statement it trails, or else
// the statement right after its comment block.
type ignore struct {
	pos      token.Pos
	from, to token.Pos
	used     bool
}

// ignores collects the markers of the package in source order and reports
// those without a reason.
func ignores(pass *analysis.Pass) []*ignore {
	var out []*ignore
	for _, file := range pass.Files {
		var markers []*ast.Comment
		groups := make(map[*ast.Comment]*ast.CommentGroup)
		for _, group := range file.Comments {
			for _, c := range group.List {
				reason, ok := strings.CutPrefix(strings.TrimSpace(strings.TrimPrefix(c.Text, "//")), ignoreMarker)
				switch {
				case !ok || reason != "" && !unicode.IsSpace(rune(reason[0])):
				case strings.TrimSpace(reason) == "":
					pass.Reportf(c.Pos(), "requestlife:ignore needs a reason")
				default:
					markers = append(markers, c)
					groups[c] = group
				}
			}
		}
		if len(markers) > 0 {
			out = append(out, fileIgnores(pass.Fset, file, markers, groups)...)
		}
	}
	return out
}

func fileIgnores(fset *token.FileSet, file *ast.File, markers []*ast.Comment, groups map[*ast.Comment]*ast.CommentGroup) []*ignore {
	docs := make(map[*ast.Comment]ast.Node)
	stmts := make(map[int]ast.Node) // the outermost statement starting on each line
	ast.Inspect(file, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncDecl:
			if n.Doc != nil {
				for _, c := range n.Doc.List {
					docs[c] = n
				}
			}
		case ast.Stmt:
			if _, ok := stmts[fset.Position(n.Pos()).Line]; !ok {
				stmts[fset.Position(n.Pos()).Line] = n
			}
		default:
		}
		return true
	})
	tf := fset.File(file.Pos())
	out := make([]*ignore, 0, len(markers))
	for _, c := range markers {
		m := &ignore{pos: c.Pos()}
		next := tf.Line(groups[c].End()) + 1
		if trailed := stmts[tf.Line(c.Pos())]; trailed != nil && trailed.Pos() < c.Pos() {
			m.from, m.to = trailed.Pos(), trailed.End()
		} else if docs[c] != nil {
			m.from, m.to = docs[c].Pos(), docs[c].End()
		} else if stmts[next] != nil {
			m.from, m.to = stmts[next].Pos(), stmts[next].End()
		}
		out = append(out, m)
	}
	return out
}

// silences reports whether a marker covers pos, and marks the innermost one
// as used.
func silences(markers []*ignore, pos token.Pos) bool {
	var inner *ignore
	for _, m := range markers {
		if m.from <= pos && pos <= m.to && (inner == nil || m.to-m.from < inner.to-inner.from) {
			inner = m
		}
	}
	if inner == nil {
		return false
	}
	inner.used = true
	return true
}
