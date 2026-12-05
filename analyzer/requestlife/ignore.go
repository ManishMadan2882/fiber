package requestlife

import (
	"go/ast"
	"go/token"
	"strings"

	"golang.org/x/tools/go/analysis"
)

const ignoreMarker = "requestlife:ignore "

// ignore is a requestlife:ignore marker and the source range it silences:
// the function whose doc comment holds it, or else the statement right after
// its comment block.
type ignore struct {
	pos      token.Pos
	from, to token.Pos
	used     bool
}

func ignores(pass *analysis.Pass) []*ignore {
	var out []*ignore
	for _, file := range pass.Files {
		markers := make(map[*ast.Comment]*ast.CommentGroup)
		for _, group := range file.Comments {
			for _, c := range group.List {
				text := strings.TrimSpace(strings.TrimPrefix(c.Text, "//"))
				if reason, ok := strings.CutPrefix(text, ignoreMarker); ok && strings.TrimSpace(reason) != "" {
					markers[c] = group
				}
			}
		}
		if len(markers) > 0 {
			out = append(out, fileIgnores(pass.Fset, file, markers)...)
		}
	}
	return out
}

func fileIgnores(fset *token.FileSet, file *ast.File, markers map[*ast.Comment]*ast.CommentGroup) []*ignore {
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
	for c, group := range markers {
		m := &ignore{pos: c.Pos()}
		line := tf.Line(group.End()) + 1
		switch {
		case docs[c] != nil:
			m.from, m.to = docs[c].Pos(), docs[c].End()
		case stmts[line] != nil:
			m.from, m.to = stmts[line].Pos(), stmts[line].End()
		case line <= tf.LineCount():
			m.from, m.to = tf.LineStart(line), tf.LineStart(line)
			if line < tf.LineCount() {
				m.to = tf.LineStart(line+1) - 1
			}
		default:
		}
		out = append(out, m)
	}
	return out
}

// silences marks and reports whether a marker covers pos.
func silences(markers []*ignore, pos token.Pos) bool {
	for _, m := range markers {
		if m.from <= pos && pos <= m.to {
			m.used = true
			return true
		}
	}
	return false
}
