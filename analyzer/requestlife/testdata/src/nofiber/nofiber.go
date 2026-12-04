// Package nofiber never touches fiber or fasthttp, so the analyzer skips it
// without diagnostics.
package nofiber

var stored []byte

func keep(b []byte) {
	stored = b
}

func launch(s string) {
	go func() { _ = s }()
}
