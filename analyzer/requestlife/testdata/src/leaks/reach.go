package leaks

import (
	"bufio"
	"bytes"
	"strings"

	fiber "github.com/gofiber/fiber/v3"
)

type entry struct {
	name string
}

type holder struct {
	v string
}

var (
	entries     []*entry
	holders     []*holder
	holderPtr   *holder
	savedRecord record
	lastArr     *[4]byte
)

// appendPointer publishes request data through a pointer appended to a
// package-level slice.
func appendPointer(c fiber.Ctx) error {
	entries = append(entries, &entry{name: c.Get("X-Name")}) // want `result of \(fiber\.Ctx\)\.Get escapes the handler: stored in memory reachable from package-level variable entries`
	h := &holder{}
	h.v = c.Get("X-Value") // want `result of \(fiber\.Ctx\)\.Get escapes the handler: stored in memory reachable from package-level variable holders`
	holders = append(holders, h)
	return nil
}

// throughLoadedPointer writes into the memory a package-level pointer refers
// to, not into the variable itself.
func throughLoadedPointer(c fiber.Ctx) error {
	p := holderPtr
	p.v = c.Get("X-Value") // want `result of \(fiber\.Ctx\)\.Get escapes the handler: stored in memory reachable from package-level variable holderPtr`
	return nil
}

// routes registers a handler that captures variables of the registering
// function: they live as long as the router keeps the handler.
func routes(register func(func(fiber.Ctx) error)) {
	var lastPath string
	seen := map[string]bool{}
	register(func(c fiber.Ctx) error {
		lastPath = c.Params("path") // want `result of \(fiber\.Ctx\)\.Params escapes the handler: stored in variable lastPath captured from routes`
		seen[c.Get("X-Id")] = true // want `result of \(fiber\.Ctx\)\.Get escapes the handler: stored in variable seen captured from routes`
		lastPath = strings.Clone(c.Params("path"))
		return nil
	})
	_ = lastPath
}

// perRequestCapture captures a variable of the handler itself, which dies
// with the request.
func perRequestCapture(c fiber.Ctx) error {
	var name string
	inner := func(c2 fiber.Ctx) error {
		name = c2.Params("name")
		return nil
	}
	if err := inner(c); err != nil {
		return err
	}
	return c.SendString(name)
}

func fieldClonedInPlace(c fiber.Ctx) error {
	var r record
	r.body = c.Body()
	r.body = bytes.Clone(r.body)
	savedRecord = r
	return nil
}

func arrayPointer(c fiber.Ctx) error {
	lastArr = (*[4]byte)(c.Body()) // want `result of \(fiber\.Ctx\)\.Body escapes the handler: stored in package-level variable lastArr`
	return nil
}

func methodValue(c fiber.Ctx) error {
	body := c.Body
	lastBody = body() // want `result of \(fiber\.Ctx\)\.Body escapes the handler: stored in package-level variable lastBody`
	return nil
}

func responseStreamWriter(c fiber.Ctx) error {
	id := c.Get("X-Request-ID")
	c.Response().SetBodyStreamWriter(func(w *bufio.Writer) { // want `result of \(fiber\.Ctx\)\.Get escapes the handler: captured by a stream writer that runs after the handler returns`
		_, _ = w.WriteString(id)
	})
	return nil
}
