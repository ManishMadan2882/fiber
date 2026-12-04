// Variables a handler captures from the function registering it outlive
// every request the handler serves.
package leaks

import (
	"strings"

	fiber "github.com/gofiber/fiber/v3"
)

// routes registers a handler that captures variables of the registering
// function: they live as long as the router keeps the handler.
func routes(register func(func(fiber.Ctx) error)) {
	var lastPath string
	seen := map[string]bool{}
	register(func(c fiber.Ctx) error {
		lastPath = c.Params("path") // want `result of \(fiber\.Ctx\)\.Params escapes the handler: stored in variable lastPath captured from routes`
		seen[c.Get("X-Id")] = true  // want `result of \(fiber\.Ctx\)\.Get escapes the handler: stored in variable seen captured from routes`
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

// collectParams calls a closure taking a context in place; it is not a
// handler being registered, so its captures die with the call.
func collectParams(cs []fiber.Ctx) []string {
	var out []string
	each := func(c fiber.Ctx) {
		out = append(out, c.Params("id"))
	}
	for _, c := range cs {
		each(c)
	}
	return out
}
