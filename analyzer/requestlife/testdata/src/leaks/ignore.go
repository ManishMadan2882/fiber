package leaks

import (
	fiber "github.com/gofiber/fiber/v3"
)

var held fiber.Ctx

func ignoredStatement(c fiber.Ctx) error {
	// requestlife:ignore the test reads the released context on purpose
	held = c
	// requestlife:ignore the marker covers the statement after its comment block
	// The context is kept for the next call.
	held = c
	return nil
}

// ignoredFunction holds the context while the handler is still blocked.
//
// requestlife:ignore the handler waits until the context is read
func ignoredFunction(c fiber.Ctx) error {
	ch := make(chan fiber.Ctx, 1)
	go func() { ch <- c }()
	held = <-ch
	return nil
}

func ignoreNeedsReason(c fiber.Ctx) error {
	held = c /* want `fiber\.Ctx escapes the handler: stored in package-level variable held` `requestlife:ignore needs a reason` */ // requestlife:ignore
	return nil
}

func ignoredTrailing(c fiber.Ctx) error {
	held = c // requestlife:ignore	a trailing marker covers its own line
	held = c // want `fiber\.Ctx escapes the handler: stored in package-level variable held`
	return nil
}

// ignoredTwice has a statement marker inside a function marker: the inner one
// silences the leak, so the outer one is stale.
//
// requestlife:ignore the whole function // want `this requestlife:ignore marker silences nothing; delete it`
func ignoredTwice(c fiber.Ctx) error {
	// requestlife:ignore just this statement
	held = c
	return nil
}

func staleIgnore(c fiber.Ctx) error {
	// requestlife:ignore nothing escapes here // want `this requestlife:ignore marker silences nothing; delete it`
	_ = c.Params("id")
	return nil
}
