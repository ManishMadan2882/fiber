package leaks

import (
	fiber "github.com/gofiber/fiber/v3"
)

// myCtx is a custom context: embedding fiber.Ctx keeps it a carrier, and the
// promoted request-scoped methods keep their contract.
type myCtx struct {
	fiber.Ctx
}

var lastCustom []byte

func customCtxLeak(c *myCtx) error {
	lastCustom = c.Body() // want `result of \(fiber\.Ctx\)\.Body escapes the handler: stored in package-level variable lastCustom`
	return c.Next()
}

func customCtxCapture(c *myCtx) error {
	go func() { // want `\*leaks\.myCtx escapes the handler: captured by a goroutine`
		_ = c.Params("id")
	}()
	return c.Next()
}

// overridden provides its own Body that detaches the result, which moves the
// method out of the fiber package and out of the analyzer's contract.
type overridden struct {
	fiber.Ctx
}

func (o *overridden) Body() []byte {
	return append([]byte(nil), o.Ctx.Body()...)
}

func overriddenIsSafe(c *overridden) error {
	lastCustom = c.Body()
	return c.Next()
}
