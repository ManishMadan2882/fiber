package leaks

import (
	fiber "github.com/gofiber/fiber/v3"
)

// abandonedCtx has opted out of the pooling contract the way the timeout and
// SSE middlewares do, so retaining the context is its own responsibility and
// nothing is reported.
func abandonedCtx(c fiber.Ctx) error {
	c.Abandon()
	go func() {
		_ = c.Params("id")
	}()
	lastCtx = c
	return nil
}

// abandonedElsewhere opts out through a helper: the timeout middleware
// launches its goroutine in one function and arms the reclaim in another, so
// the opt-out follows package-local static calls.
func abandonedElsewhere(c fiber.Ctx) error {
	go func() {
		_ = c.Params("id")
	}()
	return takeOver(c)
}

func takeOver(c fiber.Ctx) error {
	c.Abandon()
	return nil
}
