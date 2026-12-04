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

func reclaimScheduled(c fiber.Ctx) error {
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = c.Params("id")
	}()
	c.ScheduleReclaim(done, func() {})
	return nil
}

// siblingHandlers declares two handlers in one function: the first opts out
// of the pooling contract, which says nothing about the second.
func siblingHandlers() []func(fiber.Ctx) error {
	return []func(fiber.Ctx) error{
		func(c fiber.Ctx) error {
			c.Abandon()
			lastCtx = c
			return nil
		},
		func(c fiber.Ctx) error {
			lastBody = c.Body() // want `result of \(fiber\.Ctx\)\.Body escapes the handler: stored in package-level variable lastBody`
			return nil
		},
	}
}
