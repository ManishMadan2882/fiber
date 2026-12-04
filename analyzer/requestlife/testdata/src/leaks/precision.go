package leaks

import (
	"bytes"
	"strings"

	fiber "github.com/gofiber/fiber/v3"
)

var (
	lastSvc *service
	lastAny any
	lastN   int
)

type service struct{ name string }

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

// clonedInPlace overwrites the variable with a copy before the goroutine
// captures it, the fix the documentation recommends.
func clonedInPlace(c fiber.Ctx) error {
	id := c.Params("id")
	id = strings.Clone(id)
	go func() {
		_ = id
	}()
	return nil
}

func clonedInPlaceThenStored(c fiber.Ctx) error {
	tok := c.Get("X-Token")
	tok = strings.Clone(tok)
	func() {
		lastTok = tok
	}()
	return nil
}

// clonedOnOneBranch leaves the original value in the variable on the other
// branch, so the capture is still a leak.
func clonedOnOneBranch(c fiber.Ctx, copyIt bool) error {
	id := c.Params("id")
	if copyIt {
		id = strings.Clone(id)
	}
	go func() { // want `result of \(fiber\.Ctx\)\.Params escapes the handler: captured by a goroutine`
		_ = id
	}()
	return nil
}

// separateFields keeps request data and a service in different fields of
// one variable: only the field holding request data is request-scoped.
func separateFields(c fiber.Ctx, s *service) error {
	var r struct {
		body []byte
		svc  *service
	}
	r.body = c.Body()
	r.svc = s
	lastSvc = r.svc
	lastBody = r.body // want `result of \(fiber\.Ctx\)\.Body escapes the handler: stored in package-level variable lastBody`
	return nil
}

// appCtx is a custom context carrying application state next to the request.
type appCtx struct {
	fiber.Ctx
	svc *service
}

func (a *appCtx) handle() error {
	lastSvc = a.svc
	lastBody = a.Body() // want `result of \(fiber\.Ctx\)\.Body escapes the handler: stored in package-level variable lastBody`
	return nil
}

func genericAccessors(c fiber.Ctx) error {
	lastTok = fiber.Query[string](c, "q") // want `result of fiber\.Query escapes the handler: stored in package-level variable lastTok`
	lastTok = fiber.DomainParam(c, "user") // want `result of fiber\.DomainParam escapes the handler: stored in package-level variable lastTok`
	lastN = fiber.Query[int](c, "n")
	lastAny = fiber.Locals[any](c, "user")
	return nil
}

// substrings returns views into the request buffers: trimming, cutting and
// splitting reslice their input instead of copying it.
func substrings(c fiber.Ctx) error {
	lastTok = strings.TrimPrefix(c.Get("Authorization"), "Bearer ") // want `result of \(fiber\.Ctx\)\.Get escapes the handler: stored in package-level variable lastTok`
	user, _, _ := strings.Cut(c.Get("X-User"), ":")
	lastTok = user // want `result of \(fiber\.Ctx\)\.Get escapes the handler: stored in package-level variable lastTok`
	lastBody = bytes.TrimSpace(c.Body()) // want `result of \(fiber\.Ctx\)\.Body escapes the handler: stored in package-level variable lastBody`
	lastTok = strings.Clone(strings.TrimSpace(c.Get("X-Trace")))
	return nil
}

// ownedCtx uses a context the code obtained itself, as tests do: its
// lifetime is the caller's, so nothing is reported.
func ownedCtx(newCtx func() fiber.Ctx) {
	ctx := newCtx()
	go func() {
		_ = ctx.Body()
	}()
}
