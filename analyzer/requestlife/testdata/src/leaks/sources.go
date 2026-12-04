// Request data reaches the handler through more than Ctx methods: package
// accessors, views taken by helper functions, iterators and method values.
package leaks

import (
	"bytes"
	"strings"

	fiber "github.com/gofiber/fiber/v3"
	"github.com/gofiber/utils/v2"
)

func genericAccessors(c fiber.Ctx) error {
	lastTok = fiber.Query[string](c, "q")           // want `result of fiber\.Query escapes the handler: stored in package-level variable lastTok`
	lastTok = fiber.DomainParam(c, "user")          // want `result of fiber\.DomainParam escapes the handler: stored in package-level variable lastTok`
	lastBody = fiber.Params[[]byte](c, "id")        // want `result of fiber\.Params escapes the handler: stored in package-level variable lastBody`
	lastTok = fiber.GetReqHeader[string](c, "X-Id") // want `result of fiber\.GetReqHeader escapes the handler: stored in package-level variable lastTok`
	lastN = fiber.Query[int](c, "n")
	lastAny = fiber.Locals[any](c, "user")
	return nil
}

// substrings returns views into the request buffers: trimming, cutting and
// splitting reslice their input instead of copying it.
func substrings(c fiber.Ctx) error {
	lastTok = strings.TrimPrefix(c.Get("Authorization"), "Bearer ") // want `result of \(fiber\.Ctx\)\.Get escapes the handler: stored in package-level variable lastTok`
	user, _, _ := strings.Cut(c.Get("X-User"), ":")
	lastTok = user                       // want `result of \(fiber\.Ctx\)\.Get escapes the handler: stored in package-level variable lastTok`
	lastBody = bytes.TrimSpace(c.Body()) // want `result of \(fiber\.Ctx\)\.Body escapes the handler: stored in package-level variable lastBody`
	lastTok = strings.Clone(strings.TrimSpace(c.Get("X-Trace")))
	return nil
}

func splitIterator(c fiber.Ctx) error {
	for part := range strings.SplitSeq(c.Get("X-List"), ",") {
		lastTok = part // want `result of \(fiber\.Ctx\)\.Get escapes the handler: stored in package-level variable lastTok`
	}
	return nil
}

// utilsViews uses the gofiber/utils helpers that reinterpret or reslice
// their argument instead of copying it.
func utilsViews(c fiber.Ctx) error {
	lastTok = utils.UnsafeString(c.Body())    // want `result of \(fiber\.Ctx\)\.Body escapes the handler: stored in package-level variable lastTok`
	lastTok = utils.Trim(c.Get("X-Pad"), ' ') // want `result of \(fiber\.Ctx\)\.Get escapes the handler: stored in package-level variable lastTok`
	return nil
}

func methodValue(c fiber.Ctx) error {
	body := c.Body
	lastBody = body() // want `result of \(fiber\.Ctx\)\.Body escapes the handler: stored in package-level variable lastBody`
	return nil
}

func bindCarrier(c fiber.Ctx) error {
	lastBind = c.Bind() // want `\*fiber\.Bind escapes the handler: stored in package-level variable lastBind`
	return nil
}

// helperLiteral passes request data to a function literal of the same
// handler, which stores its parameter.
func helperLiteral(c fiber.Ctx) error {
	keep := func(b []byte) {
		lastBody = b // want `result of \(fiber\.Ctx\)\.Body escapes the handler: stored in package-level variable lastBody`
	}
	keep(c.Body())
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
