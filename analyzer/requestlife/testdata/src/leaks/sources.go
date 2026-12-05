// Request data reaches the handler through more than Ctx methods: package
// accessors, views taken by helper functions, iterators and method values.
package leaks

import (
	"bytes"
	"maps"
	"slices"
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

// boundValues decodes request strings into variables: the query and header
// binders keep them pointing into the request, JSON decoding copies.
func boundValues(c fiber.Ctx) error {
	m := map[string]string{}
	if err := c.Bind().Query(&m); err != nil {
		return err
	}
	cache = m // want `data bound by \(\*fiber\.Bind\)\.Query escapes the handler: stored in package-level variable cache`
	var h struct{ Token string }
	if err := c.Bind().Header(&h); err != nil {
		return err
	}
	lastTok = h.Token // want `data bound by \(\*fiber\.Bind\)\.Header escapes the handler: stored in package-level variable lastTok`
	var body struct{ Name string }
	if err := c.Bind().JSON(&body); err != nil {
		return err
	}
	lastTok = body.Name
	return nil
}

// shallowClones copies containers of request strings without copying the
// strings themselves.
func shallowClones(c fiber.Ctx) error {
	ids = slices.Clone(c.IPs()) // want `result of \(fiber\.Ctx\)\.IPs escapes the handler: stored in package-level variable ids`
	for k := range maps.Keys(c.Queries()) {
		lastTok = k // want `result of \(fiber\.Ctx\)\.Queries escapes the handler: stored in package-level variable lastTok`
	}
	maps.Copy(cache, c.Queries()) // want `result of \(fiber\.Ctx\)\.Queries escapes the handler: stored in package-level variable cache`
	lastBody = slices.Clone(c.Body())
	return nil
}
