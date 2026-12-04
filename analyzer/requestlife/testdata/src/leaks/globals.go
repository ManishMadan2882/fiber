// Package leaks exercises every escape path the requestlife analyzer proves,
// and the copies and request-scoped uses it must stay quiet about.
package leaks

import (
	"mime/multipart"

	fiber "github.com/gofiber/fiber/v3"
)

var (
	lastBody []byte
	lastCtx  fiber.Ctx
	lastTok  string
	sink     any
	cache    = map[string]string{}
	registry struct{ body []byte }
	ids      []string
	saved    *record
	lastForm *multipart.Form
)

type record struct {
	body []byte
}

func storeBody(c fiber.Ctx) error {
	lastBody = c.Body() // want `result of \(fiber\.Ctx\)\.Body escapes the handler: stored in package-level variable lastBody`
	return c.Next()
}

func storeCtx(c fiber.Ctx) error {
	lastCtx = c // want `fiber\.Ctx escapes the handler: stored in package-level variable lastCtx`
	return c.Next()
}

func storeCtxAsAny(c fiber.Ctx) error {
	sink = c // want `fiber\.Ctx escapes the handler: stored in package-level variable sink`
	return c.Next()
}

func storeViaLocal(c fiber.Ctx) error {
	b := c.Body()
	lastBody = b // want `result of \(fiber\.Ctx\)\.Body escapes the handler: stored in package-level variable lastBody`
	return c.Next()
}

func storeField(c fiber.Ctx) error {
	registry.body = c.BodyRaw() // want `result of \(fiber\.Ctx\)\.BodyRaw escapes the handler: stored in package-level variable registry`
	return c.Next()
}

func storeMapEntry(c fiber.Ctx) error {
	cache[c.Params("k")] = c.Query("v") // want `result of \(fiber\.Ctx\)\.Params escapes the handler: stored in package-level variable cache` `result of \(fiber\.Ctx\)\.Query escapes the handler: stored in package-level variable cache`
	return c.Next()
}

func appendToGlobal(c fiber.Ctx) error {
	ids = append(ids, c.Params("id")) // want `result of \(fiber\.Ctx\)\.Params escapes the handler: stored in package-level variable ids`
	return c.Next()
}

func storeTupleHalf(c fiber.Ctx) error {
	_, credentials := c.Authorization()
	lastTok = credentials // want `result of \(fiber\.Ctx\)\.Authorization escapes the handler: stored in package-level variable lastTok`
	return c.Next()
}

// structEscape shows order independence: the record is published first and
// filled with request data afterwards, which is just as much a leak.
func structEscape(c fiber.Ctx) error {
	var r record
	saved = &r
	r.body = c.Body() // want `result of \(fiber\.Ctx\)\.Body escapes the handler: stored in memory reachable from package-level variable saved`
	return c.Next()
}

func storeThroughReq(c fiber.Ctx) error {
	lastBody = c.Req().Body() // want `result of \(fiber\.Req\)\.Body escapes the handler: stored in package-level variable lastBody`
	return c.Next()
}

func storeRespHeader(c fiber.Ctx) error {
	lastTok = c.GetRespHeader("X-Request-ID") // want `result of \(fiber\.Ctx\)\.GetRespHeader escapes the handler: stored in package-level variable lastTok`
	return c.Next()
}

func storeFasthttp(c fiber.Ctx) error {
	lastBody = c.Request().Body() // want `result of \(\*fasthttp\.Request\)\.Body escapes the handler: stored in package-level variable lastBody`
	return c.Next()
}

func storeMultipart(c fiber.Ctx) error {
	form, err := c.MultipartForm()
	if err != nil {
		return err
	}
	lastForm = form // want `result of \(fiber\.Ctx\)\.MultipartForm escapes the handler: stored in package-level variable lastForm`
	// mime/multipart parses names and values into memory of their own.
	lastTok = form.Value["token"][0]
	file, err := c.FormFile("upload")
	if err != nil {
		return err
	}
	lastTok = file.Filename
	return c.Next()
}
