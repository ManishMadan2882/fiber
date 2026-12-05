// Package leaks exercises every escape path the requestlife analyzer proves,
// and the copies and request-scoped uses it must stay quiet about.
package leaks

import (
	"mime/multipart"
	"strings"

	fiber "github.com/gofiber/fiber/v3"
)

var (
	lastBody    []byte
	lastCtx     fiber.Ctx
	lastTok     string
	lastN       int
	lastAny     any
	lastRef     ref
	lastUser    *user
	users       []*user
	sink        any
	cache       = map[string]string{}
	registry    struct{ body []byte }
	ids         []string
	saved       *record
	savedRecord record
	entries     []*entry
	holders     []*holder
	holderPtr   *holder
	lastStrPtr  *string
	lastArr     *[4]byte
	lastForm    *multipart.Form
	lastFiles   []*multipart.FileHeader
	lastBind    *fiber.Bind
	lastSvc     *service
	lastCustom  []byte
	firstID     string
	tokenCh     = make(chan string, 1)
)

type record struct {
	body []byte
}

type entry struct {
	name string
}

type holder struct {
	v string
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

func rangeOverQueries(c fiber.Ctx) error {
	for k, v := range c.Queries() {
		cache[k] = v // want `result of \(fiber\.Ctx\)\.Queries escapes the handler: stored in package-level variable cache`
	}
	for name := range c.GetReqHeaders() {
		ids = append(ids, name) // want `result of \(fiber\.Ctx\)\.GetReqHeaders escapes the handler: stored in package-level variable ids`
	}
	return nil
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
	// Uploaded files live in temporary storage removed with the request.
	lastFiles = form.File["upload"] // want `result of \(fiber\.Ctx\)\.MultipartForm escapes the handler: stored in package-level variable lastFiles`
	file, err := c.FormFile("upload")
	if err != nil {
		return err
	}
	lastTok = file.Filename
	return c.Next()
}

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

func fieldAddressPublished(c fiber.Ctx) error {
	var h holder
	lastStrPtr = &h.v
	h.v = c.Get("X-Value") // want `result of \(fiber\.Ctx\)\.Get escapes the handler: stored in memory reachable from package-level variable lastStrPtr`
	return nil
}

func arrayPointer(c fiber.Ctx) error {
	lastArr = (*[4]byte)(c.Body()) // want `result of \(fiber\.Ctx\)\.Body escapes the handler: stored in package-level variable lastArr`
	return nil
}

// publishMapFirst publishes the map before filling it: the leak is the
// write, reported once.
func publishMapFirst(c fiber.Ctx) error {
	m := map[string]string{}
	cache = m
	m["id"] = c.Get("X-Id") // want `result of \(fiber\.Ctx\)\.Get escapes the handler: stored in memory reachable from package-level variable cache`
	return nil
}

func copyIntoGlobal(c fiber.Ctx) error {
	copy(ids, strings.Split(c.Get("X-Ids"), ",")) // want `result of \(fiber\.Ctx\)\.Get escapes the handler: stored in package-level variable ids`
	return nil
}

// copyLocalThenFill copies its own slice into a package-level one before
// filling the shared elements.
func copyLocalThenFill(c fiber.Ctx) error {
	local := []*holder{{}}
	copy(holders, local)
	local[0].v = c.Get("X-Value") // want `result of \(fiber\.Ctx\)\.Get escapes the handler: stored in memory reachable from package-level variable holders`
	return nil
}

type ref struct{ p *string }

// pointerInCopy copies a struct value whose field points at a local holding
// request data.
func pointerInCopy(c fiber.Ctx) error {
	s := c.Params("id") // want `result of \(fiber\.Ctx\)\.Params escapes the handler: stored in memory reachable from package-level variable lastRef`
	lastRef = ref{p: &s}
	return nil
}
