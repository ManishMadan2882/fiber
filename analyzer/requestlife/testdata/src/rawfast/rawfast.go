// Package rawfast uses fasthttp without fiber: the pooled fasthttp types
// follow the same request lifetime, so their escapes are reported too.
package rawfast

import (
	"bufio"
	"net"
	"time"

	"github.com/valyala/fasthttp"
)

var (
	lastBody []byte
	lastCtx  *fasthttp.RequestCtx
)

func storeBody(ctx *fasthttp.RequestCtx) {
	lastBody = ctx.Request.Body() // want `result of \(\*fasthttp\.Request\)\.Body escapes the handler: stored in package-level variable lastBody`
}

func storeCtx(ctx *fasthttp.RequestCtx) {
	lastCtx = ctx // want `\*fasthttp\.RequestCtx escapes the handler: stored in package-level variable lastCtx`
}

func copied(ctx *fasthttp.RequestCtx) {
	lastBody = []byte(string(ctx.Request.Header.Peek("X-Token")))
}

// clientOwned builds its own Request, as fiber's HTTP client does: without a
// RequestCtx in its provenance the value's lifetime is this function's
// business, so nothing is reported.
func clientOwned() {
	req := &fasthttp.Request{}
	go func() { _ = req.Body() }()
	lastBody = req.Body()
}

var (
	lastAny  any
	lastStr  string
	lastAddr net.Addr
	lastSeen time.Time
)

// detached reads values that do not live in the request buffers: what the
// application stored, connection state, timestamps, and copies.
func detached(ctx *fasthttp.RequestCtx) {
	lastAny = ctx.UserValue("user")
	lastAddr = ctx.RemoteAddr()
	lastSeen = ctx.Time()
	lastBody, _ = ctx.Request.BodyGunzip()
	lastBody = ctx.Request.Header.AppendBytes(nil)
	lastStr = ctx.Request.String()
}

func uriPath(ctx *fasthttp.RequestCtx) {
	lastBody = ctx.Request.URI().Path() // want `result of \(\*fasthttp\.URI\)\.Path escapes the handler: stored in package-level variable lastBody`
}

type aliasedCtx = fasthttp.RequestCtx

func aliased(ctx *aliasedCtx) {
	lastBody = ctx.UserAgent() // want `result of \(\*fasthttp\.RequestCtx\)\.UserAgent escapes the handler: stored in package-level variable lastBody`
}

func headerIterator(ctx *fasthttp.RequestCtx) {
	for _, v := range ctx.Request.Header.All() {
		lastBody = v // want `result of \(\*fasthttp\.RequestHeader\)\.All escapes the handler: stored in package-level variable lastBody`
	}
}

func rawCallbacks(ctx *fasthttp.RequestCtx) {
	ua := ctx.UserAgent()
	ctx.SetBodyStreamWriter(func(w *bufio.Writer) { // want `result of \(\*fasthttp\.RequestCtx\)\.UserAgent escapes the handler: captured by a stream writer that runs after the handler returns`
		_, _ = w.Write(ua)
	})
	ctx.Hijack(func(c net.Conn) { // want `result of \(\*fasthttp\.RequestCtx\)\.UserAgent escapes the handler: captured by a hijack handler that runs after the handler returns`
		_, _ = c.Write(ua)
	})
}

var lastLogger fasthttp.Logger

// keepLogger retains the request's logger, which prints the RequestCtx it
// was obtained from.
func keepLogger(ctx *fasthttp.RequestCtx) {
	lastLogger = ctx.Logger() // want `result of \(\*fasthttp\.RequestCtx\)\.Logger escapes the handler: stored in package-level variable lastLogger`
}
