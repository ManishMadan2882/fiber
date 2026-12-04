// Package rawfast uses fasthttp without fiber: the pooled fasthttp types
// follow the same request lifetime, so their escapes are reported too.
package rawfast

import (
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
}
