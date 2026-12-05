// Package fasthttp is a minimal stub of github.com/valyala/fasthttp for the
// requestlife analyzer tests: analysistest loads testdata in GOPATH mode, so
// the real dependency tree is out of reach. Only the shapes the analyzer
// inspects matter — pooled carrier types and methods returning aliasable
// data.
package fasthttp

import (
	"bufio"
	"iter"
	"net"
	"time"
)

type HijackHandler func(c net.Conn)

type StreamWriter func(w *bufio.Writer)

type RequestCtx struct {
	Request  Request
	Response Response
}

func (ctx *RequestCtx) UserAgent() []byte { return nil }

func (ctx *RequestCtx) UserValue(key any) any { return nil }

func (ctx *RequestCtx) RemoteAddr() net.Addr { return nil }

func (ctx *RequestCtx) Time() time.Time { return time.Time{} }

func (ctx *RequestCtx) SetBodyStreamWriter(sw StreamWriter) {}

type Logger interface {
	Printf(format string, args ...any)
}

func (ctx *RequestCtx) Logger() Logger { return nil }

func (ctx *RequestCtx) Hijack(handler HijackHandler) {}

type Request struct {
	Header RequestHeader
}

func (req *Request) Body() []byte { return nil }

func (req *Request) BodyGunzip() ([]byte, error) { return nil, nil }

func (req *Request) URI() *URI { return nil }

func (req *Request) String() string { return "" }

type Response struct {
	Header ResponseHeader
}

func (resp *Response) Body() []byte { return nil }

func (resp *Response) SetBodyStreamWriter(sw StreamWriter) {}

type RequestHeader struct{}

func (h *RequestHeader) Peek(key string) []byte { return nil }

func (h *RequestHeader) AppendBytes(dst []byte) []byte { return dst }

func (h *RequestHeader) All() iter.Seq2[[]byte, []byte] { return nil }

type ResponseHeader struct{}

func (h *ResponseHeader) Peek(key string) []byte { return nil }

type URI struct{}

func (u *URI) Path() []byte { return nil }

type Args struct{}

func (a *Args) Peek(key string) []byte { return nil }
