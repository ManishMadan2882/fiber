// Package fasthttp is a minimal stub of github.com/valyala/fasthttp for the
// requestlife analyzer tests: analysistest loads testdata in GOPATH mode, so
// the real dependency tree is out of reach. Only the shapes the analyzer
// inspects matter — pooled carrier types and methods returning aliasable
// data.
package fasthttp

import (
	"bufio"
	"net"
)

type HijackHandler func(c net.Conn)

type StreamWriter func(w *bufio.Writer)

type RequestCtx struct {
	Request  Request
	Response Response
}

func (ctx *RequestCtx) UserAgent() []byte { return nil }

type Request struct {
	Header RequestHeader
}

func (req *Request) Body() []byte { return nil }

func (req *Request) URI() *URI { return nil }

func (req *Request) String() string { return "" }

type Response struct {
	Header ResponseHeader
}

func (resp *Response) Body() []byte { return nil }

type RequestHeader struct{}

func (h *RequestHeader) Peek(key string) []byte { return nil }

type ResponseHeader struct{}

func (h *ResponseHeader) Peek(key string) []byte { return nil }

type URI struct{}

func (u *URI) Path() []byte { return nil }

type Args struct{}

func (a *Args) Peek(key string) []byte { return nil }
