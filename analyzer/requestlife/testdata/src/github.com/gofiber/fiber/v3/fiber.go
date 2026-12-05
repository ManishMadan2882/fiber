// Package fiber is a minimal stub of github.com/gofiber/fiber/v3 for the
// requestlife analyzer tests: analysistest loads testdata in GOPATH mode, so
// the real module is out of reach. The analyzer matches types and methods by
// import path and name, which makes this stub indistinguishable from the real
// package; Test_RequestScopedMethods_MatchFiberAPI in the analyzer package
// keeps the method tables honest against the real API. Like the real
// interfaces, these carry unexported methods so only this package can
// implement them.
package fiber

import (
	"bufio"
	"context"
	"mime/multipart"
	"time"

	"github.com/valyala/fasthttp"
)

type Ctx interface {
	AllCookies() map[string]string
	App() *App
	Abandon()
	Authorization() (string, string)
	BaseURL() string
	Bind() *Bind
	Body() []byte
	BodyRaw() []byte
	CookieNames() []string
	Deadline() (time.Time, bool)
	Done() <-chan struct{}
	Err() error
	FormFile(key string) (*multipart.FileHeader, error)
	FullURL() string
	Get(key string, defaultValue ...string) string
	GetReqHeaders() map[string][]string
	GetRespHeader(key string, defaultValue ...string) string
	Hijack(handler fasthttp.HijackHandler)
	IPs() []string
	Method(override ...string) string
	MultipartForm() (*multipart.Form, error)
	Next() error
	Params(key string, defaultValue ...string) string
	Queries() map[string]string
	Query(key string, defaultValue ...string) string
	Req() Req
	Request() *fasthttp.Request
	RequestCtx() *fasthttp.RequestCtx
	Response() *fasthttp.Response
	ScheduleReclaim(handlerDone <-chan struct{}, cancel context.CancelFunc)
	SendStreamWriter(streamWriter func(*bufio.Writer)) error
	SendString(body string) error
	Value(key any) any
	ctxInternal()
}

type Req interface {
	Body() []byte
	Get(key string, defaultValue ...string) string
	Params(key string, defaultValue ...string) string
	reqInternal()
}

type Res interface {
	GetRespHeader(key string, defaultValue ...string) string
	SendString(body string) error
	resInternal()
}

type App struct {
	state *State
}

func (app *App) State() *State { return app.state }

type State struct {
	dependencies map[string]any
}

func (s *State) Set(key string, value any) { s.dependencies[key] = value }

func (s *State) Get(key string) (any, bool) {
	v, ok := s.dependencies[key]
	return v, ok
}

type Bind struct {
	ctx Ctx
}

func (b *Bind) Header(out any) error { return nil }

func (b *Bind) Query(out any) error { return nil }

func (b *Bind) JSON(out any) error { return nil }

type GenericType interface {
	~string | ~[]byte | ~int
}

func Query[V GenericType](c Ctx, key string, defaultValue ...V) V {
	var v V
	return v
}

func Params[V GenericType](c Ctx, key string, defaultValue ...V) V {
	var v V
	return v
}

func GetReqHeader[V GenericType](c Ctx, key string, defaultValue ...V) V {
	var v V
	return v
}

func DomainParam(c Ctx, key string, defaultValue ...string) string { return "" }

func Locals[V any](c Ctx, key any, value ...V) V {
	var v V
	return v
}
