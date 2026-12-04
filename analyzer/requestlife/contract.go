package requestlife

import (
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"
)

const (
	fiberPath    = "github.com/gofiber/fiber/v3"
	fasthttpPath = "github.com/valyala/fasthttp"

	// requestCtxName is the one fasthttp type that is request-scoped by
	// type alone; the other pooled types are tracked by provenance.
	requestCtxName = "RequestCtx"
)

// requestScopedMethods are the fiber.Ctx, fiber.Req and fiber.Res methods
// whose results alias memory the framework reclaims when the handler returns:
// everything that reaches the caller through app.toString, app.GetString or
// app.GetBytes without a copy, which is also the set the Immutable setting
// detaches. Methods that return another request-scoped carrier (Req, Res,
// URI, Request, ...) need no entry: their results are recognized by type.
//
// Test_RequestScopedMethods_MatchFiberAPI walks the real interfaces and fails
// when a data-returning method is neither here nor in retainSafeMethods, so
// new API has to pick a side.
var requestScopedMethods = map[string]bool{
	"AcceptEncoding": true,
	"AcceptLanguage": true,
	"Authorization":  true,
	"Bearer":         true,
	"Body":           true,
	"BodyRaw":        true,
	"BodyStream":     true,
	"Charset":        true,
	"ContentType":    true,
	"Cookies":        true,
	"FormFile":       true,
	"FormValue":      true,
	"Get":            true,
	"GetAll":         true,
	"GetHeaders":     true,
	"GetReqHeaders":  true,
	"GetRespHeader":  true,
	"GetRespHeaders": true,
	"Host":           true,
	"Hostname":       true,
	"IP":             true,
	"IPs":            true,
	"IfNoneMatch":    true,
	"MediaType":      true,
	"MultipartForm":  true,
	"Origin":         true,
	"OriginalURL":    true,
	"Params":         true,
	"Path":           true,
	"Protocol":       true,
	"Queries":        true,
	"Query":          true,
	"Referer":        true,
	"Request":        true,
	requestCtxName:   true,
	"RequestID":      true,
	"Response":       true,
	"Scheme":         true,
	"Subdomains":     true,
	"URI":            true,
	"UserAgent":      true,
}

// retainSafeMethods return data a caller may keep past the handler: the
// implementation detaches it from the request buffers (Method and FullURL
// copy, BaseURL and String build fresh strings, AllCookies, GetCookies and
// CookieNames allocate), hands out app-owned state (App, Route, Endpoint,
// FullPath, MountPath, GetRouteURL) or connection-owned state (LocalAddr,
// RemoteAddr, ClientHelloInfo), or echoes caller-provided data (the Accepts
// family returns one of its offers, Locals and Value return what the caller
// stored, Context returns the caller-set context, Done is always nil). The
// table exists for Test_RequestScopedMethods_MatchFiberAPI; the analyzer
// itself only consults requestScopedMethods.
var retainSafeMethods = map[string]bool{
	"Accepts":                  true,
	"AcceptsCharsets":          true,
	"AcceptsEncodings":         true,
	"AcceptsLanguages":         true,
	"AcceptsLanguagesExtended": true,
	"AllCookies":               true,
	"App":                      true,
	"BaseURL":                  true,
	"ClientHelloInfo":          true,
	"Context":                  true,
	"CookieNames":              true,
	"Done":                     true,
	"Endpoint":                 true,
	"FullPath":                 true,
	"FullURL":                  true,
	"GetCookie":                true,
	"GetCookies":               true,
	"GetRouteURL":              true,
	"LocalAddr":                true,
	"Locals":                   true,
	"Method":                   true,
	"MountPath":                true,
	"Port":                     true,
	"Range":                    true,
	"RemoteAddr":               true,
	"Route":                    true,
	"RouteName":                true,
	"String":                   true, //nolint:usestdlibvars // the String method name, not go/constant.Kind
	"Value":                    true,
}

// fasthttpCarriers are the fasthttp types that are request-scoped wherever
// they appear. Only RequestCtx qualifies: it exists solely as the server's
// per-request context. The other pooled fasthttp types (Request, Response,
// URI, the header types) also back fiber's HTTP client, where the caller
// owns their lifetime, so they are tracked by provenance instead — see
// fasthttpPooled and fasthttpDerived.
var fasthttpCarriers = map[string]bool{
	requestCtxName: true,
}

// fasthttpPooled are the fasthttp types whose methods return views into the
// buffers they own, per fasthttp's zero-copy API contract. A result of such
// a method is request-scoped when the receiver already is: obtained from a
// Ctx accessor or reached from a RequestCtx. The same types acquired
// elsewhere — fiber's HTTP client pools them too — stay untracked, because
// their lifetime is the caller's business.
var fasthttpPooled = map[string]bool{
	"Args":           true,
	"Request":        true,
	requestCtxName:   true,
	"RequestHeader":  true,
	"Response":       true,
	"ResponseHeader": true,
	"URI":            true,
}

// releaseMethods opt a context out of the pooling contract: Abandon keeps the
// context from being returned to the pool and ScheduleReclaim arranges the
// eventual release itself. A function that calls either has taken manual
// control of the request lifetime — the timeout and SSE middlewares are the
// canonical users — so nothing in it is reported.
var releaseMethods = map[string]bool{
	"Abandon":         true,
	"ScheduleReclaim": true,
}

// contract resolves the fiber and fasthttp types the analyzed package can
// see. Interfaces may be nil when the package does not import fiber (it can
// still pass fasthttp values around).
type contract struct {
	pass     *analysis.Pass
	ctx      *types.Interface
	req      *types.Interface
	res      *types.Interface
	fiberPkg *types.Package
	carriers map[types.Type]bool // isCarrier memo; checked once per value
}

// newContract looks fiber up in the package under analysis and its
// (transitive) imports. It returns nil when neither fiber nor fasthttp is
// visible, which lets run skip the package outright.
func newContract(pass *analysis.Pass) *contract {
	c := &contract{pass: pass, carriers: make(map[types.Type]bool)}
	seen := make(map[*types.Package]bool)
	var walk func(pkgs []*types.Package)
	walk = func(pkgs []*types.Package) {
		for _, p := range pkgs {
			if seen[p] {
				continue
			}
			seen[p] = true
			if p.Path() == fiberPath {
				c.fiberPkg = p
				c.ctx = namedInterface(p, "Ctx")
				c.req = namedInterface(p, "Req")
				c.res = namedInterface(p, "Res")
			}
			walk(p.Imports())
		}
	}
	walk(append([]*types.Package{pass.Pkg}, pass.Pkg.Imports()...))
	if c.fiberPkg == nil && !importsFasthttp(seen) {
		return nil
	}
	return c
}

func importsFasthttp(seen map[*types.Package]bool) bool {
	for p := range seen {
		if p.Path() == fasthttpPath {
			return true
		}
	}
	return false
}

func namedInterface(pkg *types.Package, name string) *types.Interface {
	obj, ok := pkg.Scope().Lookup(name).(*types.TypeName)
	if !ok {
		return nil
	}
	iface, ok := obj.Type().Underlying().(*types.Interface)
	if !ok {
		return nil
	}
	return iface
}

// isCarrier reports whether a value of type t is itself request-scoped: it
// grants access to pooled request memory and is reused once the handler
// returns. The fiber interfaces carry unexported methods, so only types from
// the fiber module — custom contexts included — can satisfy them.
func (c *contract) isCarrier(t types.Type) bool {
	if cached, ok := c.carriers[t]; ok {
		return cached
	}
	carrier := isFiberPointer(t, "Bind", "Redirect") || isFasthttpCarrier(t) || c.implementsAny(t)
	c.carriers[t] = carrier
	return carrier
}

func isFasthttpCarrier(t types.Type) bool {
	named := pointee(t)
	if named == nil {
		return false
	}
	obj := named.Obj()
	return obj.Pkg() != nil && obj.Pkg().Path() == fasthttpPath && fasthttpCarriers[obj.Name()]
}

func isFiberPointer(t types.Type, names ...string) bool {
	named := pointee(t)
	if named == nil {
		return false
	}
	obj := named.Obj()
	if obj.Pkg() == nil || obj.Pkg().Path() != fiberPath {
		return false
	}
	for _, name := range names {
		if obj.Name() == name {
			return true
		}
	}
	return false
}

func pointee(t types.Type) *types.Named {
	ptr, ok := t.(*types.Pointer)
	if !ok {
		return nil
	}
	named, ok := ptr.Elem().(*types.Named)
	if !ok {
		return nil
	}
	return named
}

// requestScopedCall reports whether call returns request-scoped data
// regardless of its receiver's provenance, and if so describes the method
// for the diagnostic. Fiber methods match by name against the documented
// contract, but only on receivers that satisfy the fiber interfaces, so an
// unrelated method that shares a name stays out. A custom context overriding
// a method with its own implementation moves the method out of the fiber
// package and is deliberately not matched: the override owns its lifetime
// contract.
func (c *contract) requestScopedCall(call *ssa.CallCommon) (string, bool) {
	callee := calledMethod(call)
	if callee == nil || callee.Pkg() == nil || callee.Pkg().Path() != fiberPath {
		return "", false
	}
	recv := receiverType(call, callee)
	if recv == nil || !requestScopedMethods[callee.Name()] || !c.implementsAny(recv) {
		return "", false
	}
	return methodLabel(recv, callee.Name()), true
}

// fasthttpDerived reports whether call is a pooled-fasthttp method whose
// result aliases the receiver's buffers, with the receiver value and a label
// for the diagnostic. The result is request-scoped only when the receiver
// is, which the taint pass decides; String methods allocate and are exempt.
func fasthttpDerived(call *ssa.CallCommon) (ssa.Value, string, bool) {
	callee := calledMethod(call)
	if callee == nil || callee.Pkg() == nil || callee.Pkg().Path() != fasthttpPath || callee.Name() == "String" { //nolint:usestdlibvars // the String method name, not go/constant.Kind
		return nil, "", false
	}
	recv := receiverType(call, callee)
	named := pointee(recv)
	if named == nil || !fasthttpPooled[named.Obj().Name()] || !aliasableResults(callee) {
		return nil, "", false
	}
	return receiverValue(call), methodLabel(recv, callee.Name()), true
}

// receiverValue returns the ssa value the method is called on.
func receiverValue(call *ssa.CallCommon) ssa.Value {
	if call.IsInvoke() {
		return call.Value
	}
	if len(call.Args) > 0 {
		return call.Args[0]
	}
	return nil
}

// releaseCall reports whether call opts the context out of pooling, see
// releaseMethods.
func releaseCall(call *ssa.CallCommon) bool {
	callee := calledMethod(call)
	if callee == nil || callee.Pkg() == nil || callee.Pkg().Path() != fiberPath {
		return false
	}
	return releaseMethods[callee.Name()]
}

// stateSet reports whether call stores its value argument in the app-lifetime
// fiber State, returning the ssa value that is retained.
func stateSet(call *ssa.CallCommon) (ssa.Value, bool) {
	callee := calledMethod(call)
	if callee == nil || callee.Pkg() == nil || callee.Pkg().Path() != fiberPath || callee.Name() != "Set" {
		return nil, false
	}
	if !isFiberPointer(receiverType(call, callee), "State") {
		return nil, false
	}
	// Static call to (*State).Set: args are receiver, key, value.
	if len(call.Args) == 3 {
		return call.Args[2], true
	}
	return nil, false
}

// postHandlerCallback returns the callback argument of a call that fiber
// invokes after the handler has returned, with a label for the diagnostic.
// SendStreamWriter hands its argument to fasthttp as the response body
// writer, and a Hijack handler takes over the connection once the response is
// sent; the Hijack documentation already forbids touching the pooled Ctx.
func (c *contract) postHandlerCallback(call *ssa.CallCommon) (ssa.Value, string, bool) {
	callee := calledMethod(call)
	if callee == nil || callee.Pkg() == nil || callee.Pkg().Path() != fiberPath {
		return nil, "", false
	}
	if !c.implementsAny(receiverType(call, callee)) {
		return nil, "", false
	}
	switch callee.Name() {
	case "SendStreamWriter":
		if arg, ok := lastArg(call); ok {
			return arg, "a stream writer that runs after the handler returns", true
		}
	case "Hijack":
		if arg, ok := lastArg(call); ok {
			return arg, "a hijack handler that runs after the handler returns", true
		}
	default:
	}
	return nil, "", false
}

func lastArg(call *ssa.CallCommon) (ssa.Value, bool) {
	if len(call.Args) == 0 {
		return nil, false
	}
	return call.Args[len(call.Args)-1], true
}

func (c *contract) implementsAny(recv types.Type) bool {
	if recv == nil {
		return false
	}
	for _, iface := range []*types.Interface{c.ctx, c.req, c.res} {
		if iface != nil && types.Implements(recv, iface) {
			return true
		}
	}
	return false
}

// calledMethod returns the method a call resolves to, both for interface
// invocations and for static calls, or nil for a call through a function
// value.
func calledMethod(call *ssa.CallCommon) *types.Func {
	if call.IsInvoke() {
		return call.Method
	}
	callee := call.StaticCallee()
	if callee == nil {
		return nil
	}
	fn, ok := callee.Object().(*types.Func)
	if !ok {
		return nil
	}
	return fn
}

func receiverType(call *ssa.CallCommon, callee *types.Func) types.Type {
	if call.IsInvoke() {
		return call.Value.Type()
	}
	if recv := callee.Signature().Recv(); recv != nil {
		return recv.Type()
	}
	return nil
}

// aliasableResults reports whether any result of fn can reference memory
// owned by someone else: strings, slices, maps and pointers alias, while pure
// scalars, bools and time values cannot.
func aliasableResults(fn *types.Func) bool {
	results := fn.Signature().Results()
	for i := range results.Len() {
		if aliasable(results.At(i).Type()) {
			return true
		}
	}
	return false
}

// aliasable reports whether a value of type t can hold a reference into the
// request buffers. It is the gate for both taint propagation and reporting:
// a bool or an int copied out of request data carries nothing that goes
// stale.
func aliasable(t types.Type) bool {
	switch u := t.Underlying().(type) {
	case *types.Basic:
		return u.Info()&types.IsString != 0
	case *types.Slice, *types.Map, *types.Chan, *types.Pointer, *types.Interface, *types.Signature:
		return true
	case *types.Array:
		return aliasable(u.Elem())
	case *types.Struct:
		for i := range u.NumFields() {
			if aliasable(u.Field(i).Type()) {
				return true
			}
		}
		return false
	case *types.Tuple:
		for i := range u.Len() {
			if aliasable(u.At(i).Type()) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

// methodLabel renders a method for diagnostics, such as "(fiber.Ctx).Body".
func methodLabel(recv types.Type, name string) string {
	qualifier := func(p *types.Package) string { return p.Name() }
	return "(" + types.TypeString(recv, qualifier) + ")." + name
}

// carrierLabel renders a carrier type for diagnostics, such as "fiber.Ctx".
func carrierLabel(t types.Type) string {
	qualifier := func(p *types.Package) string { return p.Name() }
	return types.TypeString(t, qualifier)
}
