package requestlife

import (
	"go/types"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"
)

const (
	fiberPath        = "github.com/gofiber/fiber/v3"
	fasthttpPath     = "github.com/valyala/fasthttp"
	utilsPath        = "github.com/gofiber/utils/v2"
	utilsStringsPath = "github.com/gofiber/utils/v2/strings"

	// requestCtxName is the one fasthttp type that is request-scoped by
	// type alone; the other pooled types are tracked by provenance.
	requestCtxName = "RequestCtx"
	responseName   = "Response"
	hijackName     = "Hijack"
)

// requestScopedMethods are the fiber.Ctx, fiber.Req and fiber.Res methods
// whose results alias memory the framework reclaims when the handler returns:
// everything that reaches the caller through app.toString, app.GetString or
// app.GetBytes without a copy, which is also the set the Immutable setting
// detaches. Request, Response, RequestCtx and URI hand out the underlying
// fasthttp objects, whose own methods return views into the same buffers.
// Accessors returning another fiber carrier (Req, Res) need no entry: a
// carrier obtained from a request-scoped value is request-scoped by type.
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
	responseName:     true,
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

// requestScopedFuncs are the fiber package functions that take the Ctx as
// their first argument and return request memory. The generic accessors
// return the string they read unchanged when V is string or []byte, and
// DomainParam returns labels of the request host.
var requestScopedFuncs = map[string]bool{
	"DomainParam":  true,
	"GetReqHeader": true,
	"Params":       true,
	"Query":        true,
}

// retainSafeFuncs are the fiber package functions taking the Ctx that return
// data a caller may keep: Locals returns what the caller stored. Like
// retainSafeMethods, the table exists for the API ratchet test.
var retainSafeFuncs = map[string]bool{
	"Locals": true,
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
	responseName:     true,
	"ResponseHeader": true,
	"URI":            true,
}

// fasthttpDetached are the methods of the pooled fasthttp types whose results
// do not point into the receiver's buffers: connection-owned state, values
// the caller stored, and freshly decompressed bodies. String allocates, and
// the Append methods copy into the caller's slice.
var fasthttpDetached = map[string]bool{
	"BodyGunzip":            true,
	"BodyGunzipWithLimit":   true,
	"BodyInflate":           true,
	"BodyInflateWithLimit":  true,
	"BodyUnbrotli":          true,
	"BodyUnbrotliWithLimit": true,
	"BodyUnzstd":            true,
	"BodyUnzstdWithLimit":   true,
	"Conn":                  true,
	"Done":                  true,
	"LocalAddr":             true,
	"LocalIP":               true,
	"RemoteAddr":            true,
	"RemoteIP":              true,
	"String":                true, //nolint:usestdlibvars // the String method name, not go/constant.Kind
	"TLSConnectionState":    true,
	"UserValue":             true,
	"UserValueBytes":        true,
	"Value":                 true,
}

// substringFuncs return a view into their first argument instead of a copy:
// trimming, cutting and splitting reslice it, the case conversions return it
// unchanged when there is nothing to convert, and the unsafe conversions
// reinterpret it in place. Their results stay request-scoped.
var substringFuncs = map[string]map[string]bool{
	"bytes":          nameSet(reslicers),
	"strings":        nameSet(reslicers, caseConverters, []string{"Replace", "ReplaceAll"}),
	utilsPath:        nameSet(caseConverters, []string{"CutByte", "SplitHostPort", "SplitTrimSeq", "Trim", "TrimLeft", "TrimRight", "TrimSpace", "UnsafeBytes", "UnsafeString"}),
	utilsStringsPath: nameSet(caseConverters, []string{"UnsafeToLower", "UnsafeToUpper"}),
}

// reslicers are the trimming, cutting and splitting functions the strings
// and bytes packages share.
var reslicers = []string{
	"Cut", "CutPrefix", "CutSuffix", "Fields", "FieldsFunc", "FieldsFuncSeq", "FieldsSeq", "Lines",
	"Split", "SplitAfter", "SplitAfterN", "SplitAfterSeq", "SplitN", "SplitSeq",
	"Trim", "TrimFunc", "TrimLeft", "TrimLeftFunc", "TrimPrefix", "TrimRight", "TrimRightFunc", "TrimSpace", "TrimSuffix",
}

var caseConverters = []string{"ToLower", "ToUpper"}

func nameSet(lists ...[]string) map[string]bool {
	set := make(map[string]bool)
	for _, list := range lists {
		for _, name := range list {
			set[name] = true
		}
	}
	return set
}

// releaseMethods opt a context out of the pooling contract: Abandon keeps the
// context from being returned to the pool and ScheduleReclaim arranges the
// eventual release itself. A function that calls either has taken manual
// control of the request lifetime — the timeout and SSE middlewares are the
// canonical users — so nothing in it, or in the closures it contains, is
// reported.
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
	walk([]*types.Package{pass.Pkg})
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
	ptr, ok := types.Unalias(t).(*types.Pointer)
	if !ok {
		return nil
	}
	named, ok := types.Unalias(ptr.Elem()).(*types.Named)
	if !ok {
		return nil
	}
	return named
}

// requestScopedCall reports whether call returns request memory when its
// receiver is request-scoped, returning the receiver value and a label for
// the diagnostic. Fiber methods match by name against the documented
// contract, but only on receivers that satisfy the fiber interfaces, so an
// unrelated method that shares a name stays out. A custom context overriding
// a method with its own implementation moves the method out of the fiber
// package and is deliberately not matched: the override owns its lifetime
// contract. The package-level accessors take the context as their first
// argument, which plays the receiver's part.
func (c *contract) requestScopedCall(call *ssa.CallCommon) (ssa.Value, string, bool) {
	callee := calledMethod(call)
	if callee == nil || callee.Pkg() == nil || callee.Pkg().Path() != fiberPath {
		return nil, "", false
	}
	recv := receiverType(call, callee)
	if recv == nil {
		if !requestScopedFuncs[callee.Name()] || len(call.Args) == 0 {
			return nil, "", false
		}
		return call.Args[0], callee.Pkg().Name() + "." + callee.Name(), true
	}
	if !requestScopedMethods[callee.Name()] || !c.implementsAny(recv) {
		return nil, "", false
	}
	return receiverValue(call), methodLabel(recv, callee.Name()), true
}

// fasthttpDerived reports whether call is a pooled-fasthttp method whose
// result aliases the receiver's buffers, with the receiver value and a label
// for the diagnostic. The result is request-scoped only when the receiver
// is, which the taint pass decides.
func fasthttpDerived(call *ssa.CallCommon) (ssa.Value, string, bool) {
	callee := calledMethod(call)
	if callee == nil || callee.Pkg() == nil || callee.Pkg().Path() != fasthttpPath ||
		fasthttpDetached[callee.Name()] || strings.HasPrefix(callee.Name(), "Append") {
		return nil, "", false
	}
	recv := receiverType(call, callee)
	named := pointee(recv)
	if named == nil || !fasthttpPooled[named.Obj().Name()] || !aliasableResults(callee) {
		return nil, "", false
	}
	return receiverValue(call), methodLabel(recv, callee.Name()), true
}

// substringCall reports whether call returns a view into its first argument,
// see substringFuncs.
func substringCall(call *ssa.CallCommon) bool {
	callee := calledMethod(call)
	if callee == nil || callee.Pkg() == nil || callee.Signature().Recv() != nil {
		return false
	}
	return substringFuncs[callee.Pkg().Path()][callee.Name()]
}

// requestField reports whether a field of type t, selected from a context,
// is part of the request: another context, such as the DefaultCtx embedded
// in a custom context, or one of the pooled fasthttp objects. Any other field
// of a custom context is the application's own state.
func (c *contract) requestField(t types.Type) bool {
	if c.isCarrier(t) || c.implementsAny(types.NewPointer(t)) {
		return true
	}
	named, ok := types.Unalias(t).(*types.Named)
	if !ok {
		named = pointee(t)
	}
	return named != nil && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == fasthttpPath &&
		fasthttpPooled[named.Obj().Name()]
}

// receiverValue returns the ssa value the method is called on. A call
// through a method value such as f := c.Body goes to a closure binding the
// receiver, so the closure stands in for it.
func receiverValue(call *ssa.CallCommon) ssa.Value {
	if call.IsInvoke() {
		return call.Value
	}
	if mc, ok := call.Value.(*ssa.MakeClosure); ok && isBoundMethod(mc) {
		return mc
	}
	if len(call.Args) > 0 {
		return call.Args[0]
	}
	return nil
}

func isBoundMethod(mc *ssa.MakeClosure) bool {
	fn, ok := mc.Fn.(*ssa.Function)
	return ok && len(mc.Bindings) == 1 && strings.HasPrefix(fn.Synthetic, "bound method wrapper")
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

// stateSet reports whether call stores into the app-lifetime fiber State,
// returning the key and value it retains.
func stateSet(call *ssa.CallCommon) ([]ssa.Value, bool) {
	callee := calledMethod(call)
	if callee == nil || callee.Pkg() == nil || callee.Pkg().Path() != fiberPath || callee.Name() != "Set" {
		return nil, false
	}
	if !isFiberPointer(receiverType(call, callee), "State") {
		return nil, false
	}
	// Static call to (*State).Set: args are receiver, key, value.
	if len(call.Args) == 3 {
		return call.Args[1:], true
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
	if callee == nil || callee.Pkg() == nil || !c.registersCallback(call, callee) {
		return nil, "", false
	}
	arg, ok := lastArg(call)
	if !ok {
		return nil, "", false
	}
	if callee.Name() == hijackName {
		return arg, "a hijack handler that runs after the handler returns", true
	}
	return arg, "a stream writer that runs after the handler returns", true
}

// registersCallback reports whether callee hands its last argument to the
// server to run after the handler: fiber's SendStreamWriter and Hijack, and
// the fasthttp methods they are built on, which raw fasthttp handlers call
// directly.
func (c *contract) registersCallback(call *ssa.CallCommon, callee *types.Func) bool {
	recv := receiverType(call, callee)
	switch callee.Pkg().Path() {
	case fiberPath:
		return (callee.Name() == "SendStreamWriter" || callee.Name() == hijackName) && c.implementsAny(recv)
	case fasthttpPath:
		named := pointee(recv)
		if named == nil {
			return false
		}
		switch named.Obj().Name() {
		case requestCtxName:
			return callee.Name() == "SetBodyStreamWriter" || callee.Name() == hijackName
		case responseName:
			return callee.Name() == "SetBodyStreamWriter"
		default:
			return false
		}
	default:
		return false
	}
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
	if origin := callee.Origin(); origin != nil {
		callee = origin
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
	if isTime(t) {
		return false // its only pointer is the *time.Location, which is never request memory
	}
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

// isMultipart reports whether t is, or points to, a mime/multipart type.
// fasthttp parses multipart forms with that package into Go-allocated
// memory, so only the uploaded files' temporary storage goes with the
// request, not the names and values read from the form.
func isMultipart(t types.Type) bool {
	named, ok := types.Unalias(t).(*types.Named)
	if !ok {
		named = pointee(t)
	}
	return named != nil && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == "mime/multipart"
}

func isTime(t types.Type) bool {
	named, ok := types.Unalias(t).(*types.Named)
	return ok && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == "time" && named.Obj().Name() == "Time"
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
