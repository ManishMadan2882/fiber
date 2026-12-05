package requestlife

import (
	"go/types"
	"strings"

	"golang.org/x/tools/go/ssa"
)

const (
	fiberPath        = "github.com/gofiber/fiber/v3"
	fasthttpPath     = "github.com/valyala/fasthttp"
	utilsPath        = "github.com/gofiber/utils/v2"
	utilsStringsPath = "github.com/gofiber/utils/v2/strings"

	// requestCtxName is the one fasthttp type that is request-scoped by
	// type alone. The other pooled fasthttp types (Request, Response, URI,
	// the header types) also back fiber's HTTP client, where the caller owns
	// their lifetime, so they are tracked by provenance instead — see
	// fasthttpPooled and fasthttpDerived.
	requestCtxName = "RequestCtx"
	responseName   = "Response"
	hijackName     = "Hijack"
	queryName      = "Query"
	uriName        = "URI"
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
// when a data-returning method is neither here nor in its retain-safe list,
// so new API has to pick a side.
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
	queryName:        true,
	"Referer":        true,
	"Request":        true,
	requestCtxName:   true,
	"RequestID":      true,
	responseName:     true,
	"Scheme":         true,
	"Subdomains":     true,
	uriName:          true,
	"UserAgent":      true,
}

// requestScopedFuncs are the fiber package functions that take the Ctx as
// their first argument and return request memory. The generic accessors
// return the string they read unchanged when V is string or []byte, and
// DomainParam returns labels of the request host.
var requestScopedFuncs = map[string]bool{
	"DomainParam":  true,
	"GetReqHeader": true,
	"Params":       true,
	queryName:      true,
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
	uriName:          true,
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

// aliasingFuncs return their first argument, a view into it or a wrapper
// around it instead of a copy: trimming, cutting and splitting reslice it,
// the case conversions return it unchanged when there is nothing to convert,
// the unsafe conversions reinterpret it in place, and the context
// constructors keep it as the parent every Value lookup falls back to. Their
// results stay request-scoped.
var aliasingFuncs = map[string]map[string]bool{
	"bytes": nameSet(reslicers),
	"context": nameSet([]string{
		"WithCancel", "WithCancelCause", "WithDeadline", "WithDeadlineCause",
		"WithTimeout", "WithTimeoutCause", "WithValue", "WithoutCancel",
	}),
	"slices":         nameSet([]string{"Clip", "Compact", "CompactFunc", "Delete", "DeleteFunc"}),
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

// shallowFuncs copy or iterate over the elements of their first argument
// without copying what the elements point to. A clone of request strings
// still references the request buffers, so the result stays request-scoped
// whenever its elements can reference memory at all.
var shallowFuncs = map[string]map[string]bool{
	"maps":   nameSet(containerViews, []string{"Keys"}),
	"slices": nameSet(containerViews, []string{"Backward", "Sorted", "SortedFunc", "SortedStableFunc"}),
}

// containerViews are the shallow functions the maps and slices packages
// share.
var containerViews = []string{"All", "Clone", "Collect", "Values"}

// bindWriters are the fiber.Bind methods that decode request strings into
// their argument without copying them: the binders read the request through
// utils.UnsafeString. Body and the format binders are not listed: JSON, XML,
// CBOR and MsgPack decoding allocate, and what Body does depends on the
// content type.
var bindWriters = map[string]bool{
	"All":        true,
	"Cookie":     true,
	"Form":       true,
	"Header":     true,
	queryName:    true,
	"RespHeader": true,
	uriName:      true,
}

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

// contract resolves the fiber types the analyzed package can see. The
// interfaces are nil when the package reaches fasthttp without fiber.
type contract struct {
	pkg      *types.Package // the package under analysis
	ctx      *types.Interface
	req      *types.Interface
	res      *types.Interface
	carriers map[types.Type]bool // isCarrier memo, by type
}

// newContract looks fiber up in pkg and its transitive imports. It returns
// nil when neither fiber nor fasthttp is visible, which lets run skip the
// package outright.
func newContract(pkg *types.Package) *contract {
	c := &contract{pkg: pkg, carriers: make(map[types.Type]bool)}
	sawFasthttp := false
	seen := make(map[*types.Package]bool)
	var walk func(p *types.Package)
	walk = func(p *types.Package) {
		if seen[p] {
			return
		}
		seen[p] = true
		switch p.Path() {
		case fiberPath:
			c.ctx = namedInterface(p, "Ctx")
			c.req = namedInterface(p, "Req")
			c.res = namedInterface(p, "Res")
		case fasthttpPath:
			sawFasthttp = true
		default:
		}
		for _, imp := range p.Imports() {
			walk(imp)
		}
	}
	walk(pkg)
	if c.ctx == nil && !sawFasthttp {
		return nil
	}
	return c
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
	carrier := pointerTo(t, fiberPath, "Bind") || pointerTo(t, fiberPath, "Redirect") ||
		pointerTo(t, fasthttpPath, requestCtxName) || c.implementsAny(t)
	c.carriers[t] = carrier
	return carrier
}

func (c *contract) implementsAny(t types.Type) bool {
	if t == nil {
		return false
	}
	for _, iface := range []*types.Interface{c.ctx, c.req, c.res} {
		if iface != nil && types.Implements(t, iface) {
			return true
		}
	}
	return false
}

// requestField reports whether a field of type t, selected from a context,
// is part of the request: another context, such as the DefaultCtx embedded
// in a custom context, or one of the pooled fasthttp objects. Any other field
// of a custom context is the application's own state.
func (c *contract) requestField(t types.Type) bool {
	if c.isCarrier(t) || c.implementsAny(types.NewPointer(t)) {
		return true
	}
	named := namedType(t)
	return inPackage(named, fasthttpPath) && fasthttpPooled[named.Obj().Name()]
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
	callee := calleeIn(call, fiberPath)
	if callee == nil {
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
	callee := calleeIn(call, fasthttpPath)
	if callee == nil || fasthttpDetached[callee.Name()] || strings.HasPrefix(callee.Name(), "Append") {
		return nil, "", false
	}
	recv := receiverType(call, callee)
	named := namedType(recv)
	if named == nil || !fasthttpPooled[named.Obj().Name()] || !aliasableResults(callee) {
		return nil, "", false
	}
	return receiverValue(call), methodLabel(recv, callee.Name()), true
}

// aliasingCall reports whether call returns its first argument or a view of
// it, see aliasingFuncs and shallowFuncs.
func aliasingCall(call *ssa.CallCommon) bool {
	callee := calledMethod(call)
	if callee == nil || callee.Pkg() == nil || callee.Signature().Recv() != nil || len(call.Args) == 0 {
		return false
	}
	path, name := callee.Pkg().Path(), callee.Name()
	return aliasingFuncs[path][name] || shallowFuncs[path][name] && holdsReferences(call.Signature().Results().At(0).Type())
}

// copyCall reports whether call copies the elements of its second argument
// into its first without copying what they point to: the copy builtin, and
// maps.Copy.
func copyCall(call *ssa.CallCommon) bool {
	if len(call.Args) != 2 || !holdsReferences(call.Args[0].Type()) {
		return false
	}
	if builtin, ok := call.Value.(*ssa.Builtin); ok {
		return builtin.Name() == "copy"
	}
	callee := calleeIn(call, "maps")
	return callee != nil && callee.Name() == "Copy"
}

// bindCall reports whether call decodes request strings into its argument,
// see bindWriters, returning the bound argument and a label.
func bindCall(call *ssa.CallCommon) (ssa.Value, string, bool) {
	callee := calleeIn(call, fiberPath)
	if callee == nil || !bindWriters[callee.Name()] || len(call.Args) != 2 {
		return nil, "", false
	}
	recv := receiverType(call, callee)
	if !pointerTo(recv, fiberPath, "Bind") {
		return nil, "", false
	}
	return call.Args[1], methodLabel(recv, callee.Name()), true
}

// releaseCall reports whether call opts the context out of pooling, see
// releaseMethods.
func releaseCall(call *ssa.CallCommon) bool {
	callee := calleeIn(call, fiberPath)
	return callee != nil && releaseMethods[callee.Name()]
}

// stateSet reports whether call stores into the app-lifetime fiber State,
// returning the key and value it retains.
func stateSet(call *ssa.CallCommon) ([]ssa.Value, bool) {
	callee := calleeIn(call, fiberPath)
	if callee == nil || callee.Name() != "Set" || !pointerTo(receiverType(call, callee), fiberPath, "State") {
		return nil, false
	}
	// Static call to (*State).Set: args are receiver, key, value.
	if len(call.Args) == 3 {
		return call.Args[1:], true
	}
	return nil, false
}

// postHandlerCallback returns the callback argument of a call that the
// server invokes after the handler has returned, with a label for the
// diagnostic: fiber's SendStreamWriter and Hijack, and the fasthttp methods
// they are built on, which raw fasthttp handlers call directly. The Hijack
// documentation already forbids touching the pooled Ctx.
func (c *contract) postHandlerCallback(call *ssa.CallCommon) (ssa.Value, string, bool) {
	callee := calledMethod(call)
	if callee == nil || callee.Pkg() == nil || len(call.Args) == 0 || !c.registersCallback(call, callee) {
		return nil, "", false
	}
	arg := call.Args[len(call.Args)-1]
	if callee.Name() == hijackName {
		return arg, "a hijack handler that runs after the handler returns", true
	}
	return arg, "a stream writer that runs after the handler returns", true
}

func (c *contract) registersCallback(call *ssa.CallCommon, callee *types.Func) bool {
	recv := receiverType(call, callee)
	switch callee.Pkg().Path() {
	case fiberPath:
		return (callee.Name() == "SendStreamWriter" || callee.Name() == hijackName) && c.implementsAny(recv)
	case fasthttpPath:
		switch {
		case pointerTo(recv, fasthttpPath, requestCtxName):
			return callee.Name() == "SetBodyStreamWriter" || callee.Name() == hijackName
		case pointerTo(recv, fasthttpPath, responseName):
			return callee.Name() == "SetBodyStreamWriter"
		default:
			return false
		}
	default:
		return false
	}
}

// calledMethod returns the function or method a call resolves to, both for
// interface invocations and for static calls, or nil for a call through a
// function value.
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

// calleeIn returns the function a call resolves to when it belongs to the
// package with the given path.
func calleeIn(call *ssa.CallCommon, path string) *types.Func {
	callee := calledMethod(call)
	if callee == nil || callee.Pkg() == nil || callee.Pkg().Path() != path {
		return nil
	}
	return callee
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

// aliasableResults reports whether any result of fn can reference memory
// owned by someone else.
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
// stale, and neither does a time.Time, whose only pointer is its Location.
func aliasable(t types.Type) bool {
	if isNamed(t, "time", "Time") {
		return false
	}
	switch u := t.Underlying().(type) {
	case *types.Basic:
		// unsafe.Pointer is also the type of a map range iterator.
		return u.Info()&types.IsString != 0 || u.Kind() == types.UnsafePointer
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

// holdsReferences reports whether the elements of a slice, map or iterator
// of type t can reference memory owned by someone else.
func holdsReferences(t types.Type) bool {
	switch u := t.Underlying().(type) {
	case *types.Slice:
		return aliasable(u.Elem())
	case *types.Map:
		return aliasable(u.Key()) || aliasable(u.Elem())
	case *types.Signature:
		if !isIterator(t) {
			return false
		}
		yield, ok := u.Params().At(0).Type().Underlying().(*types.Signature)
		return ok && aliasable(yield.Params())
	default:
		return false
	}
}

// holdsFiles reports whether t reaches a *multipart.FileHeader, whose
// uploaded content lives in temporary storage reclaimed with the request.
// The names and values of a multipart form are parsed by mime/multipart into
// memory of their own and are safe to keep.
func holdsFiles(t types.Type) bool {
	switch u := t.Underlying().(type) {
	case *types.Pointer:
		return isNamed(u.Elem(), "mime/multipart", "FileHeader") || holdsFiles(u.Elem())
	case *types.Slice:
		return holdsFiles(u.Elem())
	case *types.Map:
		return holdsFiles(u.Elem())
	default:
		return false
	}
}

// namedType returns the named type t is or points to, aliases resolved.
func namedType(t types.Type) *types.Named {
	if t == nil {
		return nil
	}
	t = types.Unalias(t)
	if ptr, ok := t.(*types.Pointer); ok {
		t = types.Unalias(ptr.Elem())
	}
	named, ok := t.(*types.Named)
	if !ok {
		return nil
	}
	return named
}

func inPackage(named *types.Named, path string) bool {
	return named != nil && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == path
}

// isNamed reports whether t, aliases resolved, is the named type path.name.
func isNamed(t types.Type, path, name string) bool {
	named, ok := types.Unalias(t).(*types.Named)
	return ok && inPackage(named, path) && named.Obj().Name() == name
}

// pointerTo reports whether t is a pointer to the named type path.name.
func pointerTo(t types.Type, path, name string) bool {
	if t == nil {
		return false
	}
	ptr, ok := types.Unalias(t).(*types.Pointer)
	return ok && isNamed(ptr.Elem(), path, name)
}

// methodLabel renders a method for diagnostics, such as "(fiber.Ctx).Body".
func methodLabel(recv types.Type, name string) string {
	return "(" + typeLabel(recv) + ")." + name
}

// typeLabel renders a type for diagnostics, such as "fiber.Ctx".
func typeLabel(t types.Type) string {
	return types.TypeString(t, func(p *types.Package) string { return p.Name() })
}
