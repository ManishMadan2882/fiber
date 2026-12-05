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

	// requestCtxName is the only fasthttp type request-scoped by type alone.
	// The other pooled types also back fiber's client, so they are tracked by
	// provenance, see fasthttpPooled.
	requestCtxName = "RequestCtx"
	responseName   = "Response"
	hijackName     = "Hijack"
	queryName      = "Query"
	uriName        = "URI"
)

// requestScopedMethods are the Ctx, Req and Res methods whose results alias
// request memory: those returned without a copy unless Immutable is set.
// Test_RequestScopedMethods_MatchFiberAPI keeps the list in sync with the API.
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

// requestScopedFuncs are the fiber functions that take the Ctx first and
// return request memory.
var requestScopedFuncs = map[string]bool{
	"DomainParam":  true,
	"GetReqHeader": true,
	"Params":       true,
	queryName:      true,
}

// fasthttpPooled are the fasthttp types whose methods return views into their
// own buffers. A result is request-scoped only when its receiver is.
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
// do not alias the receiver.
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

// aliasingFuncs return their first argument, a view of it or a context
// wrapping it, rather than a copy.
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

var reslicers = []string{
	"Cut", "CutPrefix", "CutSuffix", "Fields", "FieldsFunc", "FieldsFuncSeq", "FieldsSeq", "Lines",
	"Split", "SplitAfter", "SplitAfterN", "SplitAfterSeq", "SplitN", "SplitSeq",
	"Trim", "TrimFunc", "TrimLeft", "TrimLeftFunc", "TrimPrefix", "TrimRight", "TrimRightFunc", "TrimSpace", "TrimSuffix",
}

var caseConverters = []string{"ToLower", "ToUpper"}

// shallowFuncs copy or iterate over their first argument without copying what
// its elements point to.
var shallowFuncs = map[string]map[string]bool{
	"maps":   nameSet(containerViews, []string{"Keys"}),
	"slices": nameSet(containerViews, []string{"Backward", "Sorted", "SortedFunc", "SortedStableFunc"}),
}

var containerViews = []string{"All", "Clone", "Collect", "Values"}

// bindWriters are the Bind methods that decode request strings into their
// argument without copying them. The format decoders allocate.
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

// releaseMethods hand the request lifetime to the caller. Functions calling
// one are not checked.
var releaseMethods = map[string]bool{
	"Abandon":         true,
	"ScheduleReclaim": true,
}

// contract holds the fiber types the analyzed package can see.
type contract struct {
	pkg      *types.Package // the package under analysis
	ctx      *types.Interface
	req      *types.Interface
	res      *types.Interface
	carriers map[types.Type]bool // isCarrier memo, by type
}

// newContract returns nil when the package sees neither fiber nor fasthttp.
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

// isCarrier reports whether a value of type t is itself request-scoped.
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

// requestField reports whether a context field of type t belongs to the
// request rather than to a custom context's own state.
func (c *contract) requestField(t types.Type) bool {
	if c.isCarrier(t) || c.implementsAny(types.NewPointer(t)) {
		return true
	}
	named := namedType(t)
	return inPackage(named, fasthttpPath) && fasthttpPooled[named.Obj().Name()]
}

// requestScopedCall reports whether call returns request memory, with the
// receiver it reads and a label. Overrides in custom contexts are not matched.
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

// fasthttpDerived reports whether call returns a view into a pooled fasthttp
// receiver, with that receiver and a label.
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

// aliasingCall reports whether call returns its first argument or a view of it.
func aliasingCall(call *ssa.CallCommon) bool {
	callee := calledMethod(call)
	if callee == nil || callee.Pkg() == nil || callee.Signature().Recv() != nil || len(call.Args) == 0 {
		return false
	}
	path, name := callee.Pkg().Path(), callee.Name()
	return aliasingFuncs[path][name] || shallowFuncs[path][name] && holdsReferences(call.Signature().Results().At(0).Type())
}

// copyCall reports whether call is copy or maps.Copy over elements that hold
// references.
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

// bindCall reports whether call is one of bindWriters, with its destination
// and a label.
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

// releaseCall reports whether call is one of releaseMethods.
func releaseCall(call *ssa.CallCommon) bool {
	callee := calleeIn(call, fiberPath)
	return callee != nil && releaseMethods[callee.Name()]
}

// stateSet reports whether call is (*fiber.State).Set, with its key and value.
func stateSet(call *ssa.CallCommon) ([]ssa.Value, bool) {
	callee := calleeIn(call, fiberPath)
	if callee == nil || callee.Name() != "Set" || !pointerTo(receiverType(call, callee), fiberPath, "State") {
		return nil, false
	}
	args := call.Args
	if mc, ok := call.Value.(*ssa.MakeClosure); !ok || !isBoundMethod(mc) {
		args = args[1:]
	}
	if len(args) != 2 {
		return nil, false
	}
	return args, true
}

// postHandlerCallback returns the callback of a stream writer or hijack
// call, which runs after the handler returns, with a label.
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

// calledMethod returns the function a call resolves to, or nil for a call
// through a function value.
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

// calleeIn returns the function a call resolves to if it is in package path.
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

// receiverValue returns the receiver of a method call. A call through a
// method value uses the bound closure instead.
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

func aliasableResults(fn *types.Func) bool {
	results := fn.Signature().Results()
	for i := range results.Len() {
		if aliasable(results.At(i).Type()) {
			return true
		}
	}
	return false
}

// aliasable reports whether a value of type t can reference request memory.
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

// holdsReferences reports whether the elements of a slice, map or iterator of
// type t are aliasable.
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

// holdsFiles reports whether t reaches a *multipart.FileHeader. Form names
// and values are copied by mime/multipart.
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
