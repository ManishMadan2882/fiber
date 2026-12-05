package requestlife

import (
	"fmt"
	"go/types"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/tools/go/packages"
)

// retainSafeMethods are the fiber.Ctx, fiber.Req and fiber.Res methods whose
// results a caller may keep past the handler: the implementation detaches
// them from the request buffers (Method and FullURL copy, BaseURL and String
// build fresh strings, Port formats the address, AllCookies, CookieNames,
// GetCookie and GetCookies allocate), hands out app-owned state (App, Route,
// RouteName, Endpoint, FullPath, MountPath, GetRouteURL) or connection-owned
// state (LocalAddr, RemoteAddr, ClientHelloInfo), returns constants and
// numbers (Range), or echoes caller-provided data (the Accepts family returns
// one of its offers, Locals and Value return what the caller stored, Context
// returns the caller-set context, Done is always nil). Route and FullPath
// fall back to the request path when no route matched, which only the error
// handler sees.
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

// retainSafeFuncs are the fiber package functions taking the Ctx whose
// results a caller may keep: Locals returns what the caller stored.
var retainSafeFuncs = map[string]bool{
	"Locals": true,
}

// bindCopiers are the fiber.Bind methods taking a destination that do not
// leave it pointing into the request: the format decoders allocate, Body
// dispatches on the content type, and Custom runs a caller-registered binder.
var bindCopiers = map[string]bool{
	"Body":    true,
	"CBOR":    true,
	"Custom":  true,
	"JSON":    true,
	"MsgPack": true,
	"XML":     true,
}

var loadFiber = sync.OnceValues(func() (*types.Package, error) {
	pkgs, err := packages.Load(&packages.Config{Mode: packages.NeedName | packages.NeedTypes}, fiberPath)
	if err != nil {
		return nil, fmt.Errorf("load %s: %w", fiberPath, err)
	}
	return pkgs[0].Types, nil
})

// fiberContract loads the real fiber package and the contract the analyzer
// derives from it, so the tests below judge the API with the analyzer's own
// predicates.
func fiberContract(t *testing.T) (*types.Package, *contract) {
	t.Helper()
	pkg, err := loadFiber()
	require.NoError(t, err)
	c := newContract(pkg)
	require.NotNil(t, c)
	return pkg, c
}

// needsEntry reports whether a function returns data the method tables must
// classify: a result that can alias request memory and is not already
// tracked by type as a carrier.
func needsEntry(c *contract, sig *types.Signature) bool {
	for i := range sig.Results().Len() {
		if t := sig.Results().At(i).Type(); taintable(t) && !c.isCarrier(t) {
			return true
		}
	}
	return false
}

// Test_RequestScopedMethods_MatchFiberAPI pins the method tables to the real
// fiber API: every exported interface method whose results can reference
// request memory must be classified as request-scoped or retain-safe, so a
// new accessor cannot slip past the analyzer unclassified, and a renamed or
// removed one cannot leave a stale table entry behind.
func Test_RequestScopedMethods_MatchFiberAPI(t *testing.T) {
	t.Parallel()
	_, c := fiberContract(t)
	methods := make(map[string]*types.Signature)
	for _, iface := range []*types.Interface{c.ctx, c.req, c.res} {
		for m := range iface.Methods() {
			if m.Exported() {
				methods[m.Name()] = m.Signature()
			}
		}
	}
	for name := range requestScopedMethods {
		require.Contains(t, methods, name, "requestScopedMethods lists %s, which no fiber interface declares", name)
		require.False(t, retainSafeMethods[name], "%s is listed as both request-scoped and retain-safe", name)
	}
	for name := range retainSafeMethods {
		require.Contains(t, methods, name, "retainSafeMethods lists %s, which no fiber interface declares", name)
	}
	for name, sig := range methods {
		require.True(t, requestScopedMethods[name] || retainSafeMethods[name] || !needsEntry(c, sig),
			"fiber method %s returns data the analyzer cannot classify: add it to requestScopedMethods if its result aliases request memory, or to retainSafeMethods if it detaches or hands out app-owned state", name)
	}
}

// Test_RequestScopedFuncs_MatchFiberAPI does the same for the fiber package
// functions that take the context as their first argument, such as the
// generic Query accessor.
func Test_RequestScopedFuncs_MatchFiberAPI(t *testing.T) {
	t.Parallel()
	pkg, c := fiberContract(t)
	ctx := pkg.Scope().Lookup("Ctx").Type()
	funcs := make(map[string]*types.Signature)
	for _, name := range pkg.Scope().Names() {
		fn, ok := pkg.Scope().Lookup(name).(*types.Func)
		if !ok || !fn.Exported() {
			continue
		}
		if sig := fn.Signature(); sig.Params().Len() > 0 && types.Identical(sig.Params().At(0).Type(), ctx) {
			funcs[name] = sig
		}
	}
	for name := range requestScopedFuncs {
		require.Contains(t, funcs, name, "requestScopedFuncs lists %s, which the fiber package does not declare", name)
		require.False(t, retainSafeFuncs[name], "%s is listed as both request-scoped and retain-safe", name)
	}
	for name := range retainSafeFuncs {
		require.Contains(t, funcs, name, "retainSafeFuncs lists %s, which the fiber package does not declare", name)
	}
	for name, sig := range funcs {
		require.True(t, requestScopedFuncs[name] || retainSafeFuncs[name] || !needsEntry(c, sig),
			"fiber function %s takes a Ctx and returns data the analyzer cannot classify: add it to requestScopedFuncs if its result aliases request memory, or to retainSafeFuncs otherwise", name)
	}
}

// Test_BindWriters_MatchFiberAPI classifies every fiber.Bind method that
// decodes into a destination argument.
func Test_BindWriters_MatchFiberAPI(t *testing.T) {
	t.Parallel()
	pkg, _ := fiberContract(t)
	bind := types.NewPointer(pkg.Scope().Lookup("Bind").Type())
	decoders := make(map[string]bool)
	methods := types.NewMethodSet(bind)
	for i := range methods.Len() {
		fn, ok := methods.At(i).Obj().(*types.Func)
		if !ok || !fn.Exported() {
			continue
		}
		params := fn.Signature().Params()
		if last := params.Len() - 1; last >= 0 && types.IsInterface(params.At(last).Type()) {
			decoders[fn.Name()] = true
		}
	}
	for name := range bindWriters {
		require.True(t, decoders[name], "bindWriters lists %s, which is not a fiber.Bind decoder", name)
		require.False(t, bindCopiers[name], "%s is listed as both writer and copier", name)
	}
	for name := range bindCopiers {
		require.True(t, decoders[name], "bindCopiers lists %s, which is not a fiber.Bind decoder", name)
	}
	for name := range decoders {
		require.True(t, bindWriters[name] || bindCopiers[name],
			"fiber.Bind method %s decodes into its argument: add it to bindWriters if the decoded strings alias the request, or to bindCopiers otherwise", name)
	}
}
