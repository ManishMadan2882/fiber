package requestlife

import (
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	fiber "github.com/gofiber/fiber/v3"
)

var fiberInterfaces = []reflect.Type{
	reflect.TypeFor[fiber.Ctx](),
	reflect.TypeFor[fiber.Req](),
	reflect.TypeFor[fiber.Res](),
}

// Test_RequestScopedMethods_MatchFiberAPI pins the method tables to the real
// fiber API: every exported interface method whose results can reference
// request memory must be classified as request-scoped or retain-safe, so a
// new accessor cannot slip past the analyzer unclassified, and a renamed or
// removed one cannot leave a stale table entry behind.
func Test_RequestScopedMethods_MatchFiberAPI(t *testing.T) {
	t.Parallel()
	methods := exportedMethods()
	for name := range requestScopedMethods {
		require.Contains(t, methods, name, "requestScopedMethods lists %s, which no fiber interface declares", name)
		require.False(t, retainSafeMethods[name], "%s is listed as both request-scoped and retain-safe", name)
	}
	for name := range retainSafeMethods {
		require.Contains(t, methods, name, "retainSafeMethods lists %s, which no fiber interface declares", name)
	}
	for name, typ := range methods {
		if requestScopedMethods[name] || retainSafeMethods[name] {
			continue
		}
		require.False(t, classifiableResults(typ),
			"fiber method %s returns data the analyzer cannot classify: add it to requestScopedMethods if its result aliases request memory, or to retainSafeMethods if it detaches or hands out app-owned state", name)
	}
}

func exportedMethods() map[string]reflect.Type {
	methods := make(map[string]reflect.Type)
	for _, iface := range fiberInterfaces {
		for i := range iface.NumMethod() {
			if m := iface.Method(i); m.PkgPath == "" {
				methods[m.Name] = m.Type
			}
		}
	}
	return methods
}

// classifiableResults reports whether a method signature returns data that
// needs a table entry: anything that can alias request memory and is not
// already recognized as a carrier by type.
func classifiableResults(fn reflect.Type) bool {
	for i := range fn.NumOut() {
		if needsClassification(fn.Out(i)) {
			return true
		}
	}
	return false
}

var (
	errType  = reflect.TypeFor[error]()
	timeType = reflect.TypeFor[time.Time]()
)

func needsClassification(t reflect.Type) bool {
	switch {
	case t == errType || t == timeType:
		return false
	case reflectCarrier(t):
		return false // recognized by type, no table entry needed
	}
	switch t.Kind() {
	case reflect.String, reflect.Slice, reflect.Map, reflect.Chan, reflect.Pointer,
		reflect.Interface, reflect.Func, reflect.UnsafePointer:
		return true
	case reflect.Array:
		return needsClassification(t.Elem())
	case reflect.Struct:
		for i := range t.NumField() {
			if needsClassification(t.Field(i).Type) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

// reflectCarrier mirrors contract.isCarrier for reflect types: values the
// analyzer flags by their type alone.
func reflectCarrier(t reflect.Type) bool {
	if t.Kind() == reflect.Interface {
		return slices.ContainsFunc(fiberInterfaces, t.Implements)
	}
	if t.Kind() != reflect.Pointer {
		return false
	}
	elem := t.Elem()
	switch elem.PkgPath() {
	case fasthttpPath:
		return fasthttpCarriers[elem.Name()]
	case fiberPath:
		return elem.Name() == "Bind" || elem.Name() == "Redirect"
	default:
		return false
	}
}
