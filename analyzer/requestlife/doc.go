// Package requestlife defines an Analyzer that reports request-scoped Fiber
// data escaping the handler it belongs to.
//
// Fiber pools its contexts and fasthttp reuses the request buffers behind
// them, so the Ctx itself and the strings, byte slices and maps returned by
// its request-scoped methods (Body, Params, Query, Get, ...) are only valid
// until the handler returns; see the Zero Allocation section of the Fiber
// documentation. Keeping such a value past the handler makes it silently
// change under the next request on the connection — the classic corrupted
// header, request ID or token bug.
//
// # What is reported
//
// The analyzer reports only statically proven escape paths, favoring
// precision over recall. A diagnostic is placed where the leak happens, with
// a related information entry at the position the request-scoped value was
// obtained. The proven sinks are:
//
//   - stores to package-level variables, including fields, map entries,
//     slice elements and containers reachable from them
//   - values passed to or captured by a goroutine, including captures by
//     reference that are written after the goroutine starts
//   - sends on channels reachable from package-level variables
//   - values stored in the application State
//   - captures by SendStreamWriter and Hijack callbacks, which run after
//     the handler returns
//
// Request-scoped sources are values of the fiber context types (anything
// implementing fiber.Ctx, Req or Res, custom contexts included, plus Bind,
// Redirect and fasthttp.RequestCtx) and the results of the context methods
// that document their result as only valid within the handler. Results of
// pooled fasthttp types such as *fasthttp.Request are tracked when the
// receiver itself is request-scoped, so c.Request().Body() is recognized
// while the same types used by fiber's HTTP client are not.
//
// Operations that detach data from the request buffers end the tracking:
// string/[]byte conversions, string concatenation, appending bytes, and any
// call whose result the analyzer does not model (strings.Clone,
// utils.CopyBytes, fmt.Sprintf, ...). Methods that already return detached
// or app-owned data (Method, BaseURL, FullURL, CookieNames, Route, ...) are
// never sources.
//
// A function that calls Abandon or ScheduleReclaim — directly or through
// another function of its package — has opted out of the pooling contract
// the way the timeout and SSE middlewares do, and is not reported on.
//
// # Limitations
//
// The analysis is intraprocedural. A fiber context passed to another
// function is analyzed there, because the parameter's type carries the
// contract; a plain string or []byte parameter does not, so a helper that
// stores its argument in a global is reported only if the analyzer can see
// request data flowing in at a call site within the same function tree.
// Writes through pointer parameters and retention by unknown callbacks
// (time.AfterFunc, custom worker pools) are likewise not proven and not
// reported.
//
// # Usage
//
//	go install github.com/gofiber/fiber/v3/cmd/fiberlint@latest
//	go vet -vettool=$(which fiberlint) ./...
package requestlife
