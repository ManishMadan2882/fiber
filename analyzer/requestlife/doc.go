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
//   - stores to variables a handler closure captures from the function
//     registering it, which live as long as the router keeps the handler
//   - values passed to or captured by a goroutine, including captures by
//     reference that are written after the goroutine starts
//   - sends on channels that are reachable from either, or shared with a
//     goroutine
//   - keys and values stored in the application State
//   - captures by SendStreamWriter and Hijack callbacks, which run after
//     the handler returns
//
// Request-scoped data starts at parameters of the fiber context types
// (anything implementing fiber.Ctx, Req or Res, custom contexts included,
// plus Bind, Redirect and fasthttp.RequestCtx) and extends to everything
// obtained from them: the results of the context methods and package
// accessors (fiber.Query, fiber.Params, ...) that document their result as
// only valid within the handler, the strings c.Bind().Query, Header, URI and
// the other request binders decode into their argument, the views
// strings.TrimPrefix, bytes.Split and similar functions take of such
// results, shallow copies such as slices.Clone and maps.Copy, and contexts
// derived from the Ctx with context.WithTimeout and friends. Results of pooled
// fasthttp types such as *fasthttp.Request are tracked when the receiver is
// request-scoped, so c.Request().Body() is recognized while the same types
// used by fiber's HTTP client are not. A context the code constructs itself,
// as tests do, manages its own lifetime and is not tracked.
//
// Copying data out of the request buffers ends the tracking: string/[]byte
// conversions, appending bytes, and calls such as strings.Clone,
// utils.CopyString or fmt.Sprintf. String concatenation is treated as a copy
// too, which it is unless every other operand is empty at run time. Assigning
// the copy back to the same variable, field, constant index or constant map key
// in the same function (id = strings.Clone(id)) clears it from that point on,
// including for a variable published after the copy. The Immutable setting
// makes the values safe at run time, but configuration is invisible to the
// analyzer: copy explicitly instead. Methods that already return detached or
// app-owned data (Method, BaseURL, FullURL, CookieNames, Route, ...) are never
// sources, and neither are the names, values and file names of a multipart
// form, which mime/multipart parses into memory of its own.
//
// A function that calls Abandon or ScheduleReclaim — directly or through
// another function of its package — has opted out of the pooling contract
// the way the timeout and SSE middlewares do, and neither it nor the closures
// it contains are reported on.
//
// # Limitations
//
// The analysis covers one function and the function literals it contains,
// which share variables and receive request data as arguments. A fiber
// context passed to another function is analyzed there, because the
// parameter's type carries the contract; a plain string or []byte parameter
// does not, so a separate helper that stores its argument in a global is not
// reported.
//
// Writes through pointer parameters are not tracked either, which includes
// the receiver of a handler written as a method: s.last = c.Params("id") is
// not reported, while stores to globals and hand-offs to goroutines in the
// same method are. Stores into method-based containers (sync.Map, caches)
// and retention by unknown callbacks (time.AfterFunc, custom worker pools)
// are likewise not proven and not reported. A call the analyzer does not
// model is assumed to return fresh data, so a function outside the modeled
// set that returns part of its input hides the leak.
//
// Synchronization is not modeled either: request data handed to a goroutine
// is reported even when the handler waits for the goroutine before
// returning. Pass a copy instead.
//
// # Silencing a report
//
// Code that keeps request data on purpose, such as a test that waits on the
// handler before it reads what the handler kept, takes a marker with the
// reason at the end of the statement or on the line above it:
//
//	// requestlife:ignore the handler blocks until the test has read c
//	ctxCh <- c
//
// A marker covers the whole statement, blocks included, and one in the doc
// comment of a function covers the function. A closure run by a goroutine is
// reported at the go statement, so its marker goes there. The reason is
// required, and a marker that silences nothing is reported, so it goes away
// with the code it excused.
//
// # Usage
//
//	go install github.com/gofiber/fiber/v3/cmd/fiberlint@latest
//	go vet -vettool=$(which fiberlint) ./...
package requestlife
