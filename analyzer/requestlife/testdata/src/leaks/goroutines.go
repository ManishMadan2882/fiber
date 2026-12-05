package leaks

import (
	"context"
	"sync"
	"time"

	fiber "github.com/gofiber/fiber/v3"
)

func captureCtx(c fiber.Ctx) error {
	go func() { // want `fiber\.Ctx escapes the handler: captured by a goroutine`
		_ = c.Params("id")
	}()
	return c.Next()
}

func captureDerived(c fiber.Ctx) error {
	body := c.Body()
	go func() { // want `result of \(fiber\.Ctx\)\.Body escapes the handler: captured by a goroutine`
		_ = body
	}()
	return c.Next()
}

func passDerived(c fiber.Ctx) error {
	process := func(b []byte) { _ = b }
	go process(c.Body()) // want `result of \(fiber\.Ctx\)\.Body escapes the handler: passed to a goroutine`
	return c.Next()
}

func passCtx(c fiber.Ctx) error {
	go handleLater(c) // want `fiber\.Ctx escapes the handler: passed to a goroutine`
	return c.Next()
}

func handleLater(fiber.Ctx) {}

func goMethodValue(c fiber.Ctx) error {
	go c.Next() // want `fiber\.Ctx escapes the handler: passed to a goroutine`
	return nil
}

// waitedGoroutine is reported although the handler waits: the framework
// gives the goroutine no guarantee, and the proof that the wait covers every
// path is beyond a static contract.
func waitedGoroutine(c fiber.Ctx) error {
	var wg sync.WaitGroup
	wg.Add(1)
	id := c.Params("id")
	go func() { // want `result of \(fiber\.Ctx\)\.Params escapes the handler: captured by a goroutine`
		defer wg.Done()
		_ = id
	}()
	wg.Wait()
	return c.Next()
}

func nestedCapture(c fiber.Ctx) error {
	token := c.Get("X-Token")
	run := func() {
		go func() { // want `result of \(fiber\.Ctx\)\.Get escapes the handler: captured by a goroutine`
			_ = token
		}()
	}
	run()
	return c.Next()
}

func storedClosure(c fiber.Ctx) error {
	body := c.Body()
	job := func() { _ = body }
	go job() // want `result of \(fiber\.Ctx\)\.Body escapes the handler: captured by a goroutine`
	return c.Next()
}

func sendOnPackageChannel(c fiber.Ctx) error {
	tokenCh <- c.Query("token") // want `result of \(fiber\.Ctx\)\.Query escapes the handler: sent on a channel reachable from package-level variable tokenCh`
	return c.Next()
}

func drain(ch <-chan string) {
	for range ch {
	}
}

func sendToWorker(c fiber.Ctx) error {
	ch := make(chan string, 1)
	go drain(ch)
	ch <- c.Get("X-Id") // want `result of \(fiber\.Ctx\)\.Get escapes the handler: sent on a channel shared with a goroutine`
	return nil
}

// capturedSlice taints the captured variable only after the goroutine is
// launched; the capture is by reference, so the goroutine can observe the
// later append and the report at the go statement stands.
func capturedSlice(c fiber.Ctx) error {
	var tokens []string
	go func() { // want `result of \(fiber\.Ctx\)\.Params escapes the handler: captured by a goroutine`
		_ = tokens
	}()
	tokens = append(tokens, c.Params("id"))
	return c.Next()
}

// derivedContext hands a context derived from the Ctx to a goroutine: its
// Value lookups still reach the pooled Ctx. The cancel function holds
// nothing of the request.
func derivedContext(c fiber.Ctx) error {
	ctx, cancel := context.WithTimeout(c, time.Second)
	defer cancel()
	go worker(ctx) // want `fiber\.Ctx escapes the handler: passed to a goroutine`
	go func() {
		<-time.After(time.Second)
		cancel()
	}()
	return nil
}

func worker(context.Context) {}

func selectCases(c fiber.Ctx, done chan struct{}) error {
	ch := make(chan string, 1)
	ch <- c.Params("id")
	select {
	case v := <-ch:
		lastTok = v // want `result of \(fiber\.Ctx\)\.Params escapes the handler: stored in package-level variable lastTok`
	case <-done:
	}
	select {
	case tokenCh <- c.Get("X-Token"): // want `result of \(fiber\.Ctx\)\.Get escapes the handler: sent on a channel reachable from package-level variable tokenCh`
	default:
	}
	return nil
}
