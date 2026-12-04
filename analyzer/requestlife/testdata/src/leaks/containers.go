package leaks

import (
	"strings"

	fiber "github.com/gofiber/fiber/v3"
)

var (
	firstID    string
	lastStrPtr *string
)

// cloneBetweenClosures captures the variable once before the copy and once
// after it: only the closure created before sees the request data.
func cloneBetweenClosures(c fiber.Ctx) error {
	id := c.Params("id")
	defer func() {
		_ = id
	}()
	id = strings.Clone(id)
	func() {
		firstID = id
	}()
	return nil
}

func stateKey(c fiber.Ctx) error {
	c.App().State().Set(c.Params("key"), 1) // want `result of \(fiber\.Ctx\)\.Params escapes the handler: stored in the application State`
	return nil
}

func copyIntoGlobal(c fiber.Ctx) error {
	copy(ids, strings.Split(c.Get("X-Ids"), ",")) // want `result of \(fiber\.Ctx\)\.Get escapes the handler: stored in package-level variable ids`
	return nil
}

func fieldAddressPublished(c fiber.Ctx) error {
	var h holder
	lastStrPtr = &h.v
	h.v = c.Get("X-Value") // want `result of \(fiber\.Ctx\)\.Get escapes the handler: stored in memory reachable from package-level variable lastStrPtr`
	return nil
}

func splitIterator(c fiber.Ctx) error {
	for part := range strings.SplitSeq(c.Get("X-List"), ",") {
		lastTok = part // want `result of \(fiber\.Ctx\)\.Get escapes the handler: stored in package-level variable lastTok`
	}
	return nil
}

// collectParams calls a closure taking a context in place; it is not a
// handler being registered, so its captures die with the call.
func collectParams(cs []fiber.Ctx) []string {
	var out []string
	each := func(c fiber.Ctx) {
		out = append(out, c.Params("id"))
	}
	for _, c := range cs {
		each(c)
	}
	return out
}

// publishMapFirst publishes the map before filling it: the leak is the
// write, reported once.
func publishMapFirst(c fiber.Ctx) error {
	m := map[string]string{}
	cache = m
	m["id"] = c.Get("X-Id") // want `result of \(fiber\.Ctx\)\.Get escapes the handler: stored in memory reachable from package-level variable cache`
	return nil
}

func drain(ch <-chan string) {
	for range ch {
	}
}

func sendToWorker(c fiber.Ctx) error {
	ch := make(chan string, 1)
	go drain(ch)
	ch <- c.Get("X-Id") // want `result of \(fiber\.Ctx\)\.Get escapes the handler: sent on a channel in memory captured by a goroutine`
	return nil
}
