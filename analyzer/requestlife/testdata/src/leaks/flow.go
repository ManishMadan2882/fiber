// The cases in this file pin the flow and field ordering of writes: a copy
// assigned back clears what it overwrites, and nothing else does.
package leaks

import (
	"bytes"
	"strings"

	fiber "github.com/gofiber/fiber/v3"
)

type user struct{ name string }

type job struct {
	id   string
	body []byte
}

// clonedInPlace overwrites the variable with a copy before the goroutine
// captures it, the fix the documentation recommends.
func clonedInPlace(c fiber.Ctx) error {
	id := c.Params("id")
	id = strings.Clone(id)
	go func() {
		_ = id
	}()
	return nil
}

func clonedInPlaceThenStored(c fiber.Ctx) error {
	tok := c.Get("X-Token")
	tok = strings.Clone(tok)
	func() {
		lastTok = tok
	}()
	return nil
}

// clonedOnOneBranch leaves the original value in the variable on the other
// branch, so the capture is still a leak.
func clonedOnOneBranch(c fiber.Ctx, copyIt bool) error {
	id := c.Params("id")
	if copyIt {
		id = strings.Clone(id)
	}
	go func() { // want `result of \(fiber\.Ctx\)\.Params escapes the handler: captured by a goroutine`
		_ = id
	}()
	return nil
}

// clonedInLoop declares the variable in the loop body, so every iteration
// captures a fresh one that already holds the copy.
func clonedInLoop(c fiber.Ctx, keys []string) error {
	for _, k := range keys {
		v := c.Query(k)
		v = strings.Clone(v)
		go func() { _ = v }()
		func() { lastTok = v }()
	}
	return nil
}

// clonedOuterInLoop reuses one variable across iterations, but the closure
// runs in place, after the copy.
func clonedOuterInLoop(c fiber.Ctx, keys []string) error {
	var v string
	for _, k := range keys {
		v = c.Query(k)
		v = strings.Clone(v)
		func() { lastTok = v }()
	}
	return nil
}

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

// separateFields keeps request data and a service in different fields of
// one variable: only the field holding request data is request-scoped.
func separateFields(c fiber.Ctx, s *service) error {
	var r struct {
		body []byte
		svc  *service
	}
	r.body = c.Body()
	r.svc = s
	lastSvc = r.svc
	lastBody = r.body // want `result of \(fiber\.Ctx\)\.Body escapes the handler: stored in package-level variable lastBody`
	return nil
}

func fieldClonedInPlace(c fiber.Ctx) error {
	var r record
	r.body = c.Body()
	r.body = bytes.Clone(r.body)
	savedRecord = r
	return nil
}

// literalFields builds a struct literal from a copy and request data: the
// fields stay apart.
func literalFields(c fiber.Ctx) error {
	j := job{id: strings.Clone(c.Params("id")), body: c.Body()}
	lastTok = j.id
	go func(id string) { _ = id }(j.id)
	lastBody = j.body // want `result of \(fiber\.Ctx\)\.Body escapes the handler: stored in package-level variable lastBody`
	return nil
}

// capturedCleanField captures a struct holding request data, but the
// goroutine reads only the copied field.
func capturedCleanField(c fiber.Ctx) error {
	var j job
	j.id = strings.Clone(c.Params("id"))
	j.body = c.Body()
	go func() { lastTok = j.id }()
	return c.SendString(string(j.body))
}

// publishedAfterClone copies the field before the variable escapes, so the
// request data never leaves the handler.
func publishedAfterClone(c fiber.Ctx) error {
	u := user{name: c.Params("name")}
	u.name = strings.Clone(u.name)
	lastUser = &u
	p := &user{name: c.Params("name")}
	p.name = strings.Clone(p.name)
	users = append(users, p)
	return nil
}

// publishedBeforeWrite publishes the variable first: the write that follows
// lands in shared memory.
func publishedBeforeWrite(c fiber.Ctx) error {
	u := &user{}
	users = append(users, u)
	u.name = c.Params("name") // want `result of \(fiber\.Ctx\)\.Params escapes the handler: stored in memory reachable from package-level variable users`
	return nil
}
