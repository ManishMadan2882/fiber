// The cases in this file pin the flow and field ordering of writes: a copy
// assigned back clears what it overwrites, and nothing else does.
package leaks

import (
	"bytes"
	"slices"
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

var (
	names    []string
	pair     [2]string
	labels   map[string]string
	accounts []user
	labelSet []map[string]string
)

// elementsClonedFirst copies each element at a constant index or key before
// the container escapes.
func elementsClonedFirst(c fiber.Ctx) error {
	s := []string{c.Params("a")}
	s[0] = strings.Clone(s[0])
	names = s
	m := make([]string, 1)
	m[0] = c.Params("a")
	m[0] = strings.Clone(m[0])
	names = m
	var a [2]string
	a[0] = c.Params("a")
	a[0] = strings.Clone(a[0])
	pair = a
	l := map[string]string{"k": c.Params("a")}
	l["k"] = strings.Clone(l["k"])
	labels = l
	us := []user{{name: c.Params("a")}}
	us[0].name = strings.Clone(us[0].name)
	accounts = us
	return nil
}

// elementsLeftInPlace copies another element, one at an unknown index, or one
// through a reslice that shifts the indices.
func elementsLeftInPlace(c fiber.Ctx, i int) error {
	s := []string{c.Params("a"), ""} // want `result of \(fiber\.Ctx\)\.Params escapes the handler: stored in memory reachable from package-level variable names`
	s[1] = strings.Clone(s[1])
	names = s
	u := []string{c.Params("b"), ""} // want `result of \(fiber\.Ctx\)\.Params escapes the handler: stored in memory reachable from package-level variable names`
	u[i] = strings.Clone(u[i])
	names = u
	r := []string{c.Params("c"), ""} // want `result of \(fiber\.Ctx\)\.Params escapes the handler: stored in memory reachable from package-level variable names`
	t := r[1:]
	t[0] = strings.Clone(t[0])
	names = r
	l := map[string]string{"k": c.Params("d")} // want `result of \(fiber\.Ctx\)\.Params escapes the handler: stored in memory reachable from package-level variable labels`
	l["j"] = strings.Clone(l["k"])
	labels = l
	return nil
}

// elementsPublishedTwice publishes the container once before the copy, inside
// another container, and once after it.
func elementsPublishedTwice(c fiber.Ctx) error {
	s := make([]string, 1)
	s[0] = c.Params("a") // want `result of \(fiber\.Ctx\)\.Params escapes the handler: stored in memory reachable from package-level variable names`
	t := make([]string, 1)
	copy(t, s)
	s[0] = strings.Clone(s[0])
	names = s
	names = t
	m := map[string]string{"k": c.Params("b")} // want `result of \(fiber\.Ctx\)\.Params escapes the handler: stored in memory reachable from package-level variable labels`
	ms := []map[string]string{m}
	m["k"] = strings.Clone(m["k"])
	labels = m
	labelSet = ms
	var u user
	u.name = c.Params("c") // want `result of \(fiber\.Ctx\)\.Params escapes the handler: stored in memory reachable from package-level variable users`
	us := []*user{&u}
	u.name = strings.Clone(u.name)
	lastUser = &u
	users = us
	return nil
}

// elementsMoved hands the container to calls that can move its elements, so
// a copy at one index does not clear it.
func elementsMoved(c fiber.Ctx) error {
	s := make([]string, 2)
	s[1] = c.Params("a") // want `result of \(fiber\.Ctx\)\.Params escapes the handler: stored in memory reachable from package-level variable names`
	copy(s, s[1:])
	s[1] = ""
	names = s
	r := []string{"", c.Params("b")} // want `result of \(fiber\.Ctx\)\.Params escapes the handler: stored in memory reachable from package-level variable names`
	slices.Reverse(r)
	r[0] = ""
	names = r
	return nil
}

// elementsInLoop makes a new container on every iteration and keeps the last.
func elementsInLoop(c fiber.Ctx) error {
	var keep []string
	for done := false; !done; done = true {
		s := make([]string, 1)
		s[0] = ""
		s[0] = c.Params("a") // want `result of \(fiber\.Ctx\)\.Params escapes the handler: stored in memory reachable from package-level variable names`
		keep = s
	}
	names = keep // want `result of \(fiber\.Ctx\)\.Params escapes the handler: stored in package-level variable names`
	return nil
}

// elementsResliced copies through a reslice that starts at index zero.
func elementsResliced(c fiber.Ctx) error {
	s := []string{c.Params("a")}
	t := s[0:]
	t[0] = strings.Clone(t[0])
	names = s
	return nil
}
