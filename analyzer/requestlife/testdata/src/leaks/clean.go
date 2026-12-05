package leaks

import (
	"strings"

	fiber "github.com/gofiber/fiber/v3"
)

// Everything in this file keeps request data inside the handler or detaches
// it first, so none of it is reported.

func cloned(c fiber.Ctx) error {
	lastTok = strings.Clone(c.Get("X-Token"))
	return c.Next()
}

func converted(c fiber.Ctx) error {
	lastTok = string(c.Body())
	return c.Next()
}

func convertedBytes(c fiber.Ctx) error {
	lastBody = []byte(c.Query("q"))
	return c.Next()
}

func appendedBytes(c fiber.Ctx) error {
	lastBody = append([]byte(nil), c.Body()...)
	return c.Next()
}

func concatenated(c fiber.Ctx) error {
	lastTok = "user:" + c.Params("id")
	return c.Next()
}

func retainSafeResults(c fiber.Ctx) error {
	lastTok = c.Method()
	lastTok = c.FullURL()
	lastTok = c.BaseURL()
	ids = c.CookieNames()
	cache = c.AllCookies()
	return c.Next()
}

func usedWithinHandler(c fiber.Ctx) error {
	local := map[string]string{}
	local["id"] = c.Params("id")
	if c.Query("verbose") != "" {
		return c.SendString(local["id"])
	}
	return c.SendString(string(c.Body()))
}

func clonedIntoGoroutine(c fiber.Ctx) error {
	id := strings.Clone(c.Params("id"))
	go func() { _ = id }()
	return c.Next()
}

func helperParamUntracked(b []byte) {
	// A plain []byte parameter of a top-level function carries no provable
	// provenance: the analysis stays within one function and its literals.
	lastBody = b
}

func deferredUse(c fiber.Ctx) error {
	id := c.Params("id")
	defer func() { _ = id }() // runs before the handler returns to fiber
	return c.Next()
}
