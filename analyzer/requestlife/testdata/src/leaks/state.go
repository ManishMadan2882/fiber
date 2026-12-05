// The application State lives as long as the app.
package leaks

import (
	fiber "github.com/gofiber/fiber/v3"
)

func stateLeak(c fiber.Ctx) error {
	c.App().State().Set("token", c.Get("Authorization")) // want `result of \(fiber\.Ctx\)\.Get escapes the handler: stored in the application State`
	return c.Next()
}

func stateCtxLeak(c fiber.Ctx) error {
	c.App().State().Set("ctx", c) // want `fiber\.Ctx escapes the handler: stored in the application State`
	return c.Next()
}

func stateKey(c fiber.Ctx) error {
	c.App().State().Set(c.Params("key"), 1) // want `result of \(fiber\.Ctx\)\.Params escapes the handler: stored in the application State`
	return nil
}

func stateCopiedValue(c fiber.Ctx) error {
	c.App().State().Set("method", c.Method())
	return c.Next()
}

func stateMethodValue(c fiber.Ctx) error {
	set := c.App().State().Set
	set("token", c.Get("Authorization")) // want `result of \(fiber\.Ctx\)\.Get escapes the handler: stored in the application State`
	return c.Next()
}
