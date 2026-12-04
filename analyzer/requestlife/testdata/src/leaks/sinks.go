package leaks

import (
	"bufio"
	"net"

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

func stateCopiedValue(c fiber.Ctx) error {
	c.App().State().Set("method", c.Method())
	return c.Next()
}

func streamWriterLeak(c fiber.Ctx) error {
	return c.SendStreamWriter(func(w *bufio.Writer) { // want `fiber\.Ctx escapes the handler: captured by a stream writer that runs after the handler returns`
		_, _ = w.WriteString(c.Params("id"))
	})
}

func streamWriterDerived(c fiber.Ctx) error {
	id := c.Params("id")
	return c.SendStreamWriter(func(w *bufio.Writer) { // want `result of \(fiber\.Ctx\)\.Params escapes the handler: captured by a stream writer that runs after the handler returns`
		_, _ = w.WriteString(id)
	})
}

func streamWriterCopied(c fiber.Ctx) error {
	id := string(c.Request().Body())
	return c.SendStreamWriter(func(w *bufio.Writer) {
		_, _ = w.WriteString(id)
	})
}

func hijackLeak(c fiber.Ctx) error {
	c.Hijack(func(conn net.Conn) { // want `fiber\.Ctx escapes the handler: captured by a hijack handler that runs after the handler returns`
		_, _ = conn.Write(c.Body())
	})
	return nil
}
