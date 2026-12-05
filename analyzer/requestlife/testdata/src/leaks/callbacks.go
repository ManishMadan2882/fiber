// Stream writers and hijack handlers run after the handler has returned.
package leaks

import (
	"bufio"
	"net"

	fiber "github.com/gofiber/fiber/v3"
)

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

func responseStreamWriter(c fiber.Ctx) error {
	id := c.Get("X-Request-ID")
	c.Response().SetBodyStreamWriter(func(w *bufio.Writer) { // want `result of \(fiber\.Ctx\)\.Get escapes the handler: captured by a stream writer that runs after the handler returns`
		_, _ = w.WriteString(id)
	})
	return nil
}

func hijackLeak(c fiber.Ctx) error {
	c.Hijack(func(conn net.Conn) { // want `fiber\.Ctx escapes the handler: captured by a hijack handler that runs after the handler returns`
		_, _ = conn.Write(c.Body())
	})
	return nil
}
