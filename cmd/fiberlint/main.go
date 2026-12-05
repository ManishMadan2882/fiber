// Fiberlint runs Fiber's static analyzers as a go vet tool.
//
// It currently ships one analyzer, requestlife, which reports request-scoped
// data — the fiber.Ctx itself and the values its request-scoped methods
// return — that provably escapes the handler it belongs to.
//
// Install the tool and hand it to go vet:
//
//	go install github.com/gofiber/fiber/v3/cmd/fiberlint@latest
//	go vet -vettool=$(which fiberlint) ./...
package main

import (
	"golang.org/x/tools/go/analysis/unitchecker"

	"github.com/gofiber/fiber/v3/analyzer/requestlife"
)

func main() {
	unitchecker.Main(requestlife.Analyzer)
}
