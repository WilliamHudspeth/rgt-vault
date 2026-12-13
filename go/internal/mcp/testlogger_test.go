package mcp

import (
	"io"
	"log/slog"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/logging"
)

// testLogger is the hardened logger writing readable text to w.
func testLogger(w io.Writer) *slog.Logger {
	l, err := logging.New(logging.WithWriter(w), logging.WithFormat(logging.FormatText))
	if err != nil {
		panic(err)
	}
	return l
}
