package logging

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
)

// processRedactor scrubs every record of the loggers returned by For.
var processRedactor = NewRedactor()

// Scrub removes credentials from s and encodes its control characters (the
// shared Redactor's ScrubString), for values that must be cleaned before they
// are put in a message or capped.
func Scrub(s string) string { return processRedactor.ScrubString(s) }

// For returns a logger for component that writes to the process logger
// (slog.Default, which `rgt-vault serve` replaces with the hardened logger).
// The default is looked up on EVERY record, so a logger installed (or restored)
// later is honoured, and every record is scrubbed and control-character encoded
// here as well, so a plain default logger (a test, an embedder that never
// installed the hardened one) can neither leak a credential nor be used to
// forge a line.
func For(component string) *slog.Logger {
	return slog.New(&lazyHandler{ops: []lazyOp{{attrs: []slog.Attr{slog.String(FieldComponent, component)}}}})
}

// lazyHandler resolves slog.Default() at use time and wraps it in the
// sanitizing handler. ops replays WithAttrs/WithGroup in order.
type lazyHandler struct {
	ops []lazyOp
}

type lazyOp struct {
	attrs []slog.Attr
	group string
}

func (h *lazyHandler) target() slog.Handler {
	t := slog.Default().Handler()
	if _, hardened := t.(*sanitizingHandler); !hardened {
		// A plain default: scrub here. The hardened logger of `serve` already
		// scrubs once, and scrubbing twice would only cost CPU.
		t = &sanitizingHandler{next: t, redactor: processRedactor}
	}
	for _, op := range h.ops {
		if op.group != "" {
			t = t.WithGroup(op.group)
		} else {
			t = t.WithAttrs(op.attrs)
		}
	}
	return t
}

func (h *lazyHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return slog.Default().Handler().Enabled(ctx, l)
}

func (h *lazyHandler) Handle(ctx context.Context, r slog.Record) error {
	return h.target().Handle(ctx, r)
}

func (h *lazyHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	ops := append(append([]lazyOp(nil), h.ops...), lazyOp{attrs: attrs})
	return &lazyHandler{ops: ops}
}

func (h *lazyHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	ops := append(append([]lazyOp(nil), h.ops...), lazyOp{group: name})
	return &lazyHandler{ops: ops}
}

// AsLogf adapts l to the printf-style hooks the runtime still exposes (for
// example approval.LogNotifier.Logf, server.StackOptions.Logf). The formatted
// line becomes the record message, so the handler scrubs credentials from it
// and encodes control characters. The level follows the line's leading word:
// "ERROR"/"PANIC" log at error, "WARNING"/"WARN" at warn, anything else at
// info. A nil l means the process logger at the time of the call.
func AsLogf(l *slog.Logger) func(format string, args ...any) {
	return func(format string, args ...any) {
		lg := l
		if lg == nil {
			lg = slog.Default()
		}
		msg := fmt.Sprintf(format, args...)
		lvl := levelOfLine(msg)
		if !lg.Enabled(context.Background(), lvl) {
			return
		}
		lg.Log(context.Background(), lvl, strings.TrimRight(msg, "\r\n"))
	}
}

func levelOfLine(msg string) slog.Level {
	head := msg
	if len(head) > 8 {
		head = head[:8]
	}
	head = strings.ToUpper(head)
	switch {
	case strings.HasPrefix(head, "ERROR"), strings.HasPrefix(head, "PANIC"):
		return slog.LevelError
	case strings.HasPrefix(head, "WARN"):
		return slog.LevelWarn
	}
	return slog.LevelInfo
}

// Multi fans every record out to all of the given loggers' handlers (for
// example a text logger on stderr plus a JSON logger on a file). Each handler
// keeps its own Redactor and level.
func Multi(loggers ...*slog.Logger) *slog.Logger {
	hs := make([]slog.Handler, 0, len(loggers))
	for _, l := range loggers {
		if l != nil {
			hs = append(hs, l.Handler())
		}
	}
	return slog.New(slog.NewMultiHandler(hs...))
}
