package logging

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
)

// For returns the process-wide logger (slog.Default, which `rgt-vault serve`
// replaces with the hardened logger) tagged with component. It is resolved on
// every call, so a logger installed later with slog.SetDefault is picked up.
func For(component string) *slog.Logger {
	return slog.Default().With(slog.String(FieldComponent, component))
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
