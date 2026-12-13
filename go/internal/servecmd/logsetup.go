package servecmd

import (
	"errors"
	"log"
	"log/slog"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/logging"
)

// logSetup is the process logger of one `serve` run.
type logSetup struct {
	logger *slog.Logger
	// file is the --log-file writer (nil without it); SIGHUP reopens it.
	file *logging.FileWriter

	restore func()
}

// setupLogging builds the hardened logger (internal/logging) and installs it as
// the process default, so that the packages the server is built from (server,
// handlers, approval, hooks, actions, totp, gateway, mcp) and every stray
// log.Printf all reach the same Redactor: credentials scrubbed, control
// characters encoded, nothing written around it.
//
// The log always goes to env.LogOutput (stderr by default) as readable
// key=value text. With --log-file the same records are also written to that
// file as JSON lines (0600, no symlink followed, reopened on SIGHUP); stderr
// keeps its copy so the journal still has one the daemon user cannot edit.
func setupLogging(cfg config, env Env) (*logSetup, error) {
	text, err := logging.New(
		logging.WithWriter(env.logOutput()),
		logging.WithFormat(logging.FormatText),
		logging.WithLevelString(cfg.logLevel),
	)
	if err != nil {
		return nil, err
	}
	ls := &logSetup{logger: text}
	if cfg.logFile != "" {
		jsonLogger, closer, err := logging.NewWithCloser(
			logging.WithFile(cfg.logFile),
			logging.WithFormat(logging.FormatJSON),
			logging.WithLevelString(cfg.logLevel),
		)
		if err != nil {
			return nil, err
		}
		fw, ok := closer.(*logging.FileWriter)
		if !ok {
			_ = closer.Close()
			return nil, errors.New("logging: --log-file did not yield a reopenable file writer")
		}
		ls.file = fw
		ls.logger = logging.Multi(text, jsonLogger)
	}

	prev, prevOut, prevFlags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(ls.logger)
	ls.restore = func() {
		// Only undo what this run did: if something else installed another
		// default since (a nested Run, a test), leave it alone.
		if slog.Default() != ls.logger {
			return
		}
		slog.SetDefault(prev)
		// SetDefault redirected the log package into the handler and does not
		// undo that when the previous default is put back.
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
	}
	return ls, nil
}

// Close puts the previous default logger back and closes the log file.
func (l *logSetup) Close() {
	if l == nil {
		return
	}
	if l.restore != nil {
		l.restore()
		l.restore = nil
	}
	if l.file != nil {
		_ = l.file.Close()
	}
}
