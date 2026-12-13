// Package logtest installs the hardened logger as the process default for the
// duration of a test, writing to a buffer the test inspects. Packages log
// through logging.For (slog.Default), so a test that wants to see - and check
// the redaction of - what a component logs calls Install.
//
// Tests that Install must not run in parallel: the default logger is global.
package logtest

import (
	"io"
	"log"
	"log/slog"
	"testing"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/logging"
)

// Install makes the hardened text logger writing to w the process default and
// restores the previous default (and the log package's output) when the test
// ends. Records are text (key=value), at debug level.
func Install(t testing.TB, w io.Writer) *slog.Logger {
	t.Helper()
	return install(t, w, logging.FormatText)
}

// InstallJSON is Install with JSON lines.
func InstallJSON(t testing.TB, w io.Writer) *slog.Logger {
	t.Helper()
	return install(t, w, logging.FormatJSON)
}

func install(t testing.TB, w io.Writer, f logging.Format) *slog.Logger {
	t.Helper()
	l, err := logging.New(logging.WithWriter(w), logging.WithFormat(f), logging.WithLevel(slog.LevelDebug))
	if err != nil {
		t.Fatalf("logtest: %v", err)
	}
	prev, prevOut, prevFlags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(l)
	t.Cleanup(func() {
		slog.SetDefault(prev)
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
	})
	return l
}
