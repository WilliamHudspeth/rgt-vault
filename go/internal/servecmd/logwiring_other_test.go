//go:build !unix

package servecmd

import "testing"

// reopenLogFile: no SIGHUP on this platform.
func reopenLogFile(*testing.T, *tlsRun) {}
