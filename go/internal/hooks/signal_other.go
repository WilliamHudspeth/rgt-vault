//go:build !unix

package hooks

import "os"

// Without POSIX signals (Windows) nothing is captured, as in Python. Use the
// freeze file there.
func notifyFreezeSignals(chan os.Signal) (stop func()) { return func() {} }

func deliverFreezeSignal(Freezer, os.Signal) {}
