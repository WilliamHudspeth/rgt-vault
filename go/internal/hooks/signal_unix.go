//go:build unix

package hooks

import (
	"os"
	"os/signal"
	"syscall"
)

func notifyFreezeSignals(ch chan os.Signal) (stop func()) {
	signal.Notify(ch, syscall.SIGUSR1, syscall.SIGUSR2)
	return func() { signal.Stop(ch) }
}

func deliverFreezeSignal(f Freezer, s os.Signal) {
	switch s {
	case syscall.SIGUSR1:
		f.Freeze("USR1 signal")
	case syscall.SIGUSR2:
		f.Unfreeze("USR2 signal")
	}
}
