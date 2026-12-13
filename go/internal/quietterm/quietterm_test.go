package quietterm

import (
	"os"
	"testing"
)

func TestInitSetsDumbAndRestoreIsIdempotent(t *testing.T) {
	if got := os.Getenv("TERM"); got != "dumb" {
		t.Fatalf("init must set TERM=dumb before bubbletea's init, got %q", got)
	}
	savedTerm, hadTerm, restoreRan = "xterm-test", true, false
	Restore()
	if got := os.Getenv("TERM"); got != "xterm-test" {
		t.Fatalf("TERM = %q after Restore", got)
	}
	_ = os.Setenv("TERM", "changed")
	Restore() // second call is a no-op
	if got := os.Getenv("TERM"); got != "changed" {
		t.Fatalf("Restore ran twice: TERM = %q", got)
	}
	savedTerm, hadTerm, restoreRan = "", false, false
	Restore()
	if _, ok := os.LookupEnv("TERM"); ok {
		t.Fatal("TERM was unset at start and must be unset again")
	}
}
