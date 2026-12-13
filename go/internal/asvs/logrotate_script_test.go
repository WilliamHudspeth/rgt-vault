package asvs

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// runPostrotate executes the postrotate body of deploy/logrotate.d/rgt-vault
// with stub systemctl and logger commands. active lists the units that
// `systemctl is-active` reports active; failing lists the units whose `systemctl kill` fails.
func runPostrotate(t *testing.T, active []string, failing []string) (exit int, stubLog string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs /bin/sh")
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "logrotate.d", "rgt-vault"))
	if err != nil {
		t.Fatal(err)
	}
	_, _, scripts, err := parseLogrotateStanza(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Join(scripts["postrotate"], "\n")

	dir := t.TempDir()
	logFile := filepath.Join(dir, "calls.log")
	stub := func(name, script string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	kill := `for u in ` + strings.Join(failing, " ") + `; do [ "$5" = "$u" ] && exit 1; done; exit 0`
	stub("systemctl", `echo "systemctl $*" >> "`+logFile+`"
case "$1" in
  is-active) for u in `+strings.Join(active, " ")+`; do [ "$3" = "$u" ] && exit 0; done; exit 3 ;;
  kill) `+kill+` ;;
esac
`)
	stub("logger", `echo "logger $*" >> "`+logFile+`"`+"\n")

	// Run it as a script file (logrotate itself writes it to a temp file and runs it).
	script := filepath.Join(dir, "postrotate.script")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(script)
	cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
	err = cmd.Run()
	if ee, ok := err.(*exec.ExitError); ok {
		exit = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(logFile)
	return exit, string(b)
}

// The postrotate script signals every active Go unit, and when it cannot signal
// ANY unit it says so (journal, daemon.err) and fails: otherwise the daemon keeps
// writing to the rotated file, which is compressed and deleted (RGT-512 review).
func TestLogrotatePostrotateSignalsOrComplains(t *testing.T) {
	t.Run("one unit active", func(t *testing.T) {
		exit, log := runPostrotate(t, []string{"rgt-vault-go-file.service"}, nil)
		if exit != 0 || !strings.Contains(log, "systemctl kill -s HUP --kill-whom=main rgt-vault-go-file.service") || strings.Contains(log, "logger") {
			t.Errorf("exit %d, calls:\n%s", exit, log)
		}
		if strings.Contains(log, "kill -s HUP --kill-whom=main rgt-vault-go.service") {
			t.Errorf("signalled a unit that is not active:\n%s", log)
		}
	})
	t.Run("both active", func(t *testing.T) {
		exit, log := runPostrotate(t, []string{"rgt-vault-go.service", "rgt-vault-go-file.service"}, nil)
		if exit != 0 || strings.Count(log, "systemctl kill") != 2 {
			t.Errorf("exit %d, calls:\n%s", exit, log)
		}
	})
	t.Run("none active", func(t *testing.T) {
		exit, log := runPostrotate(t, nil, nil)
		if exit == 0 || !strings.Contains(log, "logger -t rgt-vault-logrotate -p daemon.err") || !strings.Contains(log, "no rgt-vault unit was signalled") {
			t.Errorf("exit %d, calls:\n%s", exit, log)
		}
	})
	t.Run("one signalled, one fails", func(t *testing.T) {
		exit, log := runPostrotate(t, []string{"rgt-vault-go.service", "rgt-vault-go-file.service"}, []string{"rgt-vault-go-file.service"})
		if exit == 0 || !strings.Contains(log, "SIGHUP to rgt-vault-go-file.service failed") || strings.Count(log, "systemctl kill") != 2 {
			t.Errorf("a partial failure passed: exit %d, calls:\n%s", exit, log)
		}
	})
	t.Run("signal fails", func(t *testing.T) {
		exit, log := runPostrotate(t, []string{"rgt-vault-go.service"}, []string{"rgt-vault-go.service"})
		if exit == 0 || !strings.Contains(log, "daemon.err") {
			t.Errorf("a failed signal passed silently: exit %d, calls:\n%s", exit, log)
		}
	})
}
