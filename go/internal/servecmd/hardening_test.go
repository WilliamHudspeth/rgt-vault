package servecmd

import (
	"fmt"
	"strings"
	"testing"
)

func TestEnvTrue(t *testing.T) {
	for v, want := range map[string]bool{"1": true, "true": true, "TRUE": true, " yes ": true, "on": true,
		"": false, "0": false, "false": false, "no": false, "off": false, "2": false} {
		if got := envTrue(v); got != want {
			t.Errorf("envTrue(%q) = %v, want %v", v, got, want)
		}
	}
}

// RGT-514: --no-memory-hardening and RGT_VAULT_NO_MEMORY_HARDENING both turn
// the hardening off; the default is on.
func TestNoMemoryHardeningFlagAndEnv(t *testing.T) {
	cases := []struct {
		name string
		f    Flags
		env  map[string]string
		want bool
	}{
		{"default", Flags{}, nil, false},
		{"flag", Flags{NoMemoryHardening: true}, nil, true},
		{"env 1", Flags{}, map[string]string{EnvNoMemoryHardening: "1"}, true},
		{"env 0", Flags{}, map[string]string{EnvNoMemoryHardening: "0"}, false},
		{"env junk is not an opt-out", Flags{}, map[string]string{EnvNoMemoryHardening: "maybe"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := c.f
			f.ApprovalTimeout = DefaultApprovalTimeout
			cfg, err := parseConfig(f, &VaultFlags{}, func(k string) string { return c.env[k] })
			if err != nil {
				t.Fatal(err)
			}
			if cfg.noMemoryHardening != c.want {
				t.Fatalf("noMemoryHardening = %v, want %v", cfg.noMemoryHardening, c.want)
			}
		})
	}
}

func TestLogHardening(t *testing.T) {
	logs := func(r hardeningReport) string {
		var b strings.Builder
		logHardening(func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }, r)
		return b.String()
	}
	if out := logs(hardeningReport{OptedOut: true}); !strings.Contains(out, "WARNING") ||
		!strings.Contains(out, "OFF") || !strings.Contains(out, EnvNoMemoryHardening) || !strings.Contains(out, "/proc/PID/mem") {
		t.Errorf("the opt-out must be a loud WARNING naming the switch and the risk: %q", out)
	}
	if out := logs(hardeningReport{Applied: []string{"PR_SET_DUMPABLE=0", "RLIMIT_CORE=1"}}); !strings.Contains(out, "PR_SET_DUMPABLE=0") ||
		strings.Contains(out, "WARNING") {
		t.Errorf("applied hardening: %q", out)
	}
	if out := logs(hardeningReport{Applied: []string{"PR_SET_DUMPABLE=0"}, Problems: []string{"RLIMIT_CORE: boom"}}); !strings.Contains(out, "WARNING: memory hardening incomplete: RLIMIT_CORE: boom") {
		t.Errorf("a failed step must be a WARNING: %q", out)
	}
	if out := logs(hardeningReport{Unsupported: true}); !strings.Contains(out, "Linux only") {
		t.Errorf("unsupported platform note: %q", out)
	}
}
