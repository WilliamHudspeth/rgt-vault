package servecmd

import (
	"strings"
	"testing"
)

// RGT-540: --freeze-file (env RGT_VAULT_FREEZE_FILE) and --hook off|log
// (env RGT_VAULT_HOOK, default off).
func TestFreezeAndHookFlags(t *testing.T) {
	home := map[string]string{"HOME": t.TempDir()}
	cfg, err := parse(flagsOf(nil), env(home))
	if err != nil || cfg.hookMode != "off" || cfg.freezeFile != "" {
		t.Fatalf("defaults: %q %q %v", cfg.hookMode, cfg.freezeFile, err)
	}
	cfg, err = parse(flagsOf(func(f *Flags) { f.Hook, f.FreezeFile = "log", "/run/freeze" }), env(home))
	if err != nil || cfg.hookMode != "log" || cfg.freezeFile != "/run/freeze" {
		t.Fatalf("flags: %q %q %v", cfg.hookMode, cfg.freezeFile, err)
	}
	e := map[string]string{"HOME": home["HOME"], "RGT_VAULT_HOOK": "log", "RGT_VAULT_FREEZE_FILE": "/e/freeze"}
	cfg, err = parse(flagsOf(nil), env(e))
	if err != nil || cfg.hookMode != "log" || cfg.freezeFile != "/e/freeze" {
		t.Fatalf("env: %q %q %v", cfg.hookMode, cfg.freezeFile, err)
	}
	for _, bad := range []string{"webhook", "two_factor", "OFF", "soar"} {
		if _, err := parse(flagsOf(func(f *Flags) { f.Hook = bad }), env(home)); err == nil || !strings.Contains(err.Error(), "--hook") {
			t.Errorf("--hook %s: %v", bad, err)
		}
	}
	fs := NewCommand(Env{}, nil).Flags()
	for _, name := range []string{"freeze-file", "hook"} {
		if fs.Lookup(name) == nil {
			t.Errorf("flag --%s not registered", name)
		}
	}
}

func TestArgsRunServe(t *testing.T) {
	for _, c := range []struct {
		args []string
		want bool
	}{
		{[]string{"serve"}, true},
		{[]string{"--db", "x.db", "serve", "--port", "0"}, true},
		{[]string{"get", "k"}, false},
		{[]string{"--", "serve"}, false},
		{nil, false},
	} {
		if got := ArgsRunServe(c.args); got != c.want {
			t.Errorf("%v: %v", c.args, got)
		}
	}
	// The early capture is handed to the next Run exactly once.
	CaptureFreezeSignalsEarly()
	CaptureFreezeSignalsEarly()
	first := takeFreezeSignals()
	defer first.Stop()
	second := takeFreezeSignals()
	defer second.Stop()
	if first == second {
		t.Fatal("the early capture was handed out twice")
	}
}

// --allow-writable-freeze-dir without --freeze-file is a mistake.
func TestAllowWritableFreezeDirNeedsFreezeFile(t *testing.T) {
	home := map[string]string{"HOME": t.TempDir()}
	_, err := parse(flagsOf(func(f *Flags) { f.AllowWritableFreezeDir = true }), env(home))
	if err == nil || !strings.Contains(err.Error(), "needs --freeze-file") {
		t.Fatalf("got %v", err)
	}
	if _, err := parse(flagsOf(func(f *Flags) { f.AllowWritableFreezeDir, f.FreezeFile = true, "/x/freeze" }), env(home)); err != nil {
		t.Fatal(err)
	}
	if NewCommand(Env{}, nil).Flags().Lookup("allow-writable-freeze-dir") == nil {
		t.Fatal("flag not registered")
	}
}
