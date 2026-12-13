package servecmd

import (
	"strings"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/approval"
)

// Batch H2 flags: --require-approval-for, --security-webhook-url.

func TestRequireApprovalForParsing(t *testing.T) {
	home := map[string]string{"HOME": t.TempDir()}
	cfg, err := parse(flagsOf(nil), env(home))
	if err != nil || len(cfg.gatedOps) != 0 || cfg.approvalActive() {
		t.Fatalf("default: %+v %v", cfg.gatedOps, err)
	}
	cfg, err = parse(flagsOf(func(f *Flags) { f.RequireApprovalFor = "set, revoke" }), env(home))
	if err != nil || len(cfg.gatedOps) != 2 || cfg.gatedOps[0] != approval.OpRevoke || cfg.gatedOps[1] != approval.OpSet || !cfg.approvalActive() {
		t.Fatalf("flag: %+v %v", cfg.gatedOps, err)
	}
	// The environment is the fallback, the flag wins.
	e := map[string]string{"HOME": home["HOME"], "RGT_VAULT_REQUIRE_APPROVAL_FOR": "all"}
	if cfg, err = parse(flagsOf(nil), env(e)); err != nil || len(cfg.gatedOps) != 3 {
		t.Fatalf("env: %+v %v", cfg.gatedOps, err)
	}
	if cfg, err = parse(flagsOf(func(f *Flags) { f.RequireApprovalFor = "rotate" }), env(e)); err != nil || len(cfg.gatedOps) != 1 {
		t.Fatalf("flag over env: %+v %v", cfg.gatedOps, err)
	}
	// A typo must not silently leave an operation ungated.
	for _, bad := range []string{"sett", "read", "set,delete"} {
		if _, err := parse(flagsOf(func(f *Flags) { f.RequireApprovalFor = bad }), env(home)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestGatedOpsImplyApprovalRules(t *testing.T) {
	home := map[string]string{"HOME": t.TempDir()}
	// A TOTP file now also works with --require-approval-for alone.
	if _, err := parse(flagsOf(func(f *Flags) { f.TOTPSecretFile = "/x"; f.RequireApprovalFor = "set" }), env(home)); err != nil {
		t.Fatalf("totp with gated ops: %v", err)
	}
	if _, err := parse(flagsOf(func(f *Flags) { f.TOTPSecretFile = "/x" }), env(home)); err == nil || !strings.Contains(err.Error(), "--require-approval") {
		t.Fatalf("totp without approval: %v", err)
	}
	// Legacy mode needs a separate operator token for gated operations too:
	// otherwise the agent token could approve its own request.
	_, err := parse(flagsOf(func(f *Flags) { f.LegacySharedToken = true; f.RequireApprovalFor = "set" }), env(home))
	if err == nil || !strings.Contains(err.Error(), "--operator-token-file") {
		t.Fatalf("legacy gated ops without operator token: %v", err)
	}
	// The response write deadline must outlast an approval wait.
	cfg := config{gatedOps: []approval.GatedOp{approval.OpSet}, approvalTimeout: 120 * time.Second}
	if got := writeTimeout(cfg); got != 180*time.Second {
		t.Fatalf("writeTimeout with gated ops = %v", got)
	}
}

func TestSecurityWebhookFlags(t *testing.T) {
	home := map[string]string{"HOME": t.TempDir()}
	cfg, err := parse(flagsOf(func(f *Flags) { f.SecurityWebhookURL = "http://127.0.0.1:9/hook" }), env(home))
	if err != nil || cfg.securityWebhook != "http://127.0.0.1:9/hook" || cfg.securityWebhookRem {
		t.Fatalf("flag: %+v %v", cfg, err)
	}
	e := map[string]string{"HOME": home["HOME"], "RGT_VAULT_SECURITY_WEBHOOK_URL": "http://127.0.0.1:1/x"}
	if cfg, err = parse(flagsOf(nil), env(e)); err != nil || cfg.securityWebhook != "http://127.0.0.1:1/x" {
		t.Fatalf("env: %+v %v", cfg, err)
	}
	if _, err = parse(flagsOf(func(f *Flags) { f.SecurityWebhookAllowRemote = true }), env(home)); err == nil {
		t.Fatal("--security-webhook-allow-remote without a URL accepted")
	}
}

// RGT-509: a plain-http security webhook to a non-loopback host stops the
// server at startup, with an error that names the flag and the way out and
// never prints the URL (it may carry a token).
func TestSecurityWebhookSchemePolicy(t *testing.T) {
	home := map[string]string{"HOME": t.TempDir()}
	for _, raw := range []string{
		"http://hooks.example.com/services/tok_SECRETPATH",
		"ftp://hooks.example.com/tok_SECRETPATH",
		"https://user:tok_SECRETPATH@hooks.example.com/x",
		"hooks.example.com/tok_SECRETPATH",
	} {
		_, err := parse(flagsOf(func(f *Flags) { f.SecurityWebhookURL = raw; f.SecurityWebhookAllowRemote = true }), env(home))
		if err == nil {
			t.Errorf("flag: %q accepted", raw)
			continue
		}
		if strings.Contains(err.Error(), "SECRETPATH") {
			t.Errorf("flag: error echoes the URL: %v", err)
		}
		if !strings.Contains(err.Error(), "--security-webhook-url") {
			t.Errorf("flag: error does not name the flag: %v", err)
		}
		e := map[string]string{"HOME": home["HOME"], "RGT_VAULT_SECURITY_WEBHOOK_URL": raw}
		if _, err = parse(flagsOf(nil), env(e)); err == nil {
			t.Errorf("env: %q accepted", raw)
		}
	}
	_, err := parse(flagsOf(func(f *Flags) { f.SecurityWebhookURL = "http://hooks.example.com/x" }), env(home))
	if err == nil || !strings.Contains(err.Error(), "--security-webhook-allow-insecure-http") || !strings.Contains(err.Error(), "https://") {
		t.Fatalf("error is not actionable: %v", err)
	}
	// https and loopback http are fine; the override admits plain http only.
	for _, ok := range []string{"https://hooks.example.com/x", "http://127.0.0.1:9/x", "http://localhost/x", "http://[::1]:9/x"} {
		if _, err := parse(flagsOf(func(f *Flags) { f.SecurityWebhookURL = ok }), env(home)); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	cfg, err := parse(flagsOf(func(f *Flags) {
		f.SecurityWebhookURL = "http://hooks.example.com/x"
		f.SecurityWebhookAllowInsecureHTTP = true
	}), env(home))
	if err != nil || !cfg.securityWebhookInsecure {
		t.Fatalf("override flag: %+v %v", cfg, err)
	}
	e := map[string]string{"HOME": home["HOME"], "RGT_VAULT_SECURITY_WEBHOOK_URL": "http://hooks.example.com/x",
		"RGT_VAULT_SECURITY_WEBHOOK_ALLOW_INSECURE_HTTP": "1"}
	if cfg, err = parse(flagsOf(nil), env(e)); err != nil || !cfg.securityWebhookInsecure {
		t.Fatalf("override env: %+v %v", cfg, err)
	}
	if _, err = parse(flagsOf(func(f *Flags) {
		f.SecurityWebhookURL = "ftp://hooks.example.com/x"
		f.SecurityWebhookAllowInsecureHTTP = true
	}), env(home)); err == nil {
		t.Fatal("the override admitted ftp")
	}
	if _, err = parse(flagsOf(func(f *Flags) { f.SecurityWebhookAllowInsecureHTTP = true }), env(home)); err == nil {
		t.Fatal("--security-webhook-allow-insecure-http without a URL accepted")
	}
}

func TestH2FlagsRegistered(t *testing.T) {
	cmd := NewCommand(Env{}, nil)
	for _, name := range []string{"require-approval-for", "security-webhook-url", "security-webhook-allow-remote", "security-webhook-allow-insecure-http"} {
		if cmd.Flags().Lookup(name) == nil {
			t.Errorf("flag --%s missing", name)
		}
	}
}

func TestSecurityWebhookFlagIsDeprecated(t *testing.T) {
	cmd := NewCommand(Env{}, nil)
	f := cmd.Flags().Lookup("security-webhook-url")
	if f == nil || f.Deprecated == "" || !strings.Contains(f.Deprecated, "RGT_VAULT_SECURITY_WEBHOOK_URL") || !f.Hidden {
		t.Fatalf("flag = %+v", f)
	}
}

// RGT-509 review (Kilo): the override env var takes the usual boolean
// spellings, and a typo stops start-up instead of reading as "off".
func TestSecurityWebhookInsecureEnvSpellings(t *testing.T) {
	home := map[string]string{"HOME": t.TempDir()}
	for _, v := range []string{"1", "true", "TRUE", "yes", "on"} {
		e := map[string]string{"HOME": home["HOME"], "RGT_VAULT_SECURITY_WEBHOOK_URL": "http://hooks.example.com/x",
			"RGT_VAULT_SECURITY_WEBHOOK_ALLOW_INSECURE_HTTP": v}
		cfg, err := parse(flagsOf(nil), env(e))
		if err != nil || !cfg.securityWebhookInsecure {
			t.Errorf("%q: %+v %v", v, cfg, err)
		}
	}
	e := map[string]string{"HOME": home["HOME"], "RGT_VAULT_SECURITY_WEBHOOK_URL": "https://hooks.example.com/x",
		"RGT_VAULT_SECURITY_WEBHOOK_ALLOW_INSECURE_HTTP": "ture"}
	if _, err := parse(flagsOf(nil), env(e)); err == nil || !strings.Contains(err.Error(), "RGT_VAULT_SECURITY_WEBHOOK_ALLOW_INSECURE_HTTP") {
		t.Fatalf("a typo was accepted or not named: %v", err)
	}
}

// MED-1 of the PR #107 review: the replay quota is an operator setting.
func TestCapabilityReplayAgentQuotaSetting(t *testing.T) {
	home := map[string]string{"HOME": t.TempDir()}
	cfg, err := parse(flagsOf(nil), env(home))
	if err != nil || cfg.replayAgentQuota != 0 {
		t.Fatalf("default: %+v %v", cfg, err)
	}
	if cfg, err = parse(flagsOf(func(f *Flags) { f.CapabilityReplayAgentQuota = 2000 }), env(home)); err != nil || cfg.replayAgentQuota != 2000 {
		t.Fatalf("flag: %+v %v", cfg, err)
	}
	e := map[string]string{"HOME": home["HOME"], "RGT_VAULT_CAPABILITY_REPLAY_AGENT_QUOTA": "3000"}
	if cfg, err = parse(flagsOf(nil), env(e)); err != nil || cfg.replayAgentQuota != 3000 {
		t.Fatalf("env: %+v %v", cfg, err)
	}
	if cfg, err = parse(flagsOf(func(f *Flags) { f.CapabilityReplayAgentQuota = 5 }), env(e)); err != nil || cfg.replayAgentQuota != 5 {
		t.Fatalf("the flag wins over the env var: %+v %v", cfg, err)
	}
	for _, bad := range []int{-1, 4097, 1 << 20} {
		if _, err := parse(flagsOf(func(f *Flags) { f.CapabilityReplayAgentQuota = bad }), env(home)); err == nil || !strings.Contains(err.Error(), "--capability-replay-agent-quota") {
			t.Errorf("%d accepted or unnamed: %v", bad, err)
		}
	}
	e["RGT_VAULT_CAPABILITY_REPLAY_AGENT_QUOTA"] = "lots"
	if _, err := parse(flagsOf(nil), env(e)); err == nil {
		t.Fatal("a non-number env var was accepted")
	}
	if NewCommand(Env{}, nil).Flags().Lookup("capability-replay-agent-quota") == nil {
		t.Fatal("the flag is not registered")
	}
}
