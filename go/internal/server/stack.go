package server

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/actions"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/approval"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/capabilities"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/captoken"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/honeycap"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/hooks"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/kdf"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/logging"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/memwipe"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/providers"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/secfile"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/server/handlers"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/totp"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/vault"
)

// DefaultDBPath is Python's --db default (expanded at use).
const DefaultDBPath = "~/.secure-vault/vault.db"

// Provider names accepted by StackOptions.Provider (python --provider).
const (
	ProviderKeyring  = "keyring"
	ProviderPlatform = "platform"
	// ProviderFile is the key-file provider (RGT-522): an explicit
	// --master-key-file, a systemd credential, or the per-vault default
	// ~/.config/rgt-vault/keys/<vault-id>.key.
	ProviderFile = "file"
)

// StackOptions describe the vault the server runs on: the Go equivalent of
// `rgt-vault --db --policy --provider serve [--require-approval
// --totp-secret-file --approval-timeout --allow-private-network]`, plus
// HarnessKeyFile, which Python never wired (so its capability endpoint
// always failed closed, old-plan N2).
type StackOptions struct {
	// DBPath is the vault database; keychain.json lives next to it.
	// Empty means DefaultDBPath. A leading "~/" is expanded.
	DBPath string
	// PolicyFile is the ABAC policy YAML. Empty means no policy: every
	// request is denied (Python's default).
	PolicyFile string
	// Provider is "keyring" (default, as in Python), "platform"
	// (DPAPI / macOS Keychain / TPM, from the environment) or "file".
	// Ignored when MasterProvider is set.
	Provider string
	// MasterKeyFile is the explicit key file of the "file" provider.
	MasterKeyFile string
	// MasterProvider overrides Provider (tests, embedding).
	MasterProvider vault.MasterProvider

	// RequireApproval puts a live approval broker in front of every unseal.
	RequireApproval bool
	// RequireApprovalFor additionally makes set, rotate and/or revoke wait
	// for operator approval (--require-approval-for; default none). It
	// creates the broker even without RequireApproval, which then still
	// gates only these operations, not reads.
	RequireApprovalFor []approval.GatedOp
	// Notifier receives approval security events. Nil logs a warning line.
	Notifier approval.Notifier
	// ApprovalCodeAttempts / ApprovalOperatorFails / ApprovalLockout tune the
	// bad-TOTP-code caps (zero = approval.DefaultMaxCodeAttempts / ...Fails /
	// ...Lockout).
	ApprovalCodeAttempts  int
	ApprovalOperatorFails int
	ApprovalLockout       time.Duration
	// ApprovalMaxPending / ApprovalMaxPendingPerAgent cap parked approval
	// requests globally and per requesting agent (zero =
	// approval.DefaultMaxPending / DefaultMaxPendingPerAgent). Over a cap a
	// request is refused (429), not queued.
	ApprovalMaxPending         int
	ApprovalMaxPendingPerAgent int
	// ApprovalUnavailableBackoff is how long the broker stops calling an
	// unusable TOTP verifier after repeated failures (default 10 s).
	ApprovalUnavailableBackoff time.Duration
	// TOTPSecretFile is the base32 TOTP secret (rgt-vault enroll-2fa) that
	// approving a require_2fa secret needs. Optional.
	TOTPSecretFile string
	// ApprovalTimeout is how long a request waits before it is denied
	// (0 = approval.DefaultTimeout, 120 s).
	ApprovalTimeout time.Duration

	// HarnessKeyFile is the shared HMAC key the harness signs v2 capability
	// tokens with (file contents, surrounding whitespace trimmed). Empty
	// means /v1/capabilities/execute fails closed.
	HarnessKeyFile string
	// HarnessPubKeyFiles are the Ed25519 public keys (PEM PUBLIC KEY) the
	// server trusts for v3 capability tokens, each under its KeyID
	// (RGT-519). The server only ever loads public keys: it cannot mint a
	// v3 token. With both HarnessKeyFile and HarnessPubKeyFiles set, a
	// token goes to exactly one verifier by its version ("v": 2 -> HMAC,
	// 3 -> Ed25519, anything else refused; captoken.VersionDispatcher).
	HarnessPubKeyFiles []string
	// ReplayAgentQuota is how many live single-use capability tokens one agent
	// may hold in the replay cache (RGT-510); 0 means
	// captoken.DefaultReplayAgentQuota. A token stays in the cache until it
	// expires, so the sustainable call rate is quota / token lifetime.
	ReplayAgentQuota int

	// AllowPrivateNetwork lets the built-in HTTP actions reach loopback and
	// private addresses (python --allow-private-network; SSRF risk).
	AllowPrivateNetwork bool

	// Destinations is the serve --destinations mode (RGT-523): enforce (the
	// zero value) or warn (temporary migration switch; relaxes only secrets
	// without a destinations entry).
	Destinations actions.DestinationMode

	// actionsOverride lets in-package tests adjust the action config (root
	// CAs, resolver and dial seams). Never set outside tests.
	actionsOverride func(*actions.Config)

	// RateLimit / RateWindow configure the vault's per-agent lease limiter
	// (zero = vault.DefaultRateLimit per vault.DefaultRateWindow).
	RateLimit  int
	RateWindow time.Duration

	// KDFParams for a NEW keychain (tests only; zero = Python's defaults).
	KDFParams kdf.Params

	// HookMode is the vault hook consulted before every sensitive
	// operation: "off" (the default, "") or "log" (serve --hook, RGT-540).
	HookMode string
	// FreezeFile is the kill switch file (serve --freeze-file, RGT-540):
	// while it exists every vault operation and agent call is refused.
	// Empty means no file (the SIGUSR1 freeze still works).
	FreezeFile string
	// FreezePoll is how often the freeze file is checked for a transition
	// (audit row, security event, pending approvals denied); zero means
	// DefaultFreezePoll. Requests check the file themselves.
	FreezePoll time.Duration
	// AllowWritableFreezeDir accepts a freeze file whose directory (or an
	// ancestor) other users could write to (serve
	// --allow-writable-freeze-dir). Such a user could delete the file and
	// lift the freeze, so by default it is refused at start-up.
	AllowWritableFreezeDir bool
	// Logf receives the freeze transitions and refusals (nil = log.Printf).
	Logf func(format string, args ...any)
	// Logger receives the built-in actions' records (nil = the process logger).
	Logger *slog.Logger
	// OwnAddrs is the list of the server's own listen addresses (host:port);
	// the HTTP actions refuse them as destinations (RGT-509). serve creates it
	// with the configured address and sets the address the listener really
	// bound once it listens (--port 0). nil means none.
	OwnAddrs *actions.AddrSet
}

// HookModes are the values StackOptions.HookMode accepts.
var HookModes = []string{"off", "log"}

// Stack is an open vault and everything the server needs around it.
type Stack struct {
	Vault  *vault.Vault
	Broker *approval.Broker // nil unless RequireApproval / RequireApprovalFor
	// GatedOps and Notifier are passed on to server.Config.
	GatedOps     []approval.GatedOp
	Notifier     approval.Notifier
	Actions      *actions.Registry
	Capabilities *capabilities.Registry
	// DBPath is the resolved database path.
	DBPath string
	// TokenFormats describes the capability tokens the server accepts, for
	// the start-up log ("" = none: capability execution fails closed).
	TokenFormats string
	// DestinationMode is the destination check's mode (shown at start-up).
	DestinationMode actions.DestinationMode
	// DestinationWarnings are the start-up lines about the destination
	// allow-list (mode, gaps per namespace, entries naming no stored
	// secret). They name namespaces only. serve logs each as a WARNING.
	DestinationWarnings []string
	// PolicyWarnings are start-up lines about policy keys the Go server
	// ignores (the per-rule "ttl"). serve logs each as a WARNING.
	PolicyWarnings []string
	// Hook is the vault hook (StackOptions.HookMode).
	Hook hooks.Hook
	// Freeze is the kill switch (never nil): HTTP gate, signals, status.
	Freeze *FreezeController
}

// Close stops the freeze controller and closes the vault.
func (s *Stack) Close() error {
	s.Freeze.Close()
	return s.Vault.Close()
}

// ExpandHome expands a leading "~/" (or a bare "~") to the home directory.
func ExpandHome(p string) (string, error) {
	if p != "~" && !strings.HasPrefix(p, "~/") && !strings.HasPrefix(p, `~\`) {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("expand %q: %w", p, err)
	}
	return filepath.Join(home, p[1:]), nil
}

// NewProvider returns the named master-secret provider (python
// _build_provider). The "file" provider reads its path from the
// environment; use [NewProviderWith] to pass --master-key-file.
func NewProvider(name string) (vault.MasterProvider, error) {
	return NewProviderWith(name, ProviderOptions{})
}

// ProviderOptions are the provider settings that do not come from the
// environment.
type ProviderOptions struct {
	// MasterKeyFile is the explicit key file of the "file" provider
	// (empty: $RGT_VAULT_MASTER_KEY_FILE, then the systemd credential, then
	// the per-vault default path).
	MasterKeyFile string
}

// NewProviderWith returns the named master-secret provider.
func NewProviderWith(name string, o ProviderOptions) (vault.MasterProvider, error) {
	switch name {
	case "", ProviderKeyring:
		return providers.NewKeyringProvider("", ""), nil
	case ProviderPlatform:
		return providers.NewPlatformProvider()
	case ProviderFile:
		path := firstNonEmpty(o.MasterKeyFile, os.Getenv(providers.EnvMasterKeyFile))
		if path != "" {
			var err error
			if path, err = ExpandHome(path); err != nil {
				return nil, err
			}
		}
		return providers.NewFileProvider(providers.FileOptions{Path: path})
	default:
		return nil, fmt.Errorf("unknown provider %q: use 'keyring', 'file' or 'platform'", name)
	}
}

// containerKeyAdvice is added to a refusal of the HMAC key file. A container
// secret mount often cannot satisfy chmod 600, so the way out is named.
const containerKeyAdvice = " (in a container the key must be owned by the user the server runs as, mode 0400 or " +
	"0600: run the server as root with the secret mounted with defaultMode 0400, or copy it into a 0700 " +
	"emptyDir with an init container; a systemd LoadCredential= key is accepted as it is; see docs/guides/providers.md)"

// observeTOTPFileBuf is a test seam: readTOTPSecret calls it with its read
// buffer after wiping it on a refusal (too large, empty, unreadable). Nil in
// production.
var observeTOTPFileBuf func(buf []byte)

// observeHarnessKey is a test seam: capabilityVerifier calls it last, after
// the wipe, with the harness key buffer it read. Nil in production.
var observeHarnessKey func(key []byte)

// readTrimmed reads a secret key file through secfile.OpenSecret, as `captoken
// mint --hmac-key-file` does (RGT-546; both with captoken.MaxHMACKeyFile and
// the credential rule): owned by the user or root, not accessible to group or
// others, a single hard link, a directory chain nobody else can write to (and
// the same for the folder of every symlink on the way); on Windows an
// owner-only ACL. A 0644 HMAC key is refused. Surrounding whitespace is
// trimmed.
//
// Credential is set unconditionally on purpose: the credential rule looks only
// at the file (owned by root, mode at most 0440, root-owned directory,
// read-only tmpfs or ramfs), never at who asks, and that is exactly what
// systemd LoadCredential= and container secret mounts produce. Nothing that is
// not already protected that way is accepted because of it.
//
// The key returned is the caller's to wipe once the verifier has copied it.
func readTrimmed(path, what string) ([]byte, error) {
	p, err := ExpandHome(path)
	if err != nil {
		return nil, err
	}
	b, err := secfile.OpenSecret(p, secfile.Options{MaxSize: captoken.MaxHMACKeyFile, Credential: true})
	if err != nil {
		// A root-owned 0400/0600 secret mounted for a non-root server fails at
		// open with EACCES, not as an insecure file: the container advice
		// applies to both.
		if errors.Is(err, secfile.ErrInsecure) || errors.Is(err, fs.ErrPermission) {
			return nil, fmt.Errorf("read %s: %w%s", what, err, containerKeyAdvice)
		}
		return nil, fmt.Errorf("read %s: %w", what, err)
	}
	defer memwipe.Wipe(b) // the file buffer
	t := bytes.TrimSpace(b)
	if len(t) == 0 {
		return nil, fmt.Errorf("%s %s is empty", what, p)
	}
	return append([]byte(nil), t...), nil
}

// capabilityVerifier builds the capability-token verifier from the harness
// key options: v2 (HMAC, HarnessKeyFile), v3 (Ed25519 public keys,
// HarnessPubKeyFiles), or both behind a strict version dispatcher. Nil
// means none is configured. It also returns a description for the log.
//
// Only public keys are loaded for v3 (LoadEd25519PublicKeyFile refuses a
// private key file), and no signer is attached, so the verifier cannot
// mint v3 tokens.
func capabilityVerifier(o StackOptions) (captoken.TokenVerifier, string, error) {
	var hv *captoken.HMACTokenVerifier
	if o.HarnessKeyFile != "" {
		key, err := readTrimmed(o.HarnessKeyFile, "harness key file")
		if err != nil {
			return nil, "", err
		}
		// The verifier keeps its own copy (it needs the key for the life of the
		// process); the caller's copy is wiped as soon as it has been made.
		defer func() {
			memwipe.Wipe(key)
			if observeHarnessKey != nil {
				observeHarnessKey(key)
			}
		}()
		if hv, err = captoken.NewHMACTokenVerifier(key); err != nil {
			return nil, "", fmt.Errorf("harness key: %w", err)
		}
	}
	var ev *captoken.Ed25519Verifier
	if len(o.HarnessPubKeyFiles) > 0 {
		paths := make([]string, 0, len(o.HarnessPubKeyFiles))
		for _, p := range o.HarnessPubKeyFiles {
			if p == "" {
				return nil, "", errors.New("harness public key file: empty path")
			}
			ep, err := ExpandHome(p)
			if err != nil {
				return nil, "", err
			}
			paths = append(paths, ep)
		}
		var err error
		if ev, err = captoken.NewEd25519VerifierFromFiles(paths); err != nil {
			return nil, "", fmt.Errorf("harness public key: %w", err)
		}
	}
	var inner captoken.TokenVerifier
	var desc string
	switch {
	case hv != nil && ev != nil:
		d, err := captoken.NewVersionDispatcher(hv, ev)
		if err != nil {
			return nil, "", err
		}
		inner = d
		desc = "v2 (HMAC) and v3 (Ed25519, key ids " + strings.Join(ev.KeyIDs(), ", ") + "), chosen by token version"
	case hv != nil:
		inner, desc = hv, "v2 (HMAC)"
	case ev != nil:
		inner, desc = ev, "v3 (Ed25519, key ids "+strings.Join(ev.KeyIDs(), ", ")+")"
	default:
		return nil, "", nil
	}
	// Capability tokens are single-use by default: the guard remembers each
	// token id until the token expires (batch H2, RGT-338).
	// RGT-510: one agent cannot fill the cache (per-agent quota), and the
	// operator is told when an agent hits its quota or the cache passes 75 %.
	gopts := []captoken.ReplayGuardOption{captoken.WithReplayObserver(replayAlerter(o.Notifier))}
	if o.ReplayAgentQuota > 0 {
		gopts = append(gopts, captoken.WithReplayAgentQuota(o.ReplayAgentQuota))
	}
	return captoken.NewReplayGuard(inner, gopts...), desc, nil
}

// OpenStack opens the vault described by o, with the built-in actions and
// capabilities registered.
func OpenStack(ctx context.Context, o StackOptions) (*Stack, error) {
	dbPath, err := ExpandHome(firstNonEmpty(o.DBPath, DefaultDBPath))
	if err != nil {
		return nil, err
	}

	policyYAML := ""
	if o.PolicyFile != "" {
		p, err := ExpandHome(o.PolicyFile)
		if err != nil {
			return nil, err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("read policy: %w", err)
		}
		policyYAML = string(b)
	}

	prov := o.MasterProvider
	if prov == nil {
		if prov, err = NewProviderWith(o.Provider, ProviderOptions{MasterKeyFile: o.MasterKeyFile}); err != nil {
			return nil, err
		}
	}

	var broker *approval.Broker
	if o.RequireApproval || len(o.RequireApprovalFor) > 0 {
		opts := []approval.BrokerOption{
			approval.WithAttemptLimits(o.ApprovalCodeAttempts, o.ApprovalOperatorFails, o.ApprovalLockout),
			approval.WithPendingLimits(o.ApprovalMaxPending, o.ApprovalMaxPendingPerAgent),
			approval.WithUnavailableBackoff(o.ApprovalUnavailableBackoff),
		}
		if o.ApprovalTimeout > 0 {
			opts = append(opts, approval.WithTimeout(o.ApprovalTimeout))
		}
		if o.TOTPSecretFile != "" {
			v, err := newTOTPVerifier(o.TOTPSecretFile)
			if err != nil {
				return nil, err
			}
			opts = append(opts, approval.WithTOTPChecker(func(code string) approval.CodeResult {
				switch v.VerifyResult(code) {
				case totp.ResultOK:
					return approval.CodeOK
				case totp.ResultReplay:
					return approval.CodeReplay
				case totp.ResultUnavailable:
					return approval.CodeUnavailable
				}
				return approval.CodeInvalid
			}))
		}
		broker = approval.NewBroker(opts...)
	} else if o.TOTPSecretFile != "" {
		return nil, errors.New("a TOTP secret file only applies with RequireApproval")
	}

	verifier, tokenFormats, err := capabilityVerifier(o)
	if err != nil {
		return nil, err
	}

	// RGT-540: the hook carries the kill switch (freeze file + in-memory
	// freeze); the vault denies every hooked operation while it is frozen.
	hook, freezeWarning, err := newHook(o)
	if err != nil {
		return nil, err
	}

	// RGT-523: the destination allow-list, built from the SAME policy text
	// the vault gets. With no policy or no "destinations:" section it is
	// empty and every HTTP action is refused (NO_LIST). The audit callback
	// needs the vault, which opens below; nothing runs an action before
	// OpenStack returns.
	var opened *vault.Vault
	alerts := o.Notifier
	if alerts == nil {
		alerts = approval.LogNotifier{}
	}
	dest, err := actions.NewDestinationPolicy(actions.DestinationOptions{
		PolicyYAML: policyYAML,
		Mode:       o.Destinations,
		Audit: func(ctx context.Context, r actions.DestinationRefusal) error {
			if opened == nil {
				return errors.New("vault is not open")
			}
			return opened.Audit(ctx, vault.DestinationRefusedEvent,
				sql.NullString{String: r.Use.Name, Valid: r.Use.Name != ""}, r.AuditDetails(),
				sql.NullString{String: r.Use.Agent, Valid: r.Use.Agent != ""})
		},
		Alert: func(ctx context.Context, r actions.DestinationRefusal, suppressed int) {
			alerts.Notify(ctx, approval.Event{
				Kind: approval.EventKind(vault.DestinationRefusedEvent), Agent: r.Use.Agent,
				Detail: r.AlertDetail(suppressed), Time: time.Now(),
			})
		},
	})
	if err != nil {
		return nil, err
	}
	acfg := actions.Config{AllowPrivateNetwork: o.AllowPrivateNetwork, Destinations: dest, Logger: stackLogger(o.Logger),
		OwnAddrSet: o.OwnAddrs,
		// RGT-527: one ACTION_EXECUTED row per HTTP action that was sent.
		OnExecuted: func(ctx context.Context, e actions.Executed) error {
			if opened == nil {
				return errors.New("vault is not open")
			}
			return opened.Audit(ctx, vault.ActionExecutedEvent,
				sql.NullString{String: e.Use.Name, Valid: e.Use.Name != ""}, e.AuditDetails(),
				sql.NullString{String: e.Use.Agent, Valid: e.Use.Agent != ""})
		}}
	if o.actionsOverride != nil {
		o.actionsOverride(&acfg)
	}
	acts, err := actions.NewBuiltinRegistry(acfg)
	if err != nil {
		return nil, err
	}
	caps := capabilities.NewDefault(handlers.ActionBridge{Registry: acts})
	// RGT-30: decoy capabilities (defaults + the policy's honey_capabilities).
	honey, err := honeycap.FromPolicyYAML(policyYAML, honeycap.WithNotifier(o.Notifier))
	if err != nil {
		return nil, err
	}

	cfg := vault.Config{
		// A touch of a decoy secret is audited by the vault and alerted here:
		// a security event (approval.EventHoneytoken) coalesced per agent and
		// decoy. Not Critical: a decoy-touch flood must not crowd out lockout
		// alerts, so the event webhook gives it a budget of its own.
		OnHoneytoken:  newHoneytokenAlerter(alerts),
		DBPath:        dbPath,
		Provider:      prov,
		PolicyYAML:    policyYAML,
		Capabilities:  caps,
		TokenVerifier: verifier,
		KDFParams:     o.KDFParams,
		// RGT-30 honey capabilities.
		HoneyCapabilities: honey,
		RateLimit:         o.RateLimit,
		RateWindow:        o.RateWindow,
		Hook:              hook,
	}
	if broker != nil && o.RequireApproval {
		// Reads; --require-approval-for alone gates only the listed
		// operations. Wrapped so a frozen vault never parks a request and
		// an approval that races the freeze is overridden (RGT-540).
		cfg.Approval = frozenGate{inner: broker, frozen: hook.Frozen}
	}
	v, err := vault.Open(ctx, cfg)
	if err != nil {
		return nil, err
	}
	opened = v
	stored, err := v.Store().IterAllActiveSecrets(ctx)
	if err != nil {
		_ = v.Close()
		return nil, err
	}
	refs := make([]actions.SecretRef, 0, len(stored))
	for _, s := range stored {
		refs = append(refs, actions.SecretRef{Namespace: s.Namespace, Name: s.Name})
	}
	freeze := newFreezeController(hook, v, broker, alerts, o.FreezePoll)
	if o.Logf != nil {
		freeze.logf = o.Logf
	}
	freeze.start(ctx)
	return &Stack{Vault: v, Broker: broker, GatedOps: o.RequireApprovalFor, Notifier: o.Notifier,
		Actions: acts, Capabilities: caps, DBPath: dbPath,
		DestinationMode: dest.Mode(), DestinationWarnings: dest.StartupWarnings(refs), TokenFormats: tokenFormats,
		PolicyWarnings: append(policyWarnings(v), freezeWarning...), Hook: hook, Freeze: freeze}, nil
}

// newHook builds the vault hook of o (off or log) with the freeze file.
//
// The freeze file's location is checked at start-up (resolveFreezeFile):
// the directory must exist, and the resolved directory, its ancestors and
// any symlink on the way must not be writable by other users (Unix: owner
// and mode bits; Windows: reparse points, owner and ACL, RGT-553). AllowWritableFreezeDir turns
// the second refusal into a warning. The hook watches the resolved path.
func newHook(o StackOptions) (hooks.Hook, []string, error) {
	switch o.HookMode {
	case "", "off", "log":
	default:
		return nil, nil, fmt.Errorf("unknown hook mode %q: use 'off' or 'log' (empty means 'off')", o.HookMode)
	}
	freezeFile := ""
	var warnings []string
	if o.FreezeFile != "" {
		var problems []string
		var err error
		if freezeFile, problems, err = resolveFreezeFile(o.FreezeFile); err != nil {
			return nil, nil, err
		}
		if len(problems) > 0 {
			text := strings.Join(problems, "; ")
			if !o.AllowWritableFreezeDir {
				return nil, nil, fmt.Errorf("freeze file %s: %s. Another user who can write there could delete or redirect "+
					"the file and lift the freeze: use a directory owned by you or root that nobody else can write to "+
					"(or pass --allow-writable-freeze-dir)", freezeFile, text)
			}
			warnings = append(warnings, "--allow-writable-freeze-dir: the freeze file's location is not protected ("+text+
				"): another user could delete or redirect the file and lift the freeze")
		}
	}
	h, err := hooks.FromConfig(hooks.Config{Mode: o.HookMode, FreezeFile: freezeFile, ReplayObserver: replayAlerter(o.Notifier)})
	return h, warnings, err
}

// policyWarnings names policy keys the Go server parses but does not apply.
// A per-rule "ttl" (Python's lease lifetime) is one: Go leases are handed
// out per request and never cached, so there is nothing for it to bound.
func policyWarnings(v *vault.Vault) []string {
	n := 0
	for _, r := range v.Policy().Rules() {
		if _, ok := r.Get("ttl"); ok {
			n++
		}
	}
	if n == 0 {
		return nil
	}
	return []string{fmt.Sprintf("the policy sets \"ttl\" on %d rule(s): ttl is ignored by the Go server "+
		"(there are no time-bound leases; each lease is one request). Remove the key", n)}
}

// observeTOTPSecret is a test seam: newTOTPVerifier calls it last, after the
// wipe, with the buffer the file was read into. Nil in production.
var observeTOTPSecret func(buf []byte)

// newTOTPVerifier reads the TOTP secret file and builds the replay-guarded
// verifier from it. Always the replay-guarded verifier: a code is accepted
// once, and a reuse is reported (audited and notified) as a replay. The last
// accepted step is kept in a file next to the secret, so a restart does not
// reopen the replay window (RGT-510).
//
// The file contents stay a []byte end to end (no string(secret): a string
// cannot be wiped) and the buffer is wiped as soon as the verifier has
// decoded its own copy of the key (RGT-515). Go cannot promise that no other
// copy exists (see package memwipe); this removes the ones we make.
func newTOTPVerifier(path string) (*totp.ReplayGuardedVerifier, error) {
	secret, secretPath, err := readTOTPSecret(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		memwipe.Wipe(secret)
		if observeTOTPSecret != nil {
			observeTOTPSecret(secret)
		}
	}()
	topts := []totp.Option{totp.WithStateFile(secretPath + ".state")}
	if fi, serr := os.Stat(secretPath); serr == nil {
		// A secret younger than the window cannot have had a code used
		// (cold-start guard of a missing state file, RGT-510).
		topts = append(topts, totp.WithEnrolledAt(fi.ModTime()))
	}
	v, err := totp.NewReplayGuardedVerifierBytes(secret, topts...)
	if err != nil {
		return nil, fmt.Errorf("TOTP secret: %w", err)
	}
	return v, nil
}

// maxTOTPSecretFile bounds what is read from the TOTP secret file.
const maxTOTPSecretFile = 4096

// readTOTPSecret reads the TOTP secret file through ONE open file: the mode
// check (Fstat) and the read refer to the same file, so the file cannot be
// swapped between them. On POSIX systems it refuses a file that group or
// others can access: the secret is the second factor, and a loose mode
// usually means it was copied or created carelessly. (Windows has no POSIX
// mode bits to check; protect the file with its ACL.) It returns the
// resolved path too, for the state file that sits next to it.
func readTOTPSecret(path string) ([]byte, string, error) {
	p, err := ExpandHome(path)
	if err != nil {
		return nil, "", err
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, "", fmt.Errorf("read TOTP secret file: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, "", fmt.Errorf("read TOTP secret file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, "", fmt.Errorf("TOTP secret file %s is not a regular file", p)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return nil, "", fmt.Errorf("TOTP secret file %s has mode %04o: it must not be accessible by group or others (chmod 600)", p, fi.Mode().Perm())
	}
	// One fixed buffer (io.ReadAll would grow by copying and leave the
	// smaller buffers behind, unwiped).
	buf := make([]byte, maxTOTPSecretFile+1)
	refuse := func(err error) ([]byte, string, error) {
		memwipe.Wipe(buf)
		if observeTOTPFileBuf != nil {
			observeTOTPFileBuf(buf)
		}
		return nil, "", err
	}
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return refuse(fmt.Errorf("read TOTP secret file: %w", err))
	}
	if n > maxTOTPSecretFile {
		return refuse(fmt.Errorf("TOTP secret file %s is too large", p))
	}
	b := bytes.TrimSpace(buf[:n])
	if len(b) == 0 {
		return refuse(fmt.Errorf("TOTP secret file %s is empty", p))
	}
	return b, p, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// honeytokenAlertWindow: one alert per (agent, decoy) per window; the rest
// are counted in the next alert.
const honeytokenAlertWindow = 10 * time.Second

// maxHoneytokenAlertKeys bounds the alerter's table. When it is full of live
// keys a new (agent, decoy) pair is alerted WITHOUT being remembered (never
// lose an alert, never grow without bound), and the table is swept for
// expired keys at most once per window, so an attacker who claims many agent
// names (the legacy shared token lets the caller name its agent) cannot make
// every touch scan it.
const maxHoneytokenAlertKeys = 4096

// newHoneytokenAlerter returns the vault.Config.OnHoneytoken callback that
// raises a HONEYTOKEN_TRIGGERED security event (the audit row is the vault's),
// coalesced per agent and decoy.
func newHoneytokenAlerter(n approval.Notifier) func(context.Context, vault.HoneytokenTrip) {
	return newHoneytokenAlerterAt(n, time.Now)
}

// newHoneytokenAlerterAt is newHoneytokenAlerter with a clock (tests).
func newHoneytokenAlerterAt(n approval.Notifier, clock func() time.Time) func(context.Context, vault.HoneytokenTrip) {
	type entry struct {
		last       time.Time
		suppressed int
	}
	var (
		mu        sync.Mutex
		m         = map[string]*entry{}
		lastSweep time.Time
	)
	return func(ctx context.Context, t vault.HoneytokenTrip) {
		key := t.Agent + "\x00" + t.Namespace + "/" + t.Name
		now := clock()
		mu.Lock()
		e := m[key]
		if e != nil && now.Sub(e.last) < honeytokenAlertWindow {
			e.suppressed++
			mu.Unlock()
			return
		}
		suppressed := 0
		if e != nil {
			suppressed = e.suppressed
		}
		switch {
		case e != nil:
			m[key] = &entry{last: now}
		case len(m) < maxHoneytokenAlertKeys:
			m[key] = &entry{last: now}
		default:
			if now.Sub(lastSweep) >= honeytokenAlertWindow {
				lastSweep = now
				for k, old := range m {
					if now.Sub(old.last) >= honeytokenAlertWindow {
						delete(m, k)
					}
				}
			}
			if len(m) < maxHoneytokenAlertKeys {
				m[key] = &entry{last: now}
			} // else: the table is full of live keys: alert, do not remember
		}
		mu.Unlock()
		detail := "honeytoken touched: secret_name=" + t.Namespace + "/" + t.Name + " purpose=" + strconv.Quote(handlers.LogSafe(t.Purpose))
		if suppressed > 0 {
			detail += "; " + strconv.Itoa(suppressed) + " more suppressed"
		}
		n.Notify(context.WithoutCancel(ctx), approval.Event{
			Kind: approval.EventHoneytoken, Agent: t.Agent, Detail: detail, Time: now,
		})
	}
}

// stackLogger is the logger handed to the built-in actions.
func stackLogger(l *slog.Logger) *slog.Logger {
	if l != nil {
		return l
	}
	return logging.For("actions")
}
