package approval

import (
	"context"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/logging"
)

// EventKind names a security event. The values double as the audit-log
// action the server writes for the event.
type EventKind string

// Security events raised around approvals, TOTP enrolment and token minting.
const (
	// EventBadCode: an approval carried a wrong TOTP code.
	EventBadCode EventKind = "APPROVAL_BAD_CODE"
	// EventCodeReplay: an already-used (or older) TOTP code was presented.
	EventCodeReplay EventKind = "APPROVAL_CODE_REPLAY"
	// EventAutoDenied: too many bad codes denied the request.
	EventAutoDenied EventKind = "APPROVAL_AUTO_DENIED"
	// EventLockout: an operator hit the bad-code limit and is throttled.
	EventLockout EventKind = "APPROVAL_LOCKOUT"
	// EventThrottled: an approval attempt was refused while locked out.
	EventThrottled EventKind = "APPROVAL_THROTTLED"
	// EventSeparation: the requesting token tried to approve its own request.
	EventSeparation EventKind = "APPROVAL_SOD_DENIED"
	// EventQueueFull: a request was refused because the pending-request cap
	// was reached.
	EventQueueFull EventKind = "APPROVAL_QUEUE_FULL"
	// EventTOTPReplaced: the TOTP secret (authenticator) was replaced.
	EventTOTPReplaced EventKind = "TOTP_SECRET_REPLACED"
	// EventTokenMinted: a bearer token was minted, rotated, revoked or imported.
	EventTokenMinted EventKind = "TOKEN_MINTED"
	// EventHoneyCapability: a honey (decoy) capability was invoked or probed
	// (RGT-30, internal/honeycap). Critical.
	EventHoneyCapability EventKind = "HONEY_CAPABILITY_TRIGGERED"
	// EventHoneytoken: a honeytoken (decoy secret) was touched (RGT-548).
	// Not Critical(): an attacker can raise it at will, so it must never use
	// up the delivery slots a lockout alert needs; the event webhook gives it
	// a budget of its own.
	EventHoneytoken EventKind = "HONEYTOKEN_TRIGGERED"
	// EventReplayPressure: the capability-token replay cache is filling up, or
	// one agent hit its quota in it (RGT-510). Not Critical(): a flooder
	// raises it, so it uses the ordinary delivery budget, and the cache
	// itself rate-limits it to one event per kind and agent per minute.
	EventReplayPressure EventKind = "CAPABILITY_REPLAY_PRESSURE"
	// EventVerifierUnavailable: a correct-looking approval could not be
	// checked because the TOTP verifier's replay state is unusable (corrupt,
	// unwritable, locked). The code was refused and not counted as a bad
	// attempt (RGT-510 review). Not Critical(): the operator's own call raises
	// it; it is coalesced like a throttle.
	EventVerifierUnavailable EventKind = "APPROVAL_VERIFIER_UNAVAILABLE"
)

// Critical reports whether the event is one a flood of ordinary events must
// never hide: a lockout, an auto-denied request, a self-approval attempt.
// Delivery channels keep capacity for these.
func (k EventKind) Critical() bool {
	switch k {
	case EventLockout, EventAutoDenied, EventSeparation, EventHoneyCapability:
		return true
	}
	return false
}

// Event is one security event. Detail is a short server-built description;
// it NEVER carries a TOTP code, a token or a secret value.
type Event struct {
	Kind      EventKind
	RequestID string
	// Agent is the agent whose request is concerned (may be empty).
	Agent string
	// Operator is the acting token id (may be empty).
	Operator string
	Detail   string
	Time     time.Time
}

// Notifier receives security events (log line, webhook, ...). Notify must
// not block for long and must never panic the caller; implementations
// swallow their own delivery errors.
type Notifier interface {
	Notify(ctx context.Context, e Event)
}

// NotifierFunc adapts a function to Notifier.
type NotifierFunc func(ctx context.Context, e Event)

// Notify implements Notifier.
func (f NotifierFunc) Notify(ctx context.Context, e Event) { f(ctx, e) }

// LogNotifier writes every event as one WARNING log record through the
// hardened logger (internal/logging): credentials are scrubbed from every
// field and control characters are encoded, so a request-derived field can
// never forge or split a log line. The fields are cleaned here too, so even a
// plain logger passed in cannot be made to leak or be forged.
type LogNotifier struct {
	// Logger receives the record; nil means the process logger (slog.Default,
	// which `rgt-vault serve` replaces with the hardened logger). It takes
	// precedence over Logf.
	Logger *slog.Logger
	// Logf, used only when Logger is nil, receives one pre-formatted line (all
	// values scrubbed and quoted with strconv.Quote). It is kept for callers and
	// tests that supply their own sink.
	Logf func(format string, args ...any)
}

// Notify implements Notifier.
func (l LogNotifier) Notify(ctx context.Context, e Event) {
	if l.Logger == nil && l.Logf != nil {
		// Quoted first (a newline can never survive), then scrubbed.
		q := func(s string) string { return logging.Scrub(strconv.Quote(logging.Truncate(s, maxEventField))) }
		l.Logf("WARNING: security event %s request=%s agent=%s operator=%s detail=%s",
			string(e.Kind), q(e.RequestID), q(e.Agent), q(e.Operator), q(publicKeys(e.Detail)))
		return
	}
	// Bounded BEFORE scrubbing (scrubbing costs about a microsecond per byte).
	c := func(s string) string { return logging.Scrub(logging.Truncate(s, maxEventField)) }
	request, agent := c(e.RequestID), c(e.Agent)
	operator, detail := c(e.Operator), c(publicKeys(e.Detail))
	lg := l.Logger
	if lg == nil {
		lg = logging.For("approval")
	}
	lg.LogAttrs(ctx, slog.LevelWarn, "security event "+string(e.Kind),
		slog.String(logging.FieldEvent, string(e.Kind)),
		slog.String(logging.FieldRequestID, request),
		slog.String(logging.FieldAgent, agent),
		slog.String("operator", operator),
		slog.String("detail", detail))
}

// Multi fans an event out to every notifier, in order.
type Multi []Notifier

// Notify implements Notifier.
func (m Multi) Notify(ctx context.Context, e Event) {
	for _, n := range m {
		if n != nil {
			n.Notify(ctx, e)
		}
	}
}

// maxEventField bounds each event field before it is scrubbed.
const maxEventField = 1024

var (
	reDetailToken  = regexp.MustCompile(`\btoken=(\S+)`)
	reDetailSecret = regexp.MustCompile(`\bsecret=(\S+)`)
	reTokenID      = regexp.MustCompile(`^(?:tok_)?[0-9a-f]{8,16}$|^-$`)
	reSecretName   = regexp.MustCompile(`^[A-Za-z0-9_.:@-]+(?:/[A-Za-z0-9_.:@-]+)?$`)
	reBare4344     = regexp.MustCompile(`^[A-Za-z0-9_-]{43}=?$`)
)

// publicKeys renames the two PUBLIC identifiers the server puts in an event's
// detail, so that the Redactor (which treats `secret=` and `token=` as
// credentials) keeps them: `token=<short id>` becomes `token_id=<id>` and
// `secret=<ns/name>` becomes `secret_name=<ns/name>`. Only a value that has the
// shape of an id or a name is renamed; a 43/44-character token-looking value,
// a long name without a "/" (a random-looking value), or anything else, keeps the
// credential key and is redacted.
func publicKeys(detail string) string {
	if !strings.Contains(detail, "token=") && !strings.Contains(detail, "secret=") {
		return detail
	}
	detail = reDetailToken.ReplaceAllStringFunc(detail, func(m string) string {
		v := strings.TrimPrefix(m, "token=")
		if len(v) <= 20 && reTokenID.MatchString(v) {
			return "token_id=" + v
		}
		return m
	})
	return reDetailSecret.ReplaceAllStringFunc(detail, func(m string) string {
		v := strings.TrimPrefix(m, "secret=")
		if len(v) <= 128 && reSecretName.MatchString(v) && !reBare4344.MatchString(v) && (len(v) < 32 || strings.Contains(v, "/")) {
			return "secret_name=" + v
		}
		return m
	})
}
