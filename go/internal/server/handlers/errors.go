package handlers

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/actions"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/approval"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/audit"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/capabilities"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/logging"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/providers"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/vault"
)

// AppError is an HTTP error response: {"error": Type, "detail": Message}
// (plus "incident_id" when one was assigned).
type AppError struct {
	Code    int
	Type    string
	Message string
}

func (e *AppError) Error() string { return e.Message }

func newAppError(code int, typ, msg string) *AppError {
	return &AppError{Code: code, Type: typ, Message: msg}
}

func badRequest(msg string) *AppError {
	return newAppError(http.StatusBadRequest, "ValidationError", msg)
}

// unprocessable is FastAPI's 422 for a request that is well-formed JSON (or a
// well-formed query string) but misses a required field or has a field of
// the wrong type.
func unprocessable(msg string) *AppError {
	return newAppError(http.StatusUnprocessableEntity, "RequestValidationError", msg)
}

// statusRule maps one error kind to a status and the Python exception class
// name used as the "error" field (python/server/app.py _STATUS_MAP, plus the
// separate PermissionError handler).
type statusRule struct {
	kind   error
	status int
	class  string
}

// statusRules is checked in order; the first kind the error matches
// (errors.Is) wins. More specific kinds come first: ErrRateLimited before
// ErrPermission, and the "server fault" kinds before the client ones so a
// wrapped handler failure is never reported with its inner message.
//
// Deliberate differences from Python:
//   - a rate-limit refusal is 429 (Python: 403 PermissionError), so clients
//     can tell "slow down" from "never" (RGT-154);
//   - ErrClosed / ErrInconsistent are 503 (Python has no equivalent state).
var statusRules = []statusRule{
	{vault.ErrClosed, http.StatusServiceUnavailable, "VaultUnavailable"},
	{vault.ErrInconsistent, http.StatusServiceUnavailable, "VaultUnavailable"},
	{vault.ErrRateLimited, http.StatusTooManyRequests, "PermissionError"},
	{vault.ErrPermission, http.StatusForbidden, "PermissionError"},
	{vault.ErrPolicyDenied, http.StatusForbidden, "PolicyDeniedError"},
	{vault.ErrNotFound, http.StatusNotFound, "SecretNotFoundError"},
	{vault.ErrCapabilityNotFound, http.StatusNotFound, "CapabilityNotFoundError"},
	{capabilities.ErrActionNotFound, http.StatusNotFound, "ActionNotFoundError"},
	{actions.ErrActionNotFound, http.StatusNotFound, "ActionNotFoundError"},
	// RGT-523: a destination refusal is 403, before the generic action
	// execution rule (500).
	{actions.ErrDestinationRefused, http.StatusForbidden, "DestinationRefusedError"},
	{vault.ErrCapabilityVersion, http.StatusBadRequest, "CapabilityVersionError"},
	{vault.ErrRotateNotSupported, http.StatusBadRequest, "RotateNotSupportedError"},
	{vault.ErrLegacyVault, http.StatusBadRequest, "VaultError"},
	{vault.ErrValidation, http.StatusBadRequest, "ValidationError"},
	// RGT-527: the request was sent, the audit write failed: a stable class
	// so clients do not retry it like an ordinary upstream failure.
	{actions.ErrAuditAfterSend, http.StatusInternalServerError, "AuditFailureAfterSendError"},
	// RGT-537: a bad parameter or a destination the SSRF guard refuses
	// (private address, plain http://, ...) is the caller's error, before the
	// generic action execution rule (500) that it also matches.
	{actions.ErrActionRejected, http.StatusUnprocessableEntity, "ActionRejectedError"},
	{capabilities.ErrActionExecution, http.StatusInternalServerError, "ActionExecutionError"},
	{actions.ErrActionExecution, http.StatusInternalServerError, "ActionExecutionError"},
	// Hardening kinds before the ErrApproval catch-all (H2): a request
	// denied for bad codes and a refused self-approval are 403, a throttled
	// operator 429.
	{approval.ErrTooManyAttempts, http.StatusForbidden, "ApprovalError"},
	{approval.ErrSeparationOfDuties, http.StatusForbidden, "SeparationOfDutiesError"},
	{approval.ErrThrottled, http.StatusTooManyRequests, "ApprovalThrottled"},
	{approval.ErrVerifierUnavailable, http.StatusServiceUnavailable, "ApprovalVerifierUnavailable"},
	{approval.ErrTooManyPending, http.StatusTooManyRequests, "ApprovalQueueFull"},
	{approval.ErrApproval, http.StatusBadRequest, "ApprovalError"},
}

// errKeyLockedDetail is the client text of a rotation refused because
// another rgt-vault process holds the master key lock. It names no path.
const errKeyLockedDetail = "another rgt-vault process holds the master key lock (a master-key rotation is in " +
	"progress, or a process whose rotation failed has not exited yet); nothing was changed, try again later"

// classify maps err to an AppError. Errors of a known kind keep their
// message (vault, actions and capability errors carry Python's message,
// which never contains a secret value); anything else becomes a generic 500
// whose text is only logged.
func classify(err error) (*AppError, bool) {
	var ae *AppError
	if errors.As(err, &ae) {
		return ae, true
	}
	// RGT-555: a honeytoken must never be told apart from a refusal by its
	// text. Every route that can hit one answers it itself (lease, use, set,
	// revoke: maskHoneytoken or WithDecoysHidden; fingerprint, capabilities:
	// their own mapping), so NO route may reach this line. It is a last
	// resort that keeps the vault's "Honeytoken access detected: ns/name" from
	// a client; its generic text matches no real route's answer, so reaching
	// it is a bug: it is logged at ERROR and counted, and the tests that run
	// every route assert the count stays 0 (HoneytokenBackstopHits).
	if errors.Is(err, vault.ErrHoneytoken) {
		honeytokenBackstopHits.Add(1)
		logging.For("http").Error("a honeytoken refusal reached the generic error mapping; the route must answer it like its own denial or a missing name")
		return newAppError(http.StatusForbidden, "PolicyDeniedError", "access denied"), true
	}
	// RGT-545: a master rotation that finds <key>.lock held by another
	// process is a retryable conflict, not a server fault. The provider's own
	// text names the lock file (a path), which a client never sees: the
	// operator gets it from the CLI, and the reply carries a fixed text.
	if errors.Is(err, providers.ErrKeyLocked) {
		return newAppError(http.StatusConflict, "KeyLockedError", errKeyLockedDetail), true
	}
	for _, r := range statusRules {
		if errors.Is(err, r.kind) {
			return newAppError(r.status, r.class, err.Error()), true
		}
	}
	return nil, false
}

var honeytokenBackstopHits atomic.Int64

// HoneytokenBackstopHits counts honeytoken refusals that reached the generic
// error mapping instead of their route's own answer. It must stay 0 (tests).
func HoneytokenBackstopHits() int64 { return honeytokenBackstopHits.Load() }

// maskHoneytoken answers a honeytoken hit exactly like the policy denial
// denied() builds for the same operation: same status, error class and
// message, through the same writer (so the same headers), differing only in
// the incident id. The vault has already written HONEYTOKEN_TRIGGERED, and
// the audit row is the alarm. Any other error is returned unchanged.
//
// Without it, a decoy in a namespace the agent may read answered "403
// PermissionError: Honeytoken access detected: ns/name", which tells an
// attacker which names to leave alone (RGT-555).
func maskHoneytoken(err error, denied func() error) error {
	if err != nil && errors.Is(err, vault.ErrHoneytoken) {
		return denied()
	}
	return err
}

// NewIncidentID returns a fresh random incident id: 64 bits from
// crypto/rand, hex encoded. It is the support reference shown to the client
// and written to the server log line of the same failure (ASVS 7.4.1).
func NewIncidentID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b)
}

// ErrorBody is the one JSON envelope of every error response of the server:
// {"error": Type, "detail": Message, "incident_id": id}. Middleware and
// handlers share it (RGT-418/419), so a client can always quote the id and
// the operator can find the log line.
type ErrorBody struct {
	Error      string `json:"error"`
	Detail     string `json:"detail"`
	IncidentID string `json:"incident_id"`
}

// WriteErrorWithID writes the standard error envelope with a caller-chosen
// incident id and logs nothing (the caller has logged id already, as the
// panic recovery does).
func WriteErrorWithID(w http.ResponseWriter, id string, status int, typ, detail string) {
	writeJSON(w, status, ErrorBody{Error: typ, Detail: detail, IncidentID: id})
}

// WriteAppError writes {"error","detail","incident_id"} with a fresh
// incident id and logs one line carrying the same id (method, path, status,
// error type; never the detail, which may be request-derived). It returns
// the id. Middleware uses it for 400/401/403/404/405/413/429 answers.
func WriteAppError(w http.ResponseWriter, r *http.Request, status int, typ, detail string) string {
	id := NewIncidentID()
	method, path := "", ""
	if r != nil {
		method, path = LogMethod(r.Method), LogPath(r.URL.Path)
	}
	logging.For("http").Warn("request refused",
		slog.String(logging.FieldIncidentID, id),
		slog.Int(logging.FieldHTTPStatus, status),
		slog.String(logging.FieldErrorType, typ),
		slog.String(logging.FieldHTTPMethod, method),
		slog.String(logging.FieldHTTPPath, path))
	WriteErrorWithID(w, id, status, typ, detail)
	return id
}

// writeError writes err as a JSON error with an incident id. The status,
// class and path are logged with the id; the error text is logged only for
// unexpected (500) errors, never echoed to the client for those.
func writeError(w http.ResponseWriter, r *http.Request, err error) {
	id := NewIncidentID()
	path := ""
	if r != nil {
		path = LogPath(r.URL.Path)
	}
	ae, known := classify(err)
	if !known {
		logging.For("http").Error("unexpected handler error",
			slog.String(logging.FieldIncidentID, id),
			slog.String(logging.FieldHTTPPath, path),
			slog.String("error", LogSafe(err.Error())))
		ae = newAppError(http.StatusInternalServerError, "InternalError", "internal server error")
	} else {
		logging.For("http").Warn("request refused",
			slog.String(logging.FieldIncidentID, id),
			slog.Int(logging.FieldHTTPStatus, ae.Code),
			slog.String(logging.FieldErrorType, ae.Type),
			slog.String(logging.FieldHTTPPath, path))
	}
	WriteErrorWithID(w, id, ae.Code, ae.Type, ae.Message)
}

// maxLogField caps a request-derived value in a log line.
const maxLogField = 256

// LogPath prepares a request path for a log record: bounded (256 bytes, cut
// before it is scrubbed), a bearer-token-looking segment removed, control
// characters encoded.
func LogPath(p string) string { return LogSafe(logging.SafePath(p)) }

// LogMethod prepares a request method for a log record (a hostile client can
// send a 16 KB one).
func LogMethod(m string) string { return LogSafe(logging.Truncate(m, 32)) }

// LogSafe encodes a request-derived string for a single log line: CR, LF
// and TAB become \r, \n, \t (internal/audit.Sanitize), every other control
// character (C0, DEL, C1) and invalid UTF-8 becomes \xNN, U+2028/2029, BiDi,
// zero-width and private-use code points become \uXXXX, credentials are
// scrubbed by the log handler, and the result is capped at maxLogField bytes
// (marked with "..."). A client can therefore never forge or split log entries.
func LogSafe(s string) string {
	s = strings.ReplaceAll(s, "\r", `\r`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	// Bound the work first (an attacker-sized value must not cost CPU in the
	// encoder or in the Redactor that sees the result), cutting at a delimiter.
	s = logging.Truncate(s, maxLogField)
	s = audit.Sanitize(s)
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size <= 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			for _, c := range []byte(s[i : i+size]) {
				fmt.Fprintf(&b, `\x%02x`, c)
			}
		case logging.IsUnsafeRune(r):
			// U+2028/2029, BiDi marks/overrides, zero-width and private-use
			// characters: the same set logging.SanitizeText encodes.
			b.WriteString(logging.EncodeRune(r))
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	out := b.String()
	if len(out) > maxLogField {
		out = out[:maxLogField]
		for !utf8.ValidString(out) {
			out = out[:len(out)-1]
		}
		return out + "..."
	}
	return out
}
