package actions

import (
	"errors"
	"fmt"
)

var (
	// ErrActionNotFound is the Go form of ActionNotFoundError (HTTP 404).
	ErrActionNotFound = errors.New("action not found")
	// ErrActionExecution is the Go form of ActionExecutionError (HTTP 400/502).
	ErrActionExecution = errors.New("action execution failed")
	// ErrAuditAfterSend means the HTTP request WAS sent but its audit row
	// could not be written, so the result is withheld (RGT-527). Callers must
	// not retry: a retry would send the request again.
	ErrAuditAfterSend = errors.New("audit write failed after the request was sent")
	// ErrActionRejected marks an action refused because of what the caller
	// asked for, before anything was sent: a bad parameter, an oversized
	// body, or a destination the SSRF guard refuses (private address, plain
	// http://, userinfo, allow-list). It is a client error (HTTP 422). Such an
	// error also matches ErrActionExecution, so existing callers keep working;
	// check ErrActionRejected first. Upstream failures and server faults are
	// plain ErrActionExecution (HTTP 500). RGT-537.
	ErrActionRejected = errors.New("action rejected")
)

// Error is an action error whose text is safe to return to the caller: it is
// composed only from caller-supplied names and fixed strings, never from an
// upstream body, a header, or the secret.
type Error struct {
	kind error
	// class is an optional second kind (ErrActionRejected).
	class error
	msg   string
}

func (e *Error) Error() string { return e.msg }

// Is matches the kind sentinel.
func (e *Error) Is(target error) bool {
	return target == e.kind || (e.class != nil && target == e.class)
}

func execErr(format string, args ...any) error {
	return &Error{kind: ErrActionExecution, msg: fmt.Sprintf(format, args...)}
}

// rejectErr is execErr for a refusal caused by the request itself (RGT-537).
func rejectErr(format string, args ...any) error {
	return &Error{kind: ErrActionExecution, class: ErrActionRejected, msg: fmt.Sprintf(format, args...)}
}

func notFound(format string, args ...any) error {
	return &Error{kind: ErrActionNotFound, msg: fmt.Sprintf(format, args...)}
}

func auditAfterSendErr(action string) error {
	return &Error{kind: ErrAuditAfterSend, msg: fmt.Sprintf(
		"Action '%s': the request WAS sent, and its result is withheld because the audit write failed. Do NOT retry: a retry sends the request again. Ask the operator to check the audit log.", action)}
}
