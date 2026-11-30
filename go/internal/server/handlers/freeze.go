package handlers

import (
	"errors"
	"net/http"
	"strings"
)

// ErrVaultFrozen is the refusal of every vault operation and agent call
// while the operator's kill switch is on (RGT-540): 503
// {"error":"VaultFrozen","detail":"the vault is frozen by the operator"}.
var ErrVaultFrozen = errors.New("the vault is frozen by the operator")

// frozenError is the AppError of ErrVaultFrozen.
func frozenError() *AppError {
	return newAppError(http.StatusServiceUnavailable, "VaultFrozen", ErrVaultFrozen.Error())
}

// frozen reports whether the kill switch is on. No Frozen function means
// no kill switch (embedding, older tests).
func (h *Handlers) frozen() bool { return h.Frozen != nil && h.Frozen() }

// allowedWhileFrozen lists the routes that keep working while frozen. None
// of them reads, writes or uses a secret, runs a capability or approves a
// request; they let the operator investigate and clean up:
//
//	GET  /healthz                (shows "frozen": true to an audit token)
//	GET  /crossdomain.xml, /clientaccesspolicy.xml
//	GET  /v1/audit, POST /v1/audit/verify   (audit or operator scope)
//	GET  /v1/requests                        (operator; empty while frozen)
//	POST /v1/requests/{id}/deny              (operator)
//
// Everything else, including approve, rotate and the capability and action
// listings an agent calls, is refused with 503 VaultFrozen.
func allowedWhileFrozen(r *http.Request) bool {
	p := r.URL.Path
	switch r.Method {
	case http.MethodGet:
		switch p {
		case "/healthz", "/crossdomain.xml", "/clientaccesspolicy.xml", "/v1/audit", "/v1/requests":
			return true
		}
	case http.MethodPost:
		if p == "/v1/audit/verify" {
			return true
		}
		if rest, ok := strings.CutPrefix(p, "/v1/requests/"); ok {
			id, tail, ok := strings.Cut(rest, "/")
			return ok && id != "" && tail == "deny"
		}
	}
	return false
}

// FreezeGate refuses every request but the allowedWhileFrozen ones while
// the vault is frozen. It runs after authentication and the request audit
// row, so an unauthenticated caller still gets 401 (the freeze state is not
// public) and every refused call is in the audit chain. The vault itself
// also refuses every hooked operation while frozen (defence in depth), and
// the handlers re-check before a leased secret leaves the process.
func (h *Handlers) FreezeGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h.frozen() && !allowedWhileFrozen(r) {
			writeError(w, r, frozenError())
			return
		}
		next.ServeHTTP(w, r)
	})
}

// fail writes err, as VaultFrozen when the vault is frozen by now: a
// request that passed the gate just before the freeze and was then refused
// by the vault (its hook, the approval queue being emptied) reports the
// freeze, not a policy denial.
func (h *Handlers) fail(w http.ResponseWriter, r *http.Request, err error) {
	if h.frozen() {
		err = frozenError()
	}
	writeError(w, r, err)
}
