package actions

import (
	"context"
	"fmt"
	"net/url"
	"sync"
	"time"
)

// Executed describes one HTTP action that was sent (RGT-527): the audit
// record of "which action put which secret on the wire, and where". It never
// holds a path, query, header, body or the secret.
type Executed struct {
	Use    SecretUse
	Action string
	// Destination is host:port of the request (port 443 when the URL has
	// none; IPv6 literals bracketed).
	Destination string
	// Status is the response status class: "1xx" .. "5xx", or "error" when
	// the request was sent but no response was read.
	Status string
}

// AuditDetails is the details text of the ACTION_EXECUTED row.
func (e Executed) AuditDetails() string {
	return fmt.Sprintf("namespace=%s action=%s destination=%s status=%s",
		e.Use.Namespace, e.Action, e.Destination, e.Status)
}

// statusClass maps an HTTP status code to "2xx" and so on.
func statusClass(code int) string {
	if code < 100 || code > 599 {
		return "error"
	}
	return fmt.Sprintf("%dxx", code/100)
}

// execAuditTimeout bounds the audit write for an executed action. The write
// runs on a context detached from the request's cancellation, so a request
// that timed out upstream still leaves its row.
const execAuditTimeout = 10 * time.Second

type execRecKey struct{}

// execRecord is filled by endpoint.send once a request has left the process.
type execRecord struct {
	mu   sync.Mutex
	done bool
	dest string
	stat string
}

func withExecRecord(ctx context.Context, r *execRecord) context.Context {
	return context.WithValue(ctx, execRecKey{}, r)
}

// markSent records that the request to u was sent, with status class stat.
// A later call replaces an earlier one (the status is learned after the
// send). It is a no-op when no record is on ctx (library callers).
func markSent(ctx context.Context, u *url.URL, stat string) {
	r, _ := ctx.Value(execRecKey{}).(*execRecord)
	if r == nil {
		return
	}
	r.mu.Lock()
	r.done, r.dest, r.stat = true, targetOf(u).String(), stat
	r.mu.Unlock()
}

func (r *execRecord) snapshot() (dest, stat string, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.dest, r.stat, r.done
}
