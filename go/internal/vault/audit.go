package vault

import (
	"context"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/store"
)

// DestinationRefusedEvent is the audit action written when an HTTP action
// is refused because its destination is not on the secret's destination
// allow-list (RGT-523), or, in --destinations=warn mode, sent for a secret
// that has no entry. Additive: no existing row or hash input changes.
const DestinationRefusedEvent = "DESTINATION_REFUSED"

// ActionExecutedEvent is the audit action written when an HTTP action was
// sent (RGT-527): agent in agent_id, secret name in secret_name, details
// "namespace=… action=… destination=host:port status=2xx". No path, query or
// header. Additive: no existing row or hash input changes.
const ActionExecutedEvent = "ACTION_EXECUTED"

// AuditLog returns the newest limit audit rows, newest first (python
// get_audit_log). A negative limit means no limit.
func (v *Vault) AuditLog(ctx context.Context, limit int) ([]store.AuditRow, error) {
	if err := v.rlock(); err != nil {
		return nil, err
	}
	defer v.mu.RUnlock()
	return v.store.GetAuditLog(ctx, limit)
}

// VerifyAuditChain recomputes the whole hash chain oldest-first and reports
// whether every link matches (python verify_audit_chain, via
// internal/audit). An empty log verifies. It detects inserted, modified and
// deleted rows, but not a wholesale replacement of the log by someone with
// file access (see SECURITY.md, Audit Chain Limitations).
func (v *Vault) VerifyAuditChain(ctx context.Context) (bool, error) {
	if err := v.rlock(); err != nil {
		return false, err
	}
	defer v.mu.RUnlock()
	return v.store.VerifyAuditChain(ctx)
}
