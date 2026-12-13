package vault

import (
	"context"
	"strings"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/logging"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/store"
)

// SchemaRepairedEvent is the audit action written (once per open) when opening
// the database completed or skipped a migration that an earlier build left half
// applied (RGT-563): details "migration repairs: <entry>; <entry>". Additive:
// no existing row or hash input changes.
const SchemaRepairedEvent = "SCHEMA_REPAIRED"

// maxRepairDetail bounds the repair list in a log line and an audit row.
const maxRepairDetail = 2048

// reportSchemaRepairs makes a repair visible to the operator: one WARNING per
// entry, and one SCHEMA_REPAIRED audit row. A failure to audit is logged, not
// fatal: the repair itself is already committed and the vault is usable.
func reportSchemaRepairs(ctx context.Context, st *store.Store, policyHash string) {
	repairs := st.Repaired()
	if len(repairs) == 0 {
		return
	}
	log := logging.For("vault")
	for _, r := range repairs {
		log.Warn("database schema repaired on open (left half-migrated by an earlier build)",
			"repair", logging.Scrub(logging.Truncate(r, maxRepairDetail)), "db", logging.SafePath(st.Path()))
	}
	details := logging.Truncate("migration repairs: "+strings.Join(repairs, "; "), maxRepairDetail)
	if err := st.LogAudit(context.WithoutCancel(ctx), store.AuditEvent{
		Action: SchemaRepairedEvent, Details: details, PolicyHash: policyHash, AgentID: store.Name(SystemAgent),
	}); err != nil {
		log.Warn("could not write the SCHEMA_REPAIRED audit row", "error", logging.Scrub(logging.Truncate(err.Error(), 512)))
	}
}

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
