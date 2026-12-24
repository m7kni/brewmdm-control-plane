package adesync

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
)

//go:embed ade-bridge-limits.v1.json
var bridgeLimitsJSON []byte

var ErrBridgeAssignmentUnproven = errors.New("ADE bridge assignment unproven")

// BridgeAssignment is local provider-observation evidence, never hardware
// identity or standalone enrolment authority. The caller must first authenticate
// and lock usable custody for the exact Binding, then retain this transaction's
// locks until the guarded authority transition commits.
type BridgeAssignment struct {
	ReceiptID, BaselineReceiptID   string
	SyncStartedAt, SyncCompletedAt time.Time
	MigrationDeadline              *time.Time
	MigrationProfileHolds          bool
}

// ReadBridgeAssignment requires an explicitly READ COMMITTED caller transaction.
// Future top-level bridge wrappers must use BeginTx with
// pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, never assume the pool default.
// Unsupported isolation is refused, not changed: a retained state-row lock and
// fresh clock cannot refresh an earlier REPEATABLE READ/SERIALIZABLE snapshot.
// The reader uses only the supplied transaction and remains observation evidence,
// not usable-custody authentication or standalone enrolment authority.
//
// It locks the scoped sync head against durable attempt registration, complete
// sync commits and command receipts. Every registration
// takes this same state fence before its separate durable commit, including
// first-state creation; it releases that transaction before opening page work.
// Unresolved assignment intents block affected serials across ALL credential
// versions, with no expiry or later-success exception. Only the exact intent's
// durable atomic completion resolves it, regardless of commit acknowledgement.
// A qualified later device readback (not an empty sync)
// must follow a same-version successful command for a locally defined UUID.
// Retained later contradictory observations survive reset/deduplication.
// Database clock time is read AFTER the lock wait to reject future evidence.
// Assignment observations do not expire with age. Provider propagation lag is
// unknown: this is last-known assignment, not instantaneous Apple truth.
func ReadBridgeAssignment(ctx context.Context, tx pgx.Tx, b Binding, serial, profile string) (BridgeAssignment, error) {
	return readBridgeAssignment(ctx, tx, b, serial, profile, true, pgx.ReadCommitted)
}

// HoldBridgeAssignmentFence takes the sync-state row for server FOR SHARE, the
// same fence ReadBridgeAssignment takes, in an explicitly READ COMMITTED
// caller transaction. A caller that will read bridge assignment after locking
// device channels, profile lineages or enrolment rows takes it first: sync and
// assignment writers hold that row FOR UPDATE and their deferred eligibility
// clears (fragment 1034) then update enrolment rows, so the fence must come
// before them in every transaction (BMC-0338), as the transaction's first
// lock. It enters the sync-state gate shared first, so it queues behind a
// waiting writer instead of starving it (BMC-0340); being first, it holds
// nothing while it queues. A missing row locks nothing; the later reader then
// refuses. It grants no assignment authority.
func HoldBridgeAssignmentFence(ctx context.Context, tx pgx.Tx, server string) error {
	if tx == nil || !ascii(server, 255) {
		return ErrBridgeAssignmentUnproven
	}
	var isolation string
	if err := tx.QueryRow(ctx, `SHOW transaction_isolation`).Scan(&isolation); err != nil {
		return ErrUnavailable
	}
	if isolation != string(pgx.ReadCommitted) {
		return ErrBridgeAssignmentUnproven
	}
	if err := enterSyncStateRead(ctx, tx, server); err != nil {
		return err
	}
	var locked string
	if err := tx.QueryRow(ctx, `SELECT server_id FROM mdm_ade_sync_state WHERE server_id=$1 FOR SHARE`, server).Scan(&locked); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return ErrUnavailable
	}
	return nil
}

// ReadBridgeAssignmentHeld observes the same complete assignment predicate as
// ReadBridgeAssignment, without acquiring its sync-state row fence. The caller
// must separately retain its initial resource prefix; success does not certify
// any held lock, actor authority, usable custody or outer transaction ownership.
// A raw transaction can observe matching evidence without that prefix. Plain
// reads may still wait for relation locks; this is not a wait-free guarantee.
func ReadBridgeAssignmentHeld(ctx context.Context, tx pgx.Tx, b Binding, serial, profile string) (BridgeAssignment, error) {
	return readBridgeAssignment(ctx, tx, b, serial, profile, false, pgx.ReadCommitted)
}

// ObserveBridgeAssignment is the same assignment predicate for a read-only
// Repeatable Read projection. It takes no fence and cannot admit a mutation.
func ObserveBridgeAssignment(ctx context.Context, tx pgx.Tx, b Binding, serial, profile string) (BridgeAssignment, error) {
	return readBridgeAssignment(ctx, tx, b, serial, profile, false, pgx.RepeatableRead)
}

func readBridgeAssignment(ctx context.Context, tx pgx.Tx, b Binding, serial, profile string, fence bool, expectedIsolation pgx.TxIsoLevel) (BridgeAssignment, error) {
	var out BridgeAssignment
	if tx == nil || !validBinding(b) || !ascii(serial, 127) || !ascii(profile, 255) {
		return out, ErrBridgeAssignmentUnproven
	}
	var isolation string
	if err := tx.QueryRow(ctx, `SHOW transaction_isolation`).Scan(&isolation); err != nil {
		return out, ErrUnavailable
	}
	if isolation != string(expectedIsolation) {
		return out, ErrBridgeAssignmentUnproven
	}
	if fence {
		// Row only, never the sync-state gate: a caller reaches this
		// holding other locks (channel, lineages, the ADE credential
		// locks), and queueing at the gate behind a waiting writer while
		// holding them could close a cycle with a fence holder. Every
		// production caller (check-in Authenticate and Activate, SCEP
		// AcceptIssued, the profile reservation) took
		// HoldBridgeAssignmentFence first and already holds this row.
		var locked string
		if err := tx.QueryRow(ctx, `SELECT server_id FROM mdm_ade_sync_state WHERE server_id=$1 FOR SHARE`, b.ServerID).Scan(&locked); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return out, ErrBridgeAssignmentUnproven
			}
			return out, ErrUnavailable
		}
	}
	// On initial entry the materialized clock CTE is evaluated only after the
	// preceding statement obtained its lock; held observations also use fresh DB
	// time. No transaction-start timestamp participates in authority.
	var deviceDocument, profileDefinition []byte
	err := tx.QueryRow(ctx, `WITH now AS MATERIALIZED (SELECT clock_timestamp() AS at)
 SELECT r.receipt_id::text,r.baseline_receipt_id::text,r.sync_started_at,r.sync_completed_at,d.document,p.definition
 FROM mdm_ade_sync_state s
 JOIN mdm_ade_sync_receipts r ON r.receipt_id=s.bridge_receipt_id AND r.server_id=s.server_id AND r.credential_version=s.credential_version
 JOIN mdm_ade_sync_receipts baseline ON baseline.receipt_id=r.baseline_receipt_id AND baseline.server_id=r.server_id AND baseline.credential_version=r.credential_version AND baseline.full_fetch
 JOIN mdm_ade_devices d ON d.server_id=s.server_id AND d.serial_number=$3 AND NOT d.deleted
 JOIN mdm_ade_bridge_readbacks head ON head.server_id=d.server_id AND head.serial_number=d.serial_number
 JOIN mdm_ade_sync_receipts readback ON readback.receipt_id=head.receipt_id AND readback.server_id=s.server_id AND readback.credential_version=s.credential_version AND readback.baseline_receipt_id=r.baseline_receipt_id
 JOIN mdm_ade_profiles p ON p.server_id=s.server_id AND p.profile_uuid=$4 AND p.defined_credential_version IS NOT NULL
 JOIN mdm_ade_profile_assignments a ON a.server_id=s.server_id AND a.profile_uuid=p.profile_uuid AND a.serial_number=d.serial_number AND a.credential_version=s.credential_version AND a.state='SUCCESS'
 JOIN mdm_ade_assignment_intents command ON command.intent_id=a.intent_id AND command.server_id=s.server_id AND command.credential_version=s.credential_version AND command.profile_uuid=$4 AND $3=ANY(command.serials) AND command.attempt=a.attempt
 JOIN mdm_ade_assignment_completions completion ON completion.intent_id=command.intent_id AND completion.completed_at=a.observed_at
 JOIN mdm_ade_bridge_assignment_receipts success ON success.intent_id=command.intent_id AND success.server_id=s.server_id AND success.credential_version=s.credential_version AND success.profile_uuid=$4 AND success.serial_number=$3 AND success.state='SUCCESS'
 CROSS JOIN now
 WHERE s.server_id=$1 AND s.credential_version=$2
 AND r.attempt_id=(SELECT max(attempt_id) FROM mdm_ade_sync_attempts WHERE server_id=$1 AND credential_version=$2)
 AND r.sync_started_at<=r.sync_completed_at AND r.sync_completed_at<=now.at
 AND baseline.sync_completed_at<=r.sync_completed_at
 AND readback.sync_started_at>a.observed_at AND readback.sync_completed_at<=r.sync_completed_at
 AND readback.sync_started_at<=readback.sync_completed_at AND readback.sync_completed_at<=now.at
 AND d.document->>'profile_uuid'=$4 AND d.document->>'profile_status' IN ('assigned','pushed')
 AND NOT EXISTS (
  SELECT 1 FROM mdm_ade_bridge_observations o JOIN mdm_ade_sync_receipts witness ON witness.receipt_id=o.receipt_id
  WHERE witness.server_id=$1 AND witness.credential_version=$2 AND o.serial_number=$3 AND witness.sync_completed_at>a.observed_at
  AND (o.deleted
  OR (o.profile_uuid IS NOT DISTINCT FROM $4 AND (o.profile_status IS NULL OR o.profile_status NOT IN ('assigned','pushed')))
  OR (o.profile_uuid IS DISTINCT FROM $4 AND (o.profile_uuid IS NULL OR o.profile_status IS DISTINCT FROM 'removed')))
 )
 AND NOT EXISTS (
  SELECT 1 FROM mdm_ade_assignment_intents uncertain
  WHERE uncertain.server_id=$1 AND $3=ANY(uncertain.serials)
  AND NOT EXISTS (SELECT 1 FROM mdm_ade_assignment_completions known WHERE known.intent_id=uncertain.intent_id)
 )
 AND NOT EXISTS (
  SELECT 1 FROM mdm_ade_bridge_assignment_receipts other
  LEFT JOIN mdm_ade_assignment_intents other_command ON other_command.intent_id=other.intent_id
  WHERE other.server_id=$1 AND other.serial_number=$3 AND other.profile_uuid<>$4 AND other.state='SUCCESS'
  AND (other_command.command_order>command.command_order OR other.observed_at>=a.observed_at)
 )`, b.ServerID, b.CredentialVersion, serial, profile).Scan(&out.ReceiptID, &out.BaselineReceiptID, &out.SyncStartedAt, &out.SyncCompletedAt, &deviceDocument, &profileDefinition)
	if errors.Is(err, pgx.ErrNoRows) {
		return BridgeAssignment{}, ErrBridgeAssignmentUnproven
	}
	if err != nil {
		return BridgeAssignment{}, ErrUnavailable
	}
	var device struct {
		MDMMigrationDeadline *time.Time `json:"mdm_migration_deadline"`
	}
	// The persisted document came from the typed ADE decoder. Read only the
	// migration field; a non-date must never be treated as no marker.
	if json.Unmarshal(deviceDocument, &device) != nil {
		return BridgeAssignment{}, ErrBridgeAssignmentUnproven
	}
	out.MigrationDeadline = device.MDMMigrationDeadline
	if out.MigrationDeadline != nil {
		var profile ade.ProfileDefinition
		if json.Unmarshal(profileDefinition, &profile) != nil {
			return BridgeAssignment{}, ErrBridgeAssignmentUnproven
		}
		// Managed migration cannot use a Shared iPad or Return to Service
		// profile, even if it also asks the device to await configuration.
		out.MigrationProfileHolds = profile.AwaitDeviceConfigured &&
			(profile.IsMultiUser == nil || !*profile.IsMultiUser) &&
			(profile.IsReturnToService == nil || !*profile.IsReturnToService)
	}
	return out, nil
}
