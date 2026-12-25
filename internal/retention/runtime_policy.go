package retention

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	limits "github.com/m7kni/brewmdm-protocol/go/maintenance"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/retentiondb"
)

var (
	ErrRuntimePolicyForbidden = errors.New("retention runtime policy authority is forbidden")
	ErrRuntimePolicyConflict  = errors.New("retention runtime policy conflicts")
)

// RuntimePolicy is the closed, revisioned selection consumed by HTTP and the
// maintenance integration seam. Values remain in the protocol's wire units so
// no caller must infer or duplicate a conversion.
type RuntimePolicy struct {
	RawEvidenceRetentionDays  uint64 `json:"rawEvidenceRetentionDays"`
	HistoryRetentionDays      uint64 `json:"historyRetentionDays"`
	MaintenanceCadenceSeconds uint64 `json:"maintenanceCadenceSeconds"`
	MaintenanceBatchSize      uint64 `json:"maintenanceBatchSize"`
	Revision                  uint64 `json:"revision"`
}

// RuntimePolicyChangedEvent is deliberately closed metadata. Retention
// windows, scheduling values, request fingerprints and idempotency material
// cannot enter audit or outbox through this seam.
type RuntimePolicyChangedEvent struct {
	ActorOwnerUserID uuid.UUID
	Revision         uint64
	OccurredAt       time.Time
}

type RuntimePolicyAppender interface {
	AppendRuntimePolicyChanged(context.Context, pgx.Tx, RuntimePolicyChangedEvent) error
}

// RuntimePolicySource is the race-free dynamic consumption seam. Each read is
// authoritative PostgreSQL state; the implementation has no mutable in-memory
// settings to race with an Owner update.
type RuntimePolicySource interface {
	Current(context.Context) (RuntimePolicy, error)
}

type RuntimePolicyService struct {
	pool     *pgxpool.Pool
	appender RuntimePolicyAppender
}

type RuntimePolicySelection struct {
	RawEvidenceRetentionDays  uint64 `json:"rawEvidenceRetentionDays"`
	HistoryRetentionDays      uint64 `json:"historyRetentionDays"`
	MaintenanceCadenceSeconds uint64 `json:"maintenanceCadenceSeconds"`
	MaintenanceBatchSize      uint64 `json:"maintenanceBatchSize"`
}

type RuntimePolicyUpdateRequest struct {
	ownerUserID      uuid.UUID
	sessionID        uuid.UUID
	expectedRevision uint64
	idempotencyKey   string
	selection        RuntimePolicySelection
}

type RuntimePolicyUpdateStatus string

const (
	RuntimePolicyUpdated  RuntimePolicyUpdateStatus = "updated"
	RuntimePolicyReplayed RuntimePolicyUpdateStatus = "replayed"
)

type RuntimePolicyUpdateResult struct {
	Status RuntimePolicyUpdateStatus `json:"status"`
	Policy RuntimePolicy             `json:"policy"`
}

// RetentionPreviewItem is the read-only, live effect of the mutable portions
// of the runtime policy. affectedCount is a count of records eligible before a
// future maintenance run; generating a preview never claims, locks, or deletes
// them.
type RetentionPreviewItem struct {
	RetentionClass Class     `json:"retentionClass"`
	CutoffAt       time.Time `json:"cutoffAt"`
	AffectedCount  uint64    `json:"affectedCount"`
}

// RetentionPreview binds a retention-effect projection to the exact
// revisioned policy used to derive its cutoffs.
type RetentionPreview struct {
	Policy RuntimePolicy          `json:"policy"`
	Items  []RetentionPreviewItem `json:"items"`
}

func NewRuntimePolicyService(pool *pgxpool.Pool, appender RuntimePolicyAppender) *RuntimePolicyService {
	return &RuntimePolicyService{pool: pool, appender: appender}
}

func NewRuntimePolicyUpdateRequest(ownerUserID, sessionID string, expectedRevision uint64, idempotencyKey string, selection RuntimePolicySelection) (RuntimePolicyUpdateRequest, error) {
	return newRuntimePolicyUpdateRequest(auth.Session{UserID: ownerUserID, ID: sessionID, Scope: auth.GeneralSession}, expectedRevision, idempotencyKey, selection)
}

func newRuntimePolicyUpdateRequest(session auth.Session, expectedRevision uint64, idempotencyKey string, selection RuntimePolicySelection) (RuntimePolicyUpdateRequest, error) {
	owner, sid, err := auth.OperationIdentity(session)
	if err != nil || expectedRevision == 0 || expectedRevision > math.MaxInt64 || !validVisibleRuntimePolicyKey(idempotencyKey) || !validRuntimePolicySelection(selection) {
		return RuntimePolicyUpdateRequest{}, ErrInvalidInput
	}
	return RuntimePolicyUpdateRequest{ownerUserID: owner, sessionID: sid, expectedRevision: expectedRevision, idempotencyKey: idempotencyKey, selection: selection}, nil
}

// Ensure seeds a clean schema from generated protocol defaults. It is
// idempotent and intentionally emits no user audit event.
func (service *RuntimePolicyService) Ensure(ctx context.Context) error {
	if service == nil || service.pool == nil || ctx == nil {
		return ErrUnavailable
	}
	defaults := ProtocolRuntimePolicy()
	if !validRuntimePolicySelection(RuntimePolicySelection{
		RawEvidenceRetentionDays: defaults.RawEvidenceRetentionDays, HistoryRetentionDays: defaults.HistoryRetentionDays,
		MaintenanceCadenceSeconds: defaults.MaintenanceCadenceSeconds, MaintenanceBatchSize: defaults.MaintenanceBatchSize,
	}) {
		return ErrUnavailable
	}
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := retentiondb.New(tx).SeedRetentionRuntimePolicy(ctx, retentiondb.SeedRetentionRuntimePolicyParams{
			RawEvidenceRetentionDays:  int64(defaults.RawEvidenceRetentionDays),  // #nosec G115 -- protocol defaults passed the bounded runtime-policy validator above.
			HistoryRetentionDays:      int64(defaults.HistoryRetentionDays),      // #nosec G115 -- protocol defaults passed the bounded runtime-policy validator above.
			MaintenanceCadenceSeconds: int64(defaults.MaintenanceCadenceSeconds), // #nosec G115 -- protocol defaults passed the bounded runtime-policy validator above.
			MaintenanceBatchSize:      int64(defaults.MaintenanceBatchSize),      // #nosec G115 -- protocol defaults passed the bounded runtime-policy validator above.
			UpdatedAt:                 pgtype.Timestamptz{Time: now.UTC(), Valid: true},
		}); err != nil {
			return ErrUnavailable
		}
		// Each of these tables is seeded in its own schema file by copying the
		// runtime policy singleton, which on a clean schema does not exist yet:
		// the schema is applied in full before this function writes that row, so
		// the copy inserts nothing and never runs again once the digest matches.
		// Repeating the copy here is what makes a freshly created database
		// usable. A missing relation is not an error - the retention integration
		// harness applies a curated subset of the schema.
		for _, relation := range []string{
			"advisory_finding_transition_retention",
			"vetted_command_result_retention",
		} {
			var present *string
			if err := tx.QueryRow(ctx, `SELECT to_regclass($1)::text`, relation).Scan(&present); err != nil {
				return ErrUnavailable
			}
			if present == nil {
				continue
			}
			if _, err := tx.Exec(ctx, `INSERT INTO `+relation+` (id, retention_days, updated_at)
				SELECT singleton, history_retention_days, updated_at FROM retention_runtime_policy WHERE singleton
				ON CONFLICT (id) DO NOTHING`); err != nil {
				return ErrUnavailable
			}
		}
		return nil
	})
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

func ProtocolRuntimePolicy() RuntimePolicy {
	return RuntimePolicy{
		RawEvidenceRetentionDays:  limits.RetentionMaintenanceV1RawEvidenceRetentionDays,
		HistoryRetentionDays:      limits.RetentionMaintenanceV1CompactedHistoryDefaultRetentionDays,
		MaintenanceCadenceSeconds: limits.RetentionMaintenanceV1RetentionDeletionCadenceSeconds,
		MaintenanceBatchSize:      limits.RetentionMaintenanceV1RetentionDeletionBatchSize,
		Revision:                  1,
	}
}

func (service *RuntimePolicyService) Current(ctx context.Context) (RuntimePolicy, error) {
	if service == nil || service.pool == nil || ctx == nil {
		return RuntimePolicy{}, ErrUnavailable
	}
	row, err := retentiondb.New(service.pool).GetRetentionRuntimePolicy(ctx)
	if err != nil {
		return RuntimePolicy{}, ErrUnavailable
	}
	policy, ok := runtimePolicyFromDatabase(row.RawEvidenceRetentionDays, row.HistoryRetentionDays, row.MaintenanceCadenceSeconds, row.MaintenanceBatchSize, row.Revision)
	if !ok {
		return RuntimePolicy{}, ErrUnavailable
	}
	return policy, nil
}

// ReadForOwner re-establishes GovernanceRead from the active general session
// in the same PostgreSQL transaction as the policy read. Freshness is
// intentionally not required for this non-mutating view.
func (service *RuntimePolicyService) ReadForOwner(ctx context.Context, ownerUserID, sessionID string) (RuntimePolicy, error) {
	if service == nil || service.pool == nil || ctx == nil {
		return RuntimePolicy{}, ErrUnavailable
	}
	var policy RuntimePolicy
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		queries := retentiondb.New(tx)
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if requireRuntimePolicyRead(ctx, tx, ownerUserID, sessionID, now) != nil {
			return ErrRuntimePolicyForbidden
		}
		row, err := queries.GetRetentionRuntimePolicy(ctx)
		if err != nil {
			return ErrUnavailable
		}
		var ok bool
		policy, ok = runtimePolicyFromDatabase(row.RawEvidenceRetentionDays, row.HistoryRetentionDays, row.MaintenanceCadenceSeconds, row.MaintenanceBatchSize, row.Revision)
		if !ok {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrRuntimePolicyForbidden) {
			return RuntimePolicy{}, ErrRuntimePolicyForbidden
		}
		return RuntimePolicy{}, ErrUnavailable
	}
	return policy, nil
}

// PreviewForOwner projects the rows currently eligible for deletion under the
// mutable raw-evidence and normalized-history windows. It is deliberately a
// read-only transaction: the maintenance worker remains the only deletion
// authority and recomputes eligibility immediately before deleting.
func (service *RuntimePolicyService) PreviewForOwner(ctx context.Context, ownerUserID, sessionID string) (RetentionPreview, error) {
	if service == nil || service.pool == nil || ctx == nil {
		return RetentionPreview{}, ErrUnavailable
	}
	var preview RetentionPreview
	// Capability revalidation locks the session and user rows to stabilize the
	// authorization decision. The preview itself performs selects only.
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if requireRuntimePolicyRead(ctx, tx, ownerUserID, sessionID, now) != nil {
			return ErrRuntimePolicyForbidden
		}
		row, err := retentiondb.New(tx).GetRetentionRuntimePolicy(ctx)
		if err != nil {
			return ErrUnavailable
		}
		policy, ok := runtimePolicyFromDatabase(row.RawEvidenceRetentionDays, row.HistoryRetentionDays, row.MaintenanceCadenceSeconds, row.MaintenanceBatchSize, row.Revision)
		if !ok {
			return ErrUnavailable
		}
		items, err := previewRetentionEffects(ctx, tx, now.UTC(), policy)
		if err != nil {
			return err
		}
		preview = RetentionPreview{Policy: policy, Items: items}
		return nil
	})
	if errors.Is(err, ErrRuntimePolicyForbidden) {
		return RetentionPreview{}, ErrRuntimePolicyForbidden
	}
	if err != nil {
		return RetentionPreview{}, ErrUnavailable
	}
	return preview, nil
}

func previewRetentionEffects(ctx context.Context, tx pgx.Tx, now time.Time, policy RuntimePolicy) ([]RetentionPreviewItem, error) {
	classes := []Class{RawInventoryEvidence, NormalizedInventoryHistory}
	items := make([]RetentionPreviewItem, 0, len(classes))
	for _, class := range classes {
		window, _, ok := revisionedClassPolicy(policy, class)
		if !ok {
			continue
		}
		cutoffAt := now.Add(-window).UTC()
		affectedCount, err := previewRetentionClass(ctx, tx, class, cutoffAt)
		if err != nil || affectedCount < 0 {
			return nil, ErrUnavailable
		}
		items = append(items, RetentionPreviewItem{
			RetentionClass: class,
			CutoffAt:       cutoffAt,
			AffectedCount:  uint64(affectedCount),
		})
	}
	return items, nil
}

func previewRetentionClass(ctx context.Context, tx pgx.Tx, class Class, cutoffAt time.Time) (int64, error) {
	switch class {
	case RawInventoryEvidence:
		var count int64
		err := tx.QueryRow(ctx, `
			SELECT count(*)
			FROM homebrew_inventory_evidence_payloads AS payload
			WHERE payload.created_at < $1
			  AND NOT EXISTS (
				SELECT 1 FROM homebrew_inventory_observations AS observation
				WHERE (observation.device_id, observation.evidence_digest) = (payload.device_id, payload.evidence_digest)
				  AND observation.accepted_at >= $1
			  )`, cutoffAt).Scan(&count)
		if err != nil {
			return 0, err
		}
		present, err := statusReportRetentionPresent(ctx, tx)
		if err != nil || !present {
			return count, err
		}
		var reports int64
		err = tx.QueryRow(ctx, `SELECT count(*) FROM expired_mdm_declaration_status_reports($1)`, cutoffAt).Scan(&reports)
		return count + reports, err
	case NormalizedInventoryHistory:
		var count int64
		// Count stale package changes first, then observations no longer
		// referenced by inventory or catalogue evidence after those changes.
		err := tx.QueryRow(ctx, `
			WITH expired_changes AS MATERIALIZED (
				SELECT changes.device_id, changes.after_observation_id, changes.kind, changes.tap_key, changes.token
				FROM device_homebrew_inventory_package_changes AS changes
				JOIN homebrew_inventory_observations AS observation
				  ON (observation.device_id, observation.observation_id) = (changes.device_id, changes.after_observation_id)
				WHERE observation.accepted_at < $1
			), expired_observations AS MATERIALIZED (
				SELECT observation.device_id, observation.observation_id
				FROM homebrew_inventory_observations AS observation
				WHERE observation.accepted_at < $1
				  AND NOT EXISTS (
					SELECT 1 FROM device_homebrew_inventory_heads AS head
					WHERE (head.device_id, head.observation_id) = (observation.device_id, observation.observation_id)
				  )
				  AND NOT EXISTS (
					SELECT 1 FROM device_homebrew_inventory_heads AS head
					WHERE (head.device_id, head.history_observation_id) = (observation.device_id, observation.observation_id)
				  )
				  AND NOT EXISTS (
					SELECT 1 FROM device_homebrew_inventory_current_packages AS current_state
					WHERE (current_state.device_id, current_state.observation_id) = (observation.device_id, observation.observation_id)
				  )
				  AND NOT EXISTS (
					SELECT 1 FROM catalogue_availability_endpoint_rows AS availability
					WHERE (availability.device_id, availability.observation_id) = (observation.device_id, observation.observation_id)
				  )
				  AND NOT EXISTS (
					SELECT 1 FROM catalogue_availability_disagreement_events AS disagreement
					WHERE (disagreement.device_id, disagreement.endpoint_observation_id) = (observation.device_id, observation.observation_id)
					   OR (disagreement.device_id, disagreement.superseded_by_inventory_observation_id) = (observation.device_id, observation.observation_id)
				  )
				  AND NOT EXISTS (
					SELECT 1 FROM device_homebrew_inventory_package_changes AS changes
					WHERE NOT EXISTS (
						SELECT 1 FROM expired_changes AS expired
						WHERE (expired.device_id, expired.after_observation_id, expired.kind, expired.tap_key, expired.token)
							= (changes.device_id, changes.after_observation_id, changes.kind, changes.tap_key, changes.token)
					)
					  AND ((changes.device_id, changes.after_observation_id) = (observation.device_id, observation.observation_id)
						OR (changes.device_id, changes.before_observation_id) = (observation.device_id, observation.observation_id))
				  )
			)
			SELECT ((SELECT count(*) FROM expired_changes) + (SELECT count(*) FROM expired_observations))::bigint`, cutoffAt).Scan(&count)
		return count, err
	default:
		return 0, ErrInvalidInput
	}
}

// Update revalidates GovernanceMutate against the exact active general session
// before locking and advancing the singleton policy. PostgreSQL time and the
// policy row serialize authority, idempotency and CAS in one transaction.
func (service *RuntimePolicyService) Update(ctx context.Context, request RuntimePolicyUpdateRequest) (RuntimePolicyUpdateResult, error) {
	if service == nil || service.pool == nil || service.appender == nil || ctx == nil || request.ownerUserID == uuid.Nil ||
		request.expectedRevision == 0 || !validVisibleRuntimePolicyKey(request.idempotencyKey) || !validRuntimePolicySelection(request.selection) {
		return RuntimePolicyUpdateResult{}, ErrUnavailable
	}
	idempotencyDigest := runtimePolicyDigest("brewmdm.retention-runtime-policy.idempotency/v1", request.idempotencyKey)
	if request.sessionID == uuid.Nil {
		actor, _ := auth.AdmittedAgent(ctx)
		digest := auth.OperationDigest(actor, string(idempotencyDigest))
		idempotencyDigest = digest[:]
	}
	fingerprint := runtimePolicyRequestFingerprint(request.expectedRevision, request.selection)
	var result RuntimePolicyUpdateResult
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		queries := retentiondb.New(tx)
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if RequireGovernanceMutation(ctx, tx, request.ownerUserID, request.sessionID, now) != nil {
			return ErrRuntimePolicyForbidden
		}
		locked, err := queries.LockRetentionRuntimePolicy(ctx)
		if err != nil {
			return ErrUnavailable
		}
		if _, ok := runtimePolicyFromDatabase(locked.RawEvidenceRetentionDays, locked.HistoryRetentionDays, locked.MaintenanceCadenceSeconds, locked.MaintenanceBatchSize, locked.Revision); !ok {
			return ErrUnavailable
		}
		receipt, err := queries.GetRetentionRuntimePolicyReceipt(ctx, idempotencyDigest)
		if err == nil {
			policy, ok := runtimePolicyFromDatabase(receipt.RawEvidenceRetentionDays, receipt.HistoryRetentionDays, receipt.MaintenanceCadenceSeconds, receipt.MaintenanceBatchSize, receipt.Revision)
			if !ok || !bytes.Equal(receipt.RequestFingerprint, fingerprint) || !receipt.ActorOwnerUserID.Valid || receipt.ActorOwnerUserID.Bytes != request.ownerUserID {
				return ErrRuntimePolicyConflict
			}
			result = RuntimePolicyUpdateResult{Status: RuntimePolicyReplayed, Policy: policy}
			if request.sessionID == uuid.Nil && RequireGovernanceMutation(ctx, tx, request.ownerUserID, request.sessionID, now) != nil {
				return ErrRuntimePolicyForbidden
			}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		if locked.Revision != int64(request.expectedRevision) { // #nosec G115 -- request construction and the Update guard bound the revision to MaxInt64.
			return ErrRuntimePolicyConflict
		}
		selection := request.selection
		advanced, err := queries.AdvanceRetentionRuntimePolicy(ctx, retentiondb.AdvanceRetentionRuntimePolicyParams{
			RawEvidenceRetentionDays:  int64(selection.RawEvidenceRetentionDays),  // #nosec G115 -- Update revalidates the bounded selection before this transaction.
			HistoryRetentionDays:      int64(selection.HistoryRetentionDays),      // #nosec G115 -- Update revalidates the bounded selection before this transaction.
			MaintenanceCadenceSeconds: int64(selection.MaintenanceCadenceSeconds), // #nosec G115 -- Update revalidates the bounded selection before this transaction.
			MaintenanceBatchSize:      int64(selection.MaintenanceBatchSize),      // #nosec G115 -- Update revalidates the bounded selection before this transaction.
			ActorOwnerUserID:          runtimePolicyPGUUID(request.ownerUserID), UpdatedAt: runtimePolicyPGTime(now),
			ExpectedRevision: int64(request.expectedRevision), // #nosec G115 -- request construction and Update bound the revision to MaxInt64.
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrRuntimePolicyConflict
		}
		if err != nil {
			return ErrUnavailable
		}
		policy, ok := runtimePolicyFromDatabase(advanced.RawEvidenceRetentionDays, advanced.HistoryRetentionDays, advanced.MaintenanceCadenceSeconds, advanced.MaintenanceBatchSize, advanced.Revision)
		if !ok || policy.Revision != request.expectedRevision+1 {
			return ErrUnavailable
		}
		if err := service.appender.AppendRuntimePolicyChanged(ctx, tx, RuntimePolicyChangedEvent{
			ActorOwnerUserID: request.ownerUserID, Revision: policy.Revision, OccurredAt: now.UTC(),
		}); err != nil {
			return ErrUnavailable
		}
		if err := queries.InsertRetentionRuntimePolicyReceipt(ctx, retentiondb.InsertRetentionRuntimePolicyReceiptParams{
			IdempotencyDigest: idempotencyDigest, RequestFingerprint: fingerprint, ActorOwnerUserID: runtimePolicyPGUUID(request.ownerUserID),
			RawEvidenceRetentionDays: advanced.RawEvidenceRetentionDays, HistoryRetentionDays: advanced.HistoryRetentionDays,
			MaintenanceCadenceSeconds: advanced.MaintenanceCadenceSeconds, MaintenanceBatchSize: advanced.MaintenanceBatchSize,
			Revision: advanced.Revision, UpdatedAt: runtimePolicyPGTime(now),
		}); err != nil {
			return ErrUnavailable
		}
		result = RuntimePolicyUpdateResult{Status: RuntimePolicyUpdated, Policy: policy}
		if request.sessionID == uuid.Nil && RequireGovernanceMutation(ctx, tx, request.ownerUserID, request.sessionID, now) != nil {
			return ErrRuntimePolicyForbidden
		}
		return nil
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrRuntimePolicyForbidden):
			return RuntimePolicyUpdateResult{}, ErrRuntimePolicyForbidden
		case errors.Is(err, ErrRuntimePolicyConflict):
			return RuntimePolicyUpdateResult{}, ErrRuntimePolicyConflict
		default:
			return RuntimePolicyUpdateResult{}, ErrUnavailable
		}
	}
	return result, nil
}

func runtimePolicyFromDatabase(rawDays, historyDays, cadenceSeconds, batchSize, revision int64) (RuntimePolicy, bool) {
	if rawDays < 0 || historyDays < 0 || cadenceSeconds < 0 || batchSize < 0 || revision < 0 {
		return RuntimePolicy{}, false
	}
	policy := RuntimePolicy{
		RawEvidenceRetentionDays: uint64(rawDays), HistoryRetentionDays: uint64(historyDays),
		MaintenanceCadenceSeconds: uint64(cadenceSeconds), MaintenanceBatchSize: uint64(batchSize), Revision: uint64(revision),
	}
	return policy, validRuntimePolicy(policy)
}

func validRuntimePolicy(policy RuntimePolicy) bool {
	validHistory := policy.HistoryRetentionDays == limits.RetentionMaintenanceV1CompactedHistoryDefaultRetentionDays ||
		(policy.HistoryRetentionDays >= limits.RetentionMaintenanceV1RetentionConfigurationMinimumDays && policy.HistoryRetentionDays <= limits.RetentionMaintenanceV1RetentionConfigurationMaximumDays)
	return policy.RawEvidenceRetentionDays >= limits.RetentionMaintenanceV1RetentionConfigurationMinimumDays &&
		policy.RawEvidenceRetentionDays <= limits.RetentionMaintenanceV1RetentionConfigurationMaximumDays && validHistory &&
		policy.MaintenanceCadenceSeconds >= limits.RetentionMaintenanceV1MaintenanceCadenceMinimumSeconds &&
		policy.MaintenanceCadenceSeconds <= limits.RetentionMaintenanceV1MaintenanceCadenceMaximumSeconds &&
		policy.MaintenanceBatchSize >= limits.RetentionMaintenanceV1MaintenanceBatchSizeMinimum &&
		policy.MaintenanceBatchSize <= limits.RetentionMaintenanceV1MaintenanceBatchSizeMaximum &&
		policy.Revision > 0 && policy.Revision <= math.MaxInt64
}

func validRuntimePolicySelection(selection RuntimePolicySelection) bool {
	return validRuntimePolicy(RuntimePolicy{
		RawEvidenceRetentionDays: selection.RawEvidenceRetentionDays, HistoryRetentionDays: selection.HistoryRetentionDays,
		MaintenanceCadenceSeconds: selection.MaintenanceCadenceSeconds, MaintenanceBatchSize: selection.MaintenanceBatchSize, Revision: 1,
	})
}

func canonicalRuntimePolicyUUID(value string) (uuid.UUID, error) {
	parsed, err := canonicalid.Read(value)
	if err != nil {
		return uuid.Nil, ErrInvalidInput
	}
	return parsed, nil
}

func validVisibleRuntimePolicyKey(value string) bool {
	if value == "" || strings.Contains(value, ",") {
		return false
	}
	for _, character := range []byte(value) {
		if character < 0x21 || character > 0x7e {
			return false
		}
	}
	return true
}

func runtimePolicyDigest(domain, value string) []byte {
	digest := sha256.Sum256([]byte(domain + "\x00" + value))
	return digest[:]
}

func runtimePolicyRequestFingerprint(expectedRevision uint64, selection RuntimePolicySelection) []byte {
	preimage := make([]byte, 0, len("brewmdm.retention-runtime-policy.request/v1")+1+5*8)
	preimage = append(preimage, "brewmdm.retention-runtime-policy.request/v1"...)
	preimage = append(preimage, 0)
	for _, value := range []uint64{expectedRevision, selection.RawEvidenceRetentionDays, selection.HistoryRetentionDays, selection.MaintenanceCadenceSeconds, selection.MaintenanceBatchSize} {
		preimage = binary.BigEndian.AppendUint64(preimage, value)
	}
	digest := sha256.Sum256(preimage)
	return digest[:]
}

func runtimePolicyPGUUID(value uuid.UUID) pgtype.UUID {
	return pgtype.UUID{Bytes: value, Valid: true}
}

func runtimePolicyPGTime(value time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: value.UTC(), Valid: true}
}

func requireRuntimePolicySessionCapability(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time, capability authz.Capability) error {
	if tx == nil || userID == uuid.Nil || sessionID == uuid.Nil || now.IsZero() || !authz.ValidCapability(capability) {
		return ErrRuntimePolicyForbidden
	}
	principal, err := auth.ResolveSessionPrincipal(ctx, tx, userID, sessionID, now, auth.LockUpdate)
	if err != nil {
		return ErrRuntimePolicyForbidden
	}
	decision, err := auth.Decide(ctx, tx, auth.Actor{Principal: principal}, auth.CapabilityOperation("retention.runtime-policy."+string(capability), capability))
	if err != nil || decision.Result != auth.Permit {
		return ErrRuntimePolicyForbidden
	}
	return nil
}

// RequireGovernanceMutation is the one authority rule for both retention
// policy writes: GovernanceMutate on a live session of the identity provider.
// Retention writes are routine on the signed-in session (owner decision P4,
// #1550): no step-up window applies.
func RequireGovernanceMutation(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time) error {
	if sessionID == uuid.Nil {
		return auth.RequireAgentOperation(ctx, tx, userID, authz.GovernanceMutate, false)
	}
	return checkFreshGovernanceMutation(ctx, tx, userID, sessionID, now, auth.LockUpdate)
}

// GovernanceWriteAvailable projects the retention write gate for a read.
// It takes no locks and cannot replace the locked check inside either write.
// It applies the same provenance as the write, which has no step-up window
// (owner decision P4, #1550), and never marks the read step-up-required.
func GovernanceWriteAvailable(ctx context.Context, tx pgx.Tx, session auth.Session, now time.Time) bool {
	principal, err := auth.ObserveActorPrincipal(ctx, tx, session, now)
	if err != nil {
		return false
	}
	decision, err := auth.Decide(ctx, tx, auth.Actor{Principal: principal, TokenUse: session.AgentUseID()}, auth.CapabilityOperation("retention.governance.write", authz.GovernanceMutate))
	return err == nil && decision.Result == auth.Permit
}

// checkFreshGovernanceMutation is the shared retention authority (its name
// predates #1550). Retention writes are routine (owner decision P4): the
// resolver has proved the session, at any proof age.
func checkFreshGovernanceMutation(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time, mode auth.LockMode) error {
	if tx == nil || userID == uuid.Nil || sessionID == uuid.Nil || now.IsZero() {
		return ErrRuntimePolicyForbidden
	}
	principal, err := auth.ResolveSessionPrincipal(ctx, tx, userID, sessionID, now, mode)
	if err != nil {
		return ErrRuntimePolicyForbidden
	}
	decision, err := auth.Decide(ctx, tx, auth.Actor{Principal: principal}, auth.CapabilityOperation("retention.governance.write", authz.GovernanceMutate))
	if err != nil || decision.Result != auth.Permit {
		return ErrRuntimePolicyForbidden
	}
	return nil
}

func requireRuntimePolicyRead(ctx context.Context, tx pgx.Tx, userID, sessionID string, now time.Time) error {
	actor := auth.ReadActor(ctx, userID, sessionID)
	if actor.AgentGrant != nil {
		return auth.RequireAgentGrant(ctx, tx, actor, authz.GovernanceRead, true)
	}
	user, userErr := canonicalRuntimePolicyUUID(userID)
	session, sessionErr := canonicalRuntimePolicyUUID(sessionID)
	if userErr != nil || sessionErr != nil {
		return ErrRuntimePolicyForbidden
	}
	return requireRuntimePolicySessionCapability(ctx, tx, user, session, now, authz.GovernanceRead)
}
