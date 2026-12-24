// Package upgradesafety owns durable server-side ingestion and projection of
// the closed upgrade-safety status chain. It has no route registration: the
// composition root mounts the status route with the ordinary-operation
// authority in this package (NewOperationAuthority) and runs the terminal
// replay sweep on its maintenance runner. Effective-policy selection, not this
// package, decides which endpoints receive an upgradeSafety member.
package upgradesafety

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	protocol "github.com/m7kni/brewmdm-protocol/go/upgradesafety"
)

var (
	ErrInvalidInput = errors.New("upgrade safety input is invalid")
	ErrUnauthorized = errors.New("upgrade safety authority is unavailable")
	ErrConflict     = errors.New("upgrade safety state conflicts")
	ErrExpired      = errors.New("upgrade safety replay has expired")
	ErrUnavailable  = errors.New("upgrade safety service is unavailable")
)

type Status = protocol.StatusV1
type Receipt = protocol.ReceiptV1

func Decode(raw []byte) (Status, error) { return protocol.DecodeStatusV1(raw) }

// OfferBinding is the immutable portion of the ordinary offer that a status
// chain is allowed to describe. The adapter is deliberately outside this
// package because operation storage remains its authority.
type OfferBinding struct {
	InstanceID        string
	DeviceID          string
	OperationID       string
	DeliveryAttemptID string
	OfferDigest       string
	EffectiveRevision uint64
	EnvelopeDigest    string
	PackageKind       string
	PackageIdentity   string
	TargetVersion     string
	RequirementID     string
	DeadlineAt        *uint64
}

type OfferResolver interface {
	ResolveUpgradeSafetyOffer(context.Context, Status) (OfferBinding, error)
}

// StartReceiptVerifier must prove an already-accepted ordinary start receipt;
// it never creates an operation receipt and therefore cannot grant mutation.
type StartReceiptVerifier interface {
	VerifyOrdinaryStartReceipt(context.Context, Status) error
}

type Service struct {
	pool   *pgxpool.Pool
	offers OfferResolver
	starts StartReceiptVerifier
	// now reads the server clock inside the caller's transaction. Every
	// acceptance time, terminal replay expiry and sweep reads it, so a test
	// can advance server time without the endpoint reporting again.
	now func(context.Context, pgx.Tx) (time.Time, error)
}

func NewService(pool *pgxpool.Pool, offers OfferResolver, starts StartReceiptVerifier) *Service {
	return &Service{pool: pool, offers: offers, starts: starts, now: store.DatabaseNow}
}

// terminalReplayRetention is the frozen protocol bound for exact terminal
// replay material: a terminal status and its receipt are replayable for this
// long after the terminal status was accepted, then gone.
var terminalReplayRetention = time.Duration(protocol.TerminalReplayRetentionSeconds) * time.Second

type ReportResult struct {
	Receipt  Receipt `json:"receipt"`
	Replayed bool    `json:"replayed"`
}

type Projection struct {
	DeferralID           string                         `json:"deferralId"`
	OperationID          string                         `json:"operationId"`
	DeliveryAttemptID    string                         `json:"deliveryAttemptId"`
	PackageKind          string                         `json:"packageKind"`
	PackageIdentity      string                         `json:"packageIdentity"`
	TargetVersion        string                         `json:"targetVersion"`
	UpgradeRequirementID string                         `json:"upgradeRequirementId"`
	DeadlineAt           *uint64                        `json:"deadlineAt"`
	DeadlineDisposition  protocol.DeadlineDispositionV1 `json:"deadlineDisposition"`
	State                protocol.StateV1               `json:"state"`
	DeferralCount        uint64                         `json:"deferralCount"`
	AcceptedAt           time.Time                      `json:"acceptedAt"`
}

func (s *Service) Report(ctx context.Context, authenticatedDeviceID string, raw []byte) (ReportResult, error) {
	if s == nil || s.pool == nil || s.offers == nil || s.starts == nil || ctx == nil {
		return ReportResult{}, ErrUnavailable
	}
	device, err := canonicalUUID(authenticatedDeviceID)
	if err != nil {
		return ReportResult{}, ErrUnauthorized
	}
	status, err := Decode(raw)
	if err != nil {
		return ReportResult{}, ErrInvalidInput
	}
	if status.DeviceID != device.String() {
		return ReportResult{}, ErrUnauthorized
	}
	binding, err := s.offers.ResolveUpgradeSafetyOffer(ctx, status)
	if errors.Is(err, ErrUnavailable) {
		return ReportResult{}, err
	}
	if err != nil {
		return ReportResult{}, ErrConflict
	}
	if !matchesBinding(status, binding) {
		return ReportResult{}, ErrConflict
	}
	if status.State == protocol.StateV1Started {
		if err := s.starts.VerifyOrdinaryStartReceipt(ctx, status); errors.Is(err, ErrUnavailable) {
			return ReportResult{}, err
		} else if err != nil {
			return ReportResult{}, ErrConflict
		}
	}
	result := ReportResult{}
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var active bool
		if err := tx.QueryRow(ctx, `SELECT status = 'active' FROM managed_endpoints WHERE id=$1 FOR UPDATE`, device).Scan(&active); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		if !active {
			return ErrUnauthorized
		}
		now, err := s.clock(ctx, tx)
		acceptedAt, ok := nonnegativeUint64(now.Unix())
		if err != nil || !ok || acceptedAt > protocol.MaximumUnixSeconds {
			return ErrUnavailable
		}
		receipt, err := receiptFor(status, acceptedAt)
		if err != nil {
			return ErrUnavailable
		}
		var current storedDeferral
		err = tx.QueryRow(ctx, `SELECT device_id, operation_id, delivery_attempt_id, offer_digest, policy_effective_revision, policy_authenticated_envelope_digest, package_kind, package_identity, target_version, upgrade_requirement_id, deadline_at, deadline_disposition, state, deferral_count, sequence, status_digest, accepted_at, terminal_at, terminal_replay_expires_at FROM upgrade_safety_deferrals WHERE deferral_id=$1 FOR UPDATE`, status.DeferralID).Scan(&current.deviceID, &current.operationID, &current.deliveryAttemptID, &current.offerDigest, &current.effectiveRevision, &current.envelopeDigest, &current.packageKind, &current.packageIdentity, &current.targetVersion, &current.requirementID, &current.deadlineAt, &current.disposition, &current.state, &current.count, &current.sequence, &current.digest, &current.acceptedAt, &current.terminalAt, &current.terminalReplayExpiresAt)
		if errors.Is(err, pgx.ErrNoRows) {
			if status.Sequence != 0 || status.State != protocol.StateV1Evaluating {
				return ErrConflict
			}
			return insertInitial(ctx, tx, device, status, now, receipt, &result)
		}
		if err != nil {
			return ErrUnavailable
		}
		if !current.matches(status, binding) {
			return ErrConflict
		}
		currentSequence, ok := nonnegativeUint64(current.sequence)
		sequence, sequenceOK := boundedInt64(status.Sequence)
		if !ok || !sequenceOK {
			return ErrUnavailable
		}
		if status.Sequence <= currentSequence {
			// Terminal replay material expires on the server clock alone. The
			// sweep removes it; until it runs, an expired coordinate is still
			// gone, never reconstructed.
			if current.terminalReplayExpiresAt.Valid && !now.Before(current.terminalReplayExpiresAt.Time) {
				return ErrExpired
			}
			stored, found, err := readStoredReplay(ctx, tx, status.DeferralID, sequence)
			if err != nil {
				return ErrUnavailable
			}
			if !found {
				return ErrExpired
			}
			if stored.StatusDigest != status.StatusDigest {
				return ErrConflict
			}
			result = ReportResult{Receipt: stored.Receipt, Replayed: true}
			return nil
		}
		currentCount, ok := nonnegativeUint64(current.count)
		if !ok || current.terminalAt.Valid || status.Sequence != currentSequence+1 || status.PreviousStatusDigest == nil || *status.PreviousStatusDigest != current.digest || !protocol.ValidTransitionV1(protocol.StateV1(current.state), status.State) || !nondecreasingDisposition(protocol.DeadlineDispositionV1(current.disposition), status.DeadlineDisposition) || !nextDeferralCount(currentCount, status) {
			return ErrConflict
		}
		if err := appendStatus(ctx, tx, device, status, now, receipt); err != nil {
			return err
		}
		result = ReportResult{Receipt: receipt}
		return nil
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrInvalidInput), errors.Is(err, ErrUnauthorized), errors.Is(err, ErrConflict), errors.Is(err, ErrExpired):
			return ReportResult{}, err
		default:
			return ReportResult{}, fmt.Errorf("%w: transaction failed: %w", ErrUnavailable, err)
		}
	}
	return result, nil
}

func (s *Service) List(ctx context.Context, authenticatedDeviceID string) ([]Projection, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return nil, ErrUnavailable
	}
	device, err := canonicalUUID(authenticatedDeviceID)
	if err != nil {
		return nil, ErrUnauthorized
	}
	rows, err := s.pool.Query(ctx, `SELECT deferral_id, operation_id, delivery_attempt_id, package_kind, package_identity, target_version, upgrade_requirement_id, deadline_at, deadline_disposition, state, deferral_count, accepted_at FROM upgrade_safety_deferrals WHERE device_id=$1 ORDER BY accepted_at DESC`, device)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	result := make([]Projection, 0)
	for rows.Next() {
		var value Projection
		var deadline *int64
		if err := rows.Scan(&value.DeferralID, &value.OperationID, &value.DeliveryAttemptID, &value.PackageKind, &value.PackageIdentity, &value.TargetVersion, &value.UpgradeRequirementID, &deadline, &value.DeadlineDisposition, &value.State, &value.DeferralCount, &value.AcceptedAt); err != nil || deadline != nil && *deadline < 0 {
			return nil, ErrUnavailable
		}
		if deadline != nil {
			valueDeadline, ok := nonnegativeUint64(*deadline)
			if !ok {
				return nil, ErrUnavailable
			}
			value.DeadlineAt = &valueDeadline
		}
		value.AcceptedAt = value.AcceptedAt.UTC()
		result = append(result, value)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return result, nil
}

// SweepExpiredTerminalReplay removes the exact replay material (stored statuses
// and their receipts) of terminal deferrals whose retention has expired on the
// server clock, at most batchSize entries per call, and reports how many it
// removed. It needs no report from the endpoint. The deferral row stays: as the
// chain head it keeps an expired coordinate gone rather than new.
func (s *Service) SweepExpiredTerminalReplay(ctx context.Context, batchSize uint64) (uint64, error) {
	if s == nil || s.pool == nil || ctx == nil || batchSize == 0 || batchSize > math.MaxInt64 {
		return 0, ErrUnavailable
	}
	var removed int64
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := s.clock(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		command, err := tx.Exec(ctx, `DELETE FROM upgrade_safety_deferral_events AS event USING (
SELECT replay.device_id, replay.deferral_id, replay.sequence FROM upgrade_safety_deferral_events AS replay
JOIN upgrade_safety_deferrals AS deferral ON deferral.device_id=replay.device_id AND deferral.deferral_id=replay.deferral_id
WHERE deferral.terminal_replay_expires_at <= $1
ORDER BY deferral.terminal_replay_expires_at, replay.deferral_id, replay.sequence
LIMIT $2) AS expired
WHERE event.device_id=expired.device_id AND event.deferral_id=expired.deferral_id AND event.sequence=expired.sequence`, now, int64(batchSize)) // #nosec G115 -- batchSize is bounded above.
		if err != nil {
			return fmt.Errorf("%w: sweep terminal replay: %w", ErrUnavailable, err)
		}
		removed = command.RowsAffected()
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrUnavailable) {
			return 0, err
		}
		return 0, fmt.Errorf("%w: transaction failed: %w", ErrUnavailable, err)
	}
	if removed < 0 {
		return 0, ErrUnavailable
	}
	return uint64(removed), nil // #nosec G115 -- negativity is checked above.
}

func (s *Service) clock(ctx context.Context, tx pgx.Tx) (time.Time, error) {
	if s.now == nil {
		return store.DatabaseNow(ctx, tx)
	}
	return s.now(ctx, tx)
}

type storedDeferral struct {
	deviceID, operationID, deliveryAttemptID                                                                            uuid.UUID
	offerDigest, envelopeDigest, packageKind, packageIdentity, targetVersion, requirementID, disposition, state, digest string
	effectiveRevision, count, sequence                                                                                  int64
	deadlineAt                                                                                                          pgtype.Int8
	acceptedAt                                                                                                          time.Time
	terminalAt, terminalReplayExpiresAt                                                                                 pgtype.Timestamptz
}

func (s storedDeferral) matches(status Status, binding OfferBinding) bool {
	deadline := int64(-1)
	if status.DeadlineAt != nil {
		var ok bool
		deadline, ok = boundedInt64(*status.DeadlineAt)
		if !ok {
			return false
		}
	}
	storedDeadline := int64(-1)
	if s.deadlineAt.Valid {
		storedDeadline = s.deadlineAt.Int64
	}
	effectiveRevision, ok := boundedInt64(status.PolicyIdentity.EffectiveRevision)
	return ok && s.deviceID.String() == status.DeviceID && s.operationID.String() == status.OperationID && s.deliveryAttemptID.String() == status.DeliveryAttemptID && s.offerDigest == status.OfferDigest && s.effectiveRevision == effectiveRevision && s.envelopeDigest == status.PolicyIdentity.AuthenticatedEnvelopeDigest && s.packageKind == status.Package.Kind && s.packageIdentity == status.Package.Identity && s.targetVersion == status.TargetVersion && s.requirementID == status.UpgradeRequirementID && storedDeadline == deadline && matchesBinding(status, binding)
}

func insertInitial(ctx context.Context, tx pgx.Tx, device uuid.UUID, status Status, now time.Time, receipt Receipt, result *ReportResult) error {
	deadline := nullableDeadline(status.DeadlineAt)
	terminal := terminal(status.State)
	effectiveRevision, revisionOK := boundedInt64(status.PolicyIdentity.EffectiveRevision)
	deferralCount, countOK := boundedInt64(status.DeferralCount)
	sequence, sequenceOK := boundedInt64(status.Sequence)
	if !revisionOK || !countOK || !sequenceOK {
		return ErrInvalidInput
	}
	_, err := tx.Exec(ctx, `INSERT INTO upgrade_safety_deferrals (deferral_id, device_id, operation_id, delivery_attempt_id, offer_digest, policy_effective_revision, policy_authenticated_envelope_digest, package_kind, package_identity, target_version, upgrade_requirement_id, deadline_at, deadline_disposition, state, deferral_count, sequence, status_digest, accepted_at, terminal_at, terminal_replay_expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18::timestamptz,CASE WHEN $19::boolean THEN $18::timestamptz ELSE NULL END,CASE WHEN $19::boolean THEN $20::timestamptz ELSE NULL END)`, status.DeferralID, device, status.OperationID, status.DeliveryAttemptID, status.OfferDigest, effectiveRevision, status.PolicyIdentity.AuthenticatedEnvelopeDigest, status.Package.Kind, status.Package.Identity, status.TargetVersion, status.UpgradeRequirementID, deadline, status.DeadlineDisposition, status.State, deferralCount, sequence, status.StatusDigest, now, terminal, now.Add(terminalReplayRetention))
	if err != nil {
		var databaseError *pgconn.PgError
		if errors.As(err, &databaseError) && databaseError.Code == "23505" {
			return ErrConflict
		}
		return fmt.Errorf("%w: insert initial deferral: %w", ErrUnavailable, err)
	}
	if err := insertEvent(ctx, tx, device, status, now, receipt); err != nil {
		return err
	}
	*result = ReportResult{Receipt: receipt}
	return nil
}

func appendStatus(ctx context.Context, tx pgx.Tx, device uuid.UUID, status Status, now time.Time, receipt Receipt) error {
	deadline := nullableDeadline(status.DeadlineAt)
	terminalState := terminal(status.State)
	deferralCount, countOK := boundedInt64(status.DeferralCount)
	sequence, sequenceOK := boundedInt64(status.Sequence)
	if !countOK || !sequenceOK {
		return ErrInvalidInput
	}
	command, err := tx.Exec(ctx, `UPDATE upgrade_safety_deferrals SET deadline_disposition=$2, state=$3, deferral_count=$4, sequence=$5, status_digest=$6, accepted_at=$7, terminal_at=CASE WHEN $8 THEN $7 ELSE terminal_at END, terminal_replay_expires_at=CASE WHEN $8 THEN $10::timestamptz ELSE terminal_replay_expires_at END WHERE deferral_id=$1 AND device_id=$11 AND deadline_at IS NOT DISTINCT FROM $9`, status.DeferralID, status.DeadlineDisposition, status.State, deferralCount, sequence, status.StatusDigest, now, terminalState, deadline, now.Add(terminalReplayRetention), device)
	if err != nil {
		return fmt.Errorf("%w: update deferral: %w", ErrUnavailable, err)
	}
	if command.RowsAffected() != 1 {
		return ErrConflict
	}
	return insertEvent(ctx, tx, device, status, now, receipt)
}

func insertEvent(ctx context.Context, tx pgx.Tx, device uuid.UUID, status Status, now time.Time, receipt Receipt) error {
	raw, err := json.Marshal(receipt)
	if err != nil {
		return fmt.Errorf("%w: marshal receipt: %w", ErrUnavailable, err)
	}
	sequence, ok := boundedInt64(status.Sequence)
	if !ok {
		return ErrInvalidInput
	}
	if _, err := tx.Exec(ctx, `INSERT INTO upgrade_safety_deferral_events (device_id, deferral_id, sequence, status_digest, accepted_at, receipt) VALUES ($1,$2,$3,$4,$5,$6)`, device, status.DeferralID, sequence, status.StatusDigest, now, raw); err != nil {
		return fmt.Errorf("%w: insert event: %w", ErrUnavailable, err)
	}
	// Keep the exact replay material bounded. Compacted coordinates are never
	// reconstructed as fresh events by the sequence and chain-head checks.
	_, err = tx.Exec(ctx, `DELETE FROM upgrade_safety_deferral_events WHERE deferral_id=$1 AND sequence < (SELECT COALESCE(max(sequence), 0) - $2 FROM upgrade_safety_deferral_events WHERE deferral_id=$1)`, status.DeferralID, int64(protocol.StatusReplayEntriesPerDeferral-1))
	if err != nil {
		return fmt.Errorf("%w: compact replay: %w", ErrUnavailable, err)
	}
	return nil
}

type storedReplay struct {
	StatusDigest string
	Receipt      Receipt
}

func readStoredReplay(ctx context.Context, tx pgx.Tx, deferralID string, sequence int64) (storedReplay, bool, error) {
	var raw []byte
	var result storedReplay
	err := tx.QueryRow(ctx, `SELECT status_digest, receipt FROM upgrade_safety_deferral_events WHERE deferral_id=$1 AND sequence=$2`, deferralID, sequence).Scan(&result.StatusDigest, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return storedReplay{}, false, nil
	}
	if err != nil {
		return storedReplay{}, false, err
	}
	receipt, err := protocol.DecodeReceiptV1(raw)
	if err != nil {
		return storedReplay{}, false, err
	}
	result.Receipt = receipt
	return result, true, nil
}

func receiptFor(status Status, acceptedAt uint64) (Receipt, error) {
	receipt := Receipt{SchemaID: protocol.ReceiptSchemaIDV1, ProtocolVersion: protocol.ProtocolVersion, DeferralID: status.DeferralID, Sequence: status.Sequence, StatusDigest: status.StatusDigest, AcceptedState: status.State, AcceptedAt: acceptedAt}
	_, digest, err := protocol.ReceiptDigestV1(receipt)
	if err != nil {
		return Receipt{}, err
	}
	receipt.ReceiptDigest = digest
	if !protocol.ValidReceiptV1(receipt) {
		return Receipt{}, ErrInvalidInput
	}
	return receipt, nil
}

func matchesBinding(status Status, binding OfferBinding) bool {
	if binding.DeviceID != status.DeviceID || binding.InstanceID != status.InstanceID || binding.OperationID != status.OperationID || binding.DeliveryAttemptID != status.DeliveryAttemptID || binding.OfferDigest != status.OfferDigest || binding.EffectiveRevision != status.PolicyIdentity.EffectiveRevision || binding.EnvelopeDigest != status.PolicyIdentity.AuthenticatedEnvelopeDigest || binding.PackageKind != status.Package.Kind || binding.PackageIdentity != status.Package.Identity || binding.TargetVersion != status.TargetVersion || binding.RequirementID != status.UpgradeRequirementID {
		return false
	}
	if binding.DeadlineAt == nil || status.DeadlineAt == nil {
		return binding.DeadlineAt == nil && status.DeadlineAt == nil
	}
	return *binding.DeadlineAt == *status.DeadlineAt
}

func nextDeferralCount(current uint64, status Status) bool {
	if status.State == protocol.StateV1DeferredBlockingProcess {
		return current < protocol.MaximumDeferralCount && status.DeferralCount == current+1
	}
	return status.DeferralCount == current
}

func nondecreasingDisposition(before, after protocol.DeadlineDispositionV1) bool {
	rank := map[protocol.DeadlineDispositionV1]int{protocol.DeadlineDispositionV1NotReached: 0, protocol.DeadlineDispositionV1BlockedDetectionUnavailable: 1, protocol.DeadlineDispositionV1Forced: 2}
	return rank[after] >= rank[before]
}

func terminal(state protocol.StateV1) bool {
	return state == protocol.StateV1Started || state == protocol.StateV1SupersededPolicyChanged || state == protocol.StateV1CancelledRequirementRemoved || state == protocol.StateV1SupersededOperationInvalidated
}
func nullableDeadline(value *uint64) any {
	if value == nil {
		return nil
	}
	converted, ok := boundedInt64(*value)
	if !ok {
		return nil
	}
	return converted
}

func boundedInt64(value uint64) (int64, bool) {
	if value > uint64(^uint64(0)>>1) {
		return 0, false
	}
	return int64(value), true // #nosec G115 -- the signed upper bound is checked above.
}

func nonnegativeUint64(value int64) (uint64, bool) {
	if value < 0 {
		return 0, false
	}
	return uint64(value), true // #nosec G115 -- negativity is checked above.
}
func canonicalUUID(value string) (uuid.UUID, error) {
	return canonicalid.ParseOr(value, ErrUnauthorized)
}
