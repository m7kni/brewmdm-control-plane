package mirrorassignment

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

// ErrAdmissionInFlight means the caller can retry after the admitted attempt finishes.
var ErrAdmissionInFlight = errors.New("mirror-admitted attempt is in flight")

// ErrTargetNotFound means there is no active endpoint with the exact requested ID.
var ErrTargetNotFound = errors.New("active mirror assignment endpoint not found")

// AssignmentIdentity is the exact precondition for withdrawing an assignment.
type AssignmentIdentity struct {
	ID       uuid.UUID `json:"assignmentId"`
	Revision int64     `json:"assignmentRevision"`
	Digest   string    `json:"assignmentDigest"`
}

// WithdrawalRequest binds replay to the exact target and expected assignment.
type WithdrawalRequest struct {
	EndpointID        uuid.UUID
	Expected          AssignmentIdentity
	IdempotencyDigest [32]byte
	Fingerprint       [32]byte
}

// Withdrawal describes the committed change, not the endpoint's current state.
type Withdrawal struct {
	ID          uuid.UUID          `json:"withdrawalId"`
	InstanceID  uuid.UUID          `json:"instanceId"`
	EndpointID  uuid.UUID          `json:"endpointId"`
	Previous    AssignmentIdentity `json:"previousAssignment"`
	WithdrawnAt time.Time          `json:"withdrawnAt"`
}

// TargetStatus separates current intent from a clear reported for the exact withdrawal.
// No clear timestamp means that the server has not observed that clear.
type TargetStatus struct {
	InstanceID      uuid.UUID           `json:"instanceId"`
	EndpointID      uuid.UUID           `json:"endpointId"`
	Intent          string              `json:"intent"`
	Assignment      *AssignmentIdentity `json:"assignment,omitempty"`
	Withdrawal      *Withdrawal         `json:"withdrawal,omitempty"`
	ClearReceivedAt *time.Time          `json:"clearReceivedAt,omitempty"`
}

// WithdrawMirrorAssignment compares and withdraws only the exact current target.
func (service *Service) WithdrawMirrorAssignment(ctx context.Context, session auth.Session, request WithdrawalRequest) (Withdrawal, error) {
	if service == nil || service.repository == nil || ctx == nil {
		return Withdrawal{}, ErrUnavailable
	}
	expected := request.Expected
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(expected.Digest)
	if request.EndpointID == uuid.Nil || expected.ID == uuid.Nil || expected.Revision <= 0 ||
		uint64(expected.Revision) > protocol.HomebrewMirrorAssignmentV1MaximumSafeInteger || // #nosec G115 -- positive above.
		err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != expected.Digest {
		return Withdrawal{}, ErrInvalidInput
	}
	var result Withdrawal
	err = service.repository.WithinTransaction(ctx, func(tx Transaction) error {
		var err error
		result, err = tx.WithdrawAssignment(ctx, session, request)
		return err
	})
	return result, err
}

// ReadMirrorAssignmentTarget returns the authorised, scoped readback for one endpoint.
func (service *Service) ReadMirrorAssignmentTarget(ctx context.Context, session auth.Session, endpointID string) (TargetStatus, error) {
	if service == nil || service.repository == nil || ctx == nil {
		return TargetStatus{}, ErrUnavailable
	}
	var result TargetStatus
	err := service.repository.WithinTransaction(ctx, func(tx Transaction) error {
		var err error
		result, err = tx.ReadTarget(ctx, session, endpointID)
		return err
	})
	return result, err
}

func (tx *postgresTransaction) WithdrawAssignment(ctx context.Context, session auth.Session, request WithdrawalRequest) (Withdrawal, error) {
	actor, err := tx.AuthorizeOwner(ctx, session)
	if err != nil {
		return Withdrawal{}, err
	}
	if err := tx.lockPublicationOrder(ctx); err != nil {
		return Withdrawal{}, err
	}
	if err := tx.lockActiveTarget(ctx, request.EndpointID.String()); err != nil {
		return Withdrawal{}, err
	}
	// Session and credential time limits can pass while either lock waits.
	if _, err := tx.AuthorizeOwner(ctx, session); err != nil {
		return Withdrawal{}, err
	}
	var result Withdrawal
	var replayActor uuid.UUID
	var fingerprint []byte
	err = tx.tx.QueryRow(ctx, `
		SELECT w.withdrawal_id, a.instance_id, w.endpoint_id, w.assignment_id, w.assignment_revision,
			w.assignment_digest, w.withdrawn_at, w.actor_user_id, w.request_fingerprint
		FROM mirror_assignment_withdrawals w JOIN mirror_assignments a USING (assignment_id)
		WHERE w.idempotency_digest = $1`, request.IdempotencyDigest[:]).Scan(
		&result.ID, &result.InstanceID, &result.EndpointID, &result.Previous.ID, &result.Previous.Revision,
		&result.Previous.Digest, &result.WithdrawnAt, &replayActor, &fingerprint)
	if err == nil {
		if replayActor.String() != actor || !bytes.Equal(fingerprint, request.Fingerprint[:]) || result.EndpointID != request.EndpointID || result.Previous != request.Expected {
			return Withdrawal{}, ErrConflict
		}
		return result, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return Withdrawal{}, fmt.Errorf("read mirror withdrawal receipt: %w: %w", err, ErrUnavailable)
	}
	current, err := tx.readTarget(ctx, request.EndpointID)
	if err != nil {
		return Withdrawal{}, err
	}
	if current.Assignment == nil || *current.Assignment != request.Expected {
		return Withdrawal{}, ErrConflict
	}
	// Admission holds the same endpoint lock through deciding and recording
	// its grant. No later admission can get past this transaction's cutoff.
	var inFlight bool
	if err := tx.tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mirror_current_admitted_attempts WHERE endpoint_id=$1)`, request.EndpointID).Scan(&inFlight); err != nil {
		return Withdrawal{}, fmt.Errorf("read in-flight mirror attempts: %w: %w", err, ErrUnavailable)
	}
	if inFlight {
		return Withdrawal{}, ErrAdmissionInFlight
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return Withdrawal{}, ErrUnavailable
	}
	result = Withdrawal{ID: id, InstanceID: current.InstanceID, EndpointID: request.EndpointID, Previous: request.Expected}
	if err := tx.tx.QueryRow(ctx, `
		INSERT INTO mirror_assignment_withdrawals (withdrawal_id, endpoint_id, assignment_id, assignment_revision,
			assignment_digest, actor_user_id, idempotency_digest, request_fingerprint)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING withdrawn_at`,
		id, request.EndpointID, request.Expected.ID, request.Expected.Revision, request.Expected.Digest, actor,
		request.IdempotencyDigest[:], request.Fingerprint[:]).Scan(&result.WithdrawnAt); err != nil {
		return Withdrawal{}, fmt.Errorf("insert mirror withdrawal: %w: %w", err, ErrUnavailable)
	}
	entry, err := audit.NewHomebrewMirrorAssignmentWithdrawn(actor, id.String())
	if err != nil {
		return Withdrawal{}, ErrUnauthorized
	}
	if err := audit.NewPostgresAppender().Append(ctx, tx.tx, entry); err != nil {
		return Withdrawal{}, fmt.Errorf("append mirror withdrawal audit: %w: %w", err, ErrUnavailable)
	}
	if err := auth.RecordAgentResource(ctx, tx.tx, id.String()); err != nil {
		return Withdrawal{}, ErrUnavailable
	}
	return result, nil
}

func (tx *postgresTransaction) lockActiveTarget(ctx context.Context, endpointID string) error {
	var id uuid.UUID
	err := tx.tx.QueryRow(ctx, `SELECT id FROM managed_endpoints WHERE id=$1 AND status='active' FOR UPDATE`, endpointID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrTargetNotFound
	}
	if err != nil {
		return fmt.Errorf("lock active mirror target: %w: %w", err, ErrUnavailable)
	}
	return nil
}

func (tx *postgresTransaction) ReadTarget(ctx context.Context, session auth.Session, endpointID string) (TargetStatus, error) {
	id, err := canonicalid.Read(endpointID)
	if err != nil {
		return TargetStatus{}, ErrInvalidInput
	}
	if _, err := tx.AuthorizeOwner(ctx, session); err != nil {
		return TargetStatus{}, err
	}
	if err := tx.lockActiveTarget(ctx, endpointID); err != nil {
		return TargetStatus{}, err
	}
	if _, err := tx.AuthorizeOwner(ctx, session); err != nil {
		return TargetStatus{}, err
	}
	return tx.readTarget(ctx, id)
}

func (tx *postgresTransaction) readTarget(ctx context.Context, endpointID uuid.UUID) (TargetStatus, error) {
	result := TargetStatus{EndpointID: endpointID, Intent: "unassigned"}
	var assignmentID, withdrawalID *uuid.UUID
	var revision *int64
	var digest *string
	var withdrawnAt *time.Time
	// Compare with the newest targeted revision, not the endpoint's report.
	// A previous withdrawal is not current once a higher target exists.
	err := tx.tx.QueryRow(ctx, `
		SELECT instance.instance_id, latest.assignment_id, latest.assignment_revision, latest.assignment_digest,
			withdrawal.withdrawal_id, withdrawal.withdrawn_at, state.effective_at
		FROM brewmdm_instance_identity AS instance
		LEFT JOIN LATERAL (
			SELECT a.assignment_id, a.assignment_revision, a.assignment_digest
			FROM mirror_assignment_targets AS target JOIN mirror_assignments AS a USING (assignment_id)
			WHERE target.endpoint_id=$1 AND a.instance_id=instance.instance_id
			ORDER BY a.assignment_revision DESC LIMIT 1
		) AS latest ON true
		LEFT JOIN mirror_assignment_latest_withdrawals AS withdrawal
			ON withdrawal.endpoint_id=$1 AND withdrawal.assignment_revision=latest.assignment_revision
		LEFT JOIN mirror_assignment_endpoint_state AS state
			ON state.endpoint_id=$1 AND state.highest_assignment_id=withdrawal.assignment_id
			AND state.highest_assignment_revision=withdrawal.assignment_revision
			AND state.highest_assignment_digest=withdrawal.assignment_digest
			AND state.effective_state='cleared' AND state.effective_at>=withdrawal.withdrawn_at
		WHERE instance.singleton`, endpointID).Scan(&result.InstanceID, &assignmentID, &revision, &digest, &withdrawalID, &withdrawnAt, &result.ClearReceivedAt)
	if err != nil {
		return TargetStatus{}, fmt.Errorf("read mirror target intent: %w: %w", err, ErrUnavailable)
	}
	if assignmentID == nil {
		return result, nil
	}
	exact := AssignmentIdentity{ID: *assignmentID, Revision: *revision, Digest: *digest}
	if withdrawalID == nil {
		result.Intent, result.Assignment = "assigned", &exact
		return result, nil
	}
	result.Withdrawal = &Withdrawal{ID: *withdrawalID, InstanceID: result.InstanceID, EndpointID: endpointID, Previous: exact, WithdrawnAt: *withdrawnAt}
	return result, nil
}

func (tx *postgresTransaction) ObserveWithdrawalClear(ctx context.Context, event StoredEvent, assignment StoredAssignment) error {
	// Only a newly accepted exact clear during the unassigned interval updates
	// this projection. Use the retained event's server time, not device time.
	_, err := tx.tx.Exec(ctx, `
		UPDATE mirror_assignment_endpoint_state AS state
		SET effective_state='cleared', effective_at=event.received_at
		FROM mirror_assignment_latest_withdrawals AS withdrawal
		JOIN mirror_assignment_events AS event ON event.endpoint_id=withdrawal.endpoint_id
		WHERE state.endpoint_id=withdrawal.endpoint_id AND event.event_id=$1 AND event.event_kind='effective'
			AND withdrawal.assignment_id=$2 AND withdrawal.assignment_digest=$3
			AND state.highest_assignment_id=withdrawal.assignment_id AND state.highest_assignment_revision=withdrawal.assignment_revision
			AND state.highest_assignment_digest=withdrawal.assignment_digest
			AND (state.effective_state IS DISTINCT FROM 'cleared' OR state.effective_at<withdrawal.withdrawn_at)`,
		event.ID, assignment.ID, assignment.Digest)
	if err != nil {
		return fmt.Errorf("project exact mirror withdrawal clear: %w: %w", err, ErrUnavailable)
	}
	return nil
}
