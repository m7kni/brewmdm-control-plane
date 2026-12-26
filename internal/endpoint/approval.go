package endpoint

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/store/endpointdb"
)

var ErrApprovalUnavailable = errors.New("enrollment approval is unavailable")
var ErrApprovalConflict = errors.New("enrollment approval conflicts")

// ApprovalReceipt is constructed only from the committed approval row.
type ApprovalReceipt struct {
	ReceiptID, ClaimID, OwnerUserID, Decision string
	DecidedAt                                 time.Time
}

type approvalCapability struct {
	claimID, ownerID, decision string
	fingerprint                []byte
	used                       bool
}

func (capability *approvalCapability) consume() bool {
	if capability == nil || capability.used {
		return false
	}
	capability.used = true
	return true
}

type ApprovalRequest struct {
	OwnerUserID, SessionID, ClaimID string
	// Agent is an admitted agent grant issued by OwnerUserID. It replaces
	// SessionID, which is then empty.
	Agent                               *auth.Session
	IdempotencyDigest                   IdempotencyDigest
	RequestFingerprint                  RequestFingerprint
	Decision                            string
	ReaderSelection, WithdrawOccurrence string
}

// The database reserves one key namespace across decisions and withdrawals,
// including when two different claims race. Let the caller roll back the
// savepoint before reporting a conflict.
func decisionWriteError(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ErrApprovalConflict
	}
	return ErrApprovalUnavailable
}

// ApproveProofVerifiedClaim serializes the exact fresh Owner enrollment
// capability, the exact claim, then the approval receipt in that order.
// It accepts only stored digests; locator plaintext and proof bytes never
// cross this transaction boundary.
func ApproveProofVerifiedClaim(ctx context.Context, tx pgx.Tx, request ApprovalRequest, appender audit.Appender) (ApprovalReceipt, error) {
	if tx == nil || appender == nil || len(request.IdempotencyDigest) == 0 || len(request.RequestFingerprint) == 0 || (request.Decision != "approved" && request.Decision != "rejected") {
		return ApprovalReceipt{}, ErrApprovalUnavailable
	}
	owner, err := parseUUID(request.OwnerUserID)
	if err != nil {
		return ApprovalReceipt{}, ErrApprovalUnavailable
	}
	var session pgtype.UUID
	if request.Agent == nil {
		if session, err = parseUUID(request.SessionID); err != nil {
			return ApprovalReceipt{}, ErrApprovalUnavailable
		}
	} else if request.SessionID != "" || request.Agent.UserID != request.OwnerUserID {
		return ApprovalReceipt{}, ErrApprovalUnavailable
	}
	claim, err := parseUUID(request.ClaimID)
	if err != nil {
		return ApprovalReceipt{}, ErrApprovalUnavailable
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return ApprovalReceipt{}, ErrApprovalUnavailable
	}
	if request.Agent != nil {
		if err := auth.RequireAgentGrant(ctx, tx, *request.Agent, authz.ApproveDeviceEnrollment, true); err != nil {
			return ApprovalReceipt{}, ErrApprovalUnavailable
		}
	} else if err := auth.RequireRoutineSessionCapability(ctx, tx, uuid.UUID(owner.Bytes), uuid.UUID(session.Bytes), now, authz.ApproveDeviceEnrollment); err != nil {
		return ApprovalReceipt{}, ErrApprovalUnavailable
	}
	if request.ReaderSelection != "" || request.WithdrawOccurrence != "" {
		var role authz.Role
		if request.Decision != "approved" || (request.ReaderSelection != "" && request.WithdrawOccurrence != "") || tx.QueryRow(ctx, `SELECT a.role FROM users u JOIN access_assignments a ON a.user_id=u.id
 WHERE u.id=$1 AND u.state='active' AND u.removed_at IS NULL`, owner).Scan(&role) != nil || !authz.IsStructuralOwner(role) {
			return ApprovalReceipt{}, ErrApprovalUnavailable
		}
		if request.WithdrawOccurrence != "" {
			return withdrawReader(ctx, tx, request, session)
		}
	}
	if replay, replayErr := endpointdb.New(tx).GetEnrollmentApprovalReplay(ctx, request.IdempotencyDigest); replayErr == nil {
		if !replay.ClaimID.Valid || !replay.OwnerUserID.Valid || replay.ClaimID != claim || replay.OwnerUserID != owner || replay.Decision != request.Decision || !bytes.Equal(replay.RequestFingerprint, request.RequestFingerprint) {
			return ApprovalReceipt{}, ErrApprovalConflict
		}
		return ApprovalReceipt{ReceiptID: uuid.UUID(replay.ReceiptID.Bytes).String(), ClaimID: request.ClaimID, OwnerUserID: request.OwnerUserID, Decision: replay.Decision, DecidedAt: replay.DecidedAt.Time.UTC()}, nil
	} else if !errors.Is(replayErr, pgx.ErrNoRows) {
		return ApprovalReceipt{}, ErrApprovalUnavailable
	}
	locked, err := endpointdb.New(tx).LockProofVerifiedClaimForDecision(ctx, claim)
	if err != nil || !locked.ID.Valid || !locked.ExpiresAt.Valid {
		return ApprovalReceipt{}, ErrApprovalUnavailable
	}
	if !locked.ExpiresAt.Time.After(now) {
		return ApprovalReceipt{}, ErrApprovalUnavailable
	}
	receiptID := pgtype.UUID{Bytes: uuid.New(), Valid: true}
	capability := &approvalCapability{claimID: request.ClaimID, ownerID: request.OwnerUserID, decision: request.Decision, fingerprint: append([]byte(nil), request.RequestFingerprint...)}
	if !capability.consume() {
		return ApprovalReceipt{}, ErrApprovalUnavailable
	}
	var occurrence pgtype.UUID
	if request.ReaderSelection != "" {
		occurrence = pgtype.UUID{Bytes: uuid.New(), Valid: true}
		var use pgtype.UUID
		if request.Agent != nil {
			use = pgtype.UUID{Bytes: request.Agent.AgentGrant.UseID, Valid: true}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_enrollment_approvals(receipt_id,claim_id,owner_user_id,decision,decided_at,idempotency_digest,request_fingerprint,reader_occurrence_id,reader_actor_session_id,reader_agent_use_id) VALUES($1,$2,$3,'approved',$4,$5,$6,$7,$8,$9)`, receiptID, claim, owner, now, request.IdempotencyDigest, request.RequestFingerprint, occurrence, session, use); err != nil {
			return ApprovalReceipt{}, decisionWriteError(err)
		}
	} else if err := endpointdb.New(tx).InsertEnrollmentApproval(ctx, endpointdb.InsertEnrollmentApprovalParams{ReceiptID: receiptID, ClaimID: claim, OwnerUserID: owner, Decision: request.Decision, DecidedAt: pgTime(now), IdempotencyDigest: request.IdempotencyDigest, RequestFingerprint: request.RequestFingerprint}); err != nil {
		return ApprovalReceipt{}, decisionWriteError(err)
	}
	updated, err := endpointdb.New(tx).SetEnrollmentClaimDecision(ctx, endpointdb.SetEnrollmentClaimDecisionParams{ID: claim, Status: request.Decision})
	if err != nil || updated != 1 {
		return ApprovalReceipt{}, ErrApprovalUnavailable
	}
	if occurrence.Valid {
		if err := stageReaderSelection(ctx, tx, request, occurrence, receiptID); err != nil {
			return ApprovalReceipt{}, err
		}
	}
	var entry audit.Entry
	if request.Decision == "approved" {
		entry, err = audit.NewDeviceEnrollmentApproved(request.OwnerUserID, request.ClaimID)
	} else {
		entry, err = audit.NewDeviceEnrollmentRejected(request.OwnerUserID, request.ClaimID)
	}
	if err != nil || appender.Append(ctx, tx, entry) != nil {
		return ApprovalReceipt{}, ErrApprovalUnavailable
	}
	if auth.RecordAgentResource(ctx, tx, request.ClaimID) != nil {
		return ApprovalReceipt{}, ErrApprovalUnavailable
	}
	return ApprovalReceipt{ReceiptID: uuid.UUID(receiptID.Bytes).String(), ClaimID: request.ClaimID, OwnerUserID: request.OwnerUserID, Decision: request.Decision, DecidedAt: now.UTC()}, nil
}

func pgTime(value time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: value.UTC(), Valid: true}
}
