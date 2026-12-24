package httpapi

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// PostgresOwnerEnrollmentService is the production binding for the strict Owner HTTP
// adapter. Each method establishes a fresh, transaction-scoped capability;
// authenticated session fields are identifiers, never authority by themselves.
type PostgresOwnerEnrollmentService struct {
	pool     *pgxpool.Pool
	appender audit.Appender
}

var _ OwnerEnrollmentService = (*PostgresOwnerEnrollmentService)(nil)

func NewOwnerEnrollmentService(pool *pgxpool.Pool, appender audit.Appender) *PostgresOwnerEnrollmentService {
	return &PostgresOwnerEnrollmentService{pool: pool, appender: appender}
}

func (service *PostgresOwnerEnrollmentService) AuthorizeOwner(ctx context.Context, session auth.Session) error {
	return service.withOwner(ctx, session, func(pgx.Tx) error { return nil })
}

func (service *PostgresOwnerEnrollmentService) Lookup(ctx context.Context, session auth.Session, locator endpoint.LocatorDigest) (endpoint.ClaimProjection, error) {
	var projection endpoint.ClaimProjection
	err := service.withOwner(ctx, session, func(tx pgx.Tx) error {
		var err error
		projection, err = endpoint.LookupProofVerifiedClaim(ctx, tx, locator)
		if err == nil {
			// The claim lock may have waited past Owner expiry or freshness.
			// Recheck with new DB time in this transaction; the entry gate's
			// exact authority locks are still held before projection release.
			userID, err := ownerEnrollmentUUID(session.UserID)
			if err != nil {
				return ErrOwnerEnrollmentForbidden
			}
			sessionID, err := ownerEnrollmentUUID(session.ID)
			if err != nil {
				return ErrOwnerEnrollmentForbidden
			}
			return requireActiveOwner(ctx, tx, userID, sessionID)
		}
		if !errors.Is(err, endpoint.ErrClaimUnavailable) {
			return fmt.Errorf("lookup owner enrollment claim: %w", err)
		}
		var present bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM device_enrollment_claims
			WHERE locator_digest = $1 AND status = 'proof_verified' AND expires_at > clock_timestamp()
		)`, locator).Scan(&present); err != nil {
			return fmt.Errorf("classify owner enrollment lookup failure: %w", err)
		}
		if !present {
			return ErrOwnerEnrollmentNotFound
		}
		return fmt.Errorf("lookup owner enrollment claim: %w", err)
	})
	if err != nil {
		return endpoint.ClaimProjection{}, err
	}
	return projection, nil
}

func (service *PostgresOwnerEnrollmentService) Decide(ctx context.Context, session auth.Session, decision OwnerEnrollmentDecision) (endpoint.ApprovalReceipt, error) {
	var receipt endpoint.ApprovalReceipt
	err := service.withOwner(ctx, session, func(tx pgx.Tx) error {
		// The endpoint intentionally exposes an opaque unavailable result. A
		// savepoint restores pre-decision state before the binding classifies
		// absence, invalid state, or a genuine dependency failure.
		decisionTx, beginErr := tx.Begin(ctx)
		if beginErr != nil {
			return fmt.Errorf("begin owner enrollment decision savepoint: %w", beginErr)
		}
		var err error
		var agent *auth.Session
		if session.AgentGrant != nil {
			agent = &session
		}
		receipt, err = endpoint.ApproveProofVerifiedClaim(ctx, decisionTx, endpoint.ApprovalRequest{
			OwnerUserID:        session.UserID,
			SessionID:          session.ID,
			Agent:              agent,
			ClaimID:            decision.ClaimID,
			IdempotencyDigest:  decision.IdempotencyDigest,
			RequestFingerprint: decision.RequestFingerprint,
			Decision:           decision.Decision,
			ReaderSelection:    decision.ReaderSelection, WithdrawOccurrence: decision.WithdrawOccurrence,
		}, service.appender)
		if err == nil {
			if commitErr := decisionTx.Commit(ctx); commitErr != nil {
				return fmt.Errorf("commit owner enrollment decision savepoint: %w", commitErr)
			}
			return nil
		}
		if rollbackErr := decisionTx.Rollback(ctx); rollbackErr != nil && !errors.Is(rollbackErr, pgx.ErrTxClosed) {
			return errors.Join(fmt.Errorf("decide owner enrollment claim: %w", err), fmt.Errorf("rollback owner enrollment decision savepoint: %w", rollbackErr))
		}
		if errors.Is(err, endpoint.ErrApprovalConflict) {
			return ErrOwnerEnrollmentInvalidState
		}
		if errors.Is(err, endpoint.ErrApprovalUnavailable) {
			return classifyOwnerEnrollmentDecisionFailure(ctx, tx, decision.ClaimID, err)
		}
		return fmt.Errorf("decide owner enrollment claim: %w", err)
	})
	if err != nil {
		return endpoint.ApprovalReceipt{}, err
	}
	return receipt, nil
}

func classifyOwnerEnrollmentDecisionFailure(ctx context.Context, tx pgx.Tx, claimID string, decisionErr error) error {
	claim, err := ownerEnrollmentUUID(claimID)
	if err != nil {
		return ErrOwnerEnrollmentInvalidState
	}
	var status string
	var unexpired bool
	err = tx.QueryRow(ctx, `SELECT status, expires_at > clock_timestamp() FROM device_enrollment_claims WHERE id = $1`, claim).Scan(&status, &unexpired)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrOwnerEnrollmentNotFound
	}
	if err != nil {
		return errors.Join(fmt.Errorf("approve owner enrollment claim: %w", decisionErr), fmt.Errorf("classify owner enrollment decision failure: %w", err))
	}
	if status != "proof_verified" || !unexpired {
		return ErrOwnerEnrollmentInvalidState
	}
	return fmt.Errorf("approve owner enrollment claim: %w", decisionErr)
}

func (service *PostgresOwnerEnrollmentService) withOwner(ctx context.Context, session auth.Session, operation func(pgx.Tx) error) error {
	if service == nil || service.pool == nil || operation == nil {
		return errors.New("owner enrollment service is unavailable")
	}
	if session.AgentGrant != nil {
		// An admitted grant issued by an Owner: the exact use, its issuer's
		// active Owner role and the capability are rechecked in the decision
		// transaction, and the token and issuer stay share-locked to commit.
		return store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			if err := auth.RequireAgentGrant(ctx, tx, session, authz.ApproveDeviceEnrollment, true); errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrOwnerEnrollmentForbidden
			} else if err != nil {
				return fmt.Errorf("resolve owner enrollment agent grant: %w", err)
			}
			return operation(tx)
		})
	}
	if session.Scope != authz.GeneralSession {
		return ErrOwnerEnrollmentForbidden
	}
	userID, err := ownerEnrollmentUUID(session.UserID)
	if err != nil {
		return ErrOwnerEnrollmentForbidden
	}
	sessionID, err := ownerEnrollmentUUID(session.ID)
	if err != nil {
		return ErrOwnerEnrollmentForbidden
	}
	return store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := requireActiveOwner(ctx, tx, userID, sessionID); err != nil {
			return err
		}
		return operation(tx)
	})
}

func requireActiveOwner(ctx context.Context, tx pgx.Tx, userID, sessionID pgtype.UUID) error {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return fmt.Errorf("read owner database time: %w", err)
	}
	err = auth.RequireRoutineSessionCapability(ctx, tx, uuid.UUID(userID.Bytes), uuid.UUID(sessionID.Bytes), now, authz.ApproveDeviceEnrollment)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrOwnerEnrollmentForbidden
	}
	if err != nil {
		return fmt.Errorf("resolve owner enrollment capability: %w", err)
	}
	return nil
}

func ownerEnrollmentUUID(value string) (pgtype.UUID, error) {
	parsed, err := canonicalid.Read(value)
	if err != nil {
		return pgtype.UUID{}, errors.New("owner enrollment identity is invalid")
	}
	return pgtype.UUID{Bytes: parsed, Valid: true}, nil
}
