package enrolmentlife

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
)

// RenewIdentity requests the only supported protocol change: an OTA SCEP
// identity to an attested ACME one. The fingerprint is the read-side revision.
func (s *Service) RenewIdentity(ctx context.Context, r IssueRequest, id uuid.UUID) (uuid.UUID, error) {
	const operation = "POST /api/v1/mdm/enrolment-identity-renewals"
	if s == nil || s.config.Pool == nil || s.config.Audit == nil {
		return uuid.Nil, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// The actor and credential namespace the idempotency key. The attempt
	// stores the command, enrolment and predecessor needed for exact replay.
	commandID := uuid.NewHash(sha256.New(), r.OwnerUserID, r.IdempotencyDigest[:], 8)
	err := pgx.BeginFunc(ctx, s.config.Pool, func(tx pgx.Tx) error {
		if _, err := requireLifecycleAuthority(ctx, tx, r, operation); err != nil {
			return err
		}
		if err := lockKey(ctx, tx, "brewmdm.ota-renewal/v1:", r.IdempotencyDigest); err != nil {
			return err
		}
		replay, err := enrol.ReplayACMEReplacement(ctx, tx, id, commandID, r.RequestFingerprint)
		if err != nil {
			return err
		}
		if !replay {
			channel, err := retirementTarget(ctx, tx, id)
			if err != nil {
				return err
			}
			if err := mdmboundary.LockEnrolmentChange(ctx, tx, channel); err != nil {
				return err
			}
			if _, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{id}}); err != nil {
				return err
			}
			current, err := retirementTarget(ctx, tx, id)
			if err != nil {
				return err
			}
			if current != channel {
				return ErrConflict
			}
			if err := enrol.QueueACMEReplacement(ctx, tx, id, commandID, r.RequestFingerprint); err != nil {
				return err
			}
			var credential, use uuid.UUID
			if actor, ok := auth.AdmittedAgent(ctx); ok {
				credential, use = actor.AgentGrant.TokenID, actor.AgentGrant.UseID
			}
			entry := audit.NewMDMIdentityReplacementRequested(r.OwnerUserID, r.SessionID, credential, use, id, commandID)
			if err := s.config.Audit.Append(ctx, tx, entry); err != nil {
				return err
			}
		}
		_, err = requireLifecycleAuthority(ctx, tx, r, operation)
		return err
	})
	switch {
	case err == nil:
		return commandID, nil
	case errors.Is(err, ErrConflict), errors.Is(err, enrol.ErrReplacementRefused):
		return uuid.Nil, ErrConflict
	case errors.Is(err, ErrForbidden):
		return uuid.Nil, ErrForbidden
	default:
		return uuid.Nil, ErrUnavailable
	}
}
