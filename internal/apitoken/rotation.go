package apitoken

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

const rotationOverlap = 24 * time.Hour

// Rotation carries a one-time replacement and the deadline for the old token.
type Rotation struct {
	Minted
	PreviousExpiresAt time.Time
}

// Rotate replaces one active token without changing its issuer, name or scopes.
// The issuer must still pass the live mint gates for those exact scopes. An
// agent credential rotates its issuer's tokens too: the replacement cannot
// expire after that credential, so rotating itself never extends its life.
func (service *Service) Rotate(ctx context.Context, session auth.Session, tokenID string) (Rotation, error) {
	if service == nil || service.pool == nil {
		return Rotation{}, ErrUnavailable
	}
	if session.ReadGrant != nil || session.SelectedGrant != nil {
		return Rotation{}, ErrForbidden
	}
	id, err := canonicalid.Read(tokenID)
	if err != nil {
		return Rotation{}, ErrInvalidInput
	}
	issuer, _, err := auth.OperationIdentity(session)
	if err != nil {
		return Rotation{}, ErrUnauthorized
	}
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return Rotation{}, ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Like revoke and minter lifecycle changes, lock the token before its user.
	var createdBy uuid.UUID
	var name string
	var expiresAt time.Time
	var revoked, applyGated bool
	err = tx.QueryRow(ctx, `SELECT name,created_by_user_id,expires_at,revoked_at IS NOT NULL,apply_mint_gated
		FROM api_tokens WHERE id=$1 FOR UPDATE`, id).Scan(&name, &createdBy, &expiresAt, &revoked, &applyGated)
	if errors.Is(err, pgx.ErrNoRows) {
		return Rotation{}, ErrNotFound
	}
	if err != nil {
		return Rotation{}, ErrUnavailable
	}
	if createdBy != issuer {
		return Rotation{}, ErrForbidden
	}
	terms, err := readTerms(ctx, tx, id, false)
	if errors.Is(err, ErrForbidden) {
		return Rotation{}, ErrNotRotatable
	}
	if err != nil {
		return Rotation{}, ErrUnavailable
	}
	scopes := terms.scopes
	by, err := service.authorizeMint(ctx, tx, session, terms, id)
	if err != nil {
		return Rotation{}, err
	}
	now := by.now
	if revoked || !expiresAt.After(now) || (!applyGated && slices.Contains(scopes, FleetConfigApply)) {
		return Rotation{}, ErrNotRotatable
	}
	// Read in a separate statement after the row lock, so a waiter sees a
	// previous rotation that committed while it waited for the same token.
	var rotated bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM api_token_audit_events WHERE subject_token_id=$1 AND operation='rotate')`, id).Scan(&rotated); err != nil {
		return Rotation{}, ErrUnavailable
	}
	if rotated {
		return Rotation{}, ErrNotRotatable
	}

	var grant *PreauthorizationGrant
	if slices.Contains(scopes, AgentEnrolmentPreauthorizations) {
		var targetGroupID, variant string
		var placement *string
		var maximumLifetimeSeconds int32
		err := tx.QueryRow(ctx, `SELECT target_group_id::text,endpoint_update_variant,placement,maximum_lifetime_seconds FROM api_token_preauthorization_grants WHERE token_id=$1`, id).Scan(&targetGroupID, &variant, &placement, &maximumLifetimeSeconds)
		if errors.Is(err, pgx.ErrNoRows) {
			return Rotation{}, ErrNotRotatable
		}
		if err != nil {
			return Rotation{}, ErrUnavailable
		}
		grant = &PreauthorizationGrant{
			TargetGroupID:          targetGroupID,
			EndpointUpdateVariant:  variant,
			Placement:              placement,
			MaximumLifetimeSeconds: maximumLifetimeSeconds,
		}
	}

	minted, err := service.mintInTx(ctx, tx, by, MintInput{Name: name, Scopes: scopes, Actions: terms.actions, Scope: terms.scope, ExpiresAt: by.notAfter, PreauthorizationGrant: grant})
	if err != nil {
		return Rotation{}, err
	}
	previousExpiresAt := now.Add(rotationOverlap)
	if expiresAt.Before(previousExpiresAt) {
		previousExpiresAt = expiresAt
	}
	if _, err := tx.Exec(ctx, `UPDATE api_tokens SET expires_at=$2 WHERE id=$1`, id, previousExpiresAt); err != nil {
		return Rotation{}, ErrUnavailable
	}
	if err := by.appendAudit(ctx, tx, "rotate", id, terms.evidence()); err != nil {
		return Rotation{}, ErrUnavailable
	}
	if tx.Commit(ctx) != nil {
		return Rotation{}, ErrUnavailable
	}
	return Rotation{Minted: minted, PreviousExpiresAt: previousExpiresAt}, nil
}
