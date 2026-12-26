package policy

import (
	"context"
	"crypto/sha256"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
)

// FleetApplyActivation is the only input to the fleet-as-code publish entry.
// It carries no session: its authority is the apply token already locked and
// revalidated in the caller's transaction, re-checked here with its minter.
type FleetApplyActivation struct {
	TokenID            string
	MinterUserID       string
	IdempotencyDigest  []byte
	RequestFingerprint []byte
	Input              AuthoringInput
	// Selector is nil for a fleet-wide baseline.
	Selector *Selector
}

// PublishForFleetApplyTx is the single narrow entry into the publish half,
// used only by the fleet-configuration apply engine inside its SERIALIZABLE
// transaction. It never commits, so a later apply failure rolls the signed
// revision back with everything else. Browser activation never reaches it:
// Activate and ActivateScoped keep their own fresh-session authority half.
func (service *Service) PublishForFleetApplyTx(ctx context.Context, tx pgx.Tx, activation FleetApplyActivation) (ActivationReceipt, error) {
	if service == nil || service.keys == nil || service.appender == nil || ctx == nil || tx == nil || len(activation.IdempotencyDigest) != sha256.Size || len(activation.RequestFingerprint) != sha256.Size || len(activation.Input.canonical) == 0 {
		return ActivationReceipt{}, ErrPolicyUnavailable
	}
	tokenID, tokenErr := parseCanonicalUUID(activation.TokenID)
	minter, minterErr := parseCanonicalUUID(activation.MinterUserID)
	if tokenErr != nil || minterErr != nil {
		return ActivationReceipt{}, ErrActivationForbidden
	}
	var selector Selector
	if activation.Selector != nil {
		scoped, err := NewScopedActivationRequest(ActivationRequest{}, *activation.Selector)
		if err != nil {
			return ActivationReceipt{}, err
		}
		selector = scoped.selector
	}
	queries := policydb.New(tx)
	instanceID, err := lockFleetApplyAuthority(ctx, tx, queries, tokenID, minter)
	if err != nil {
		return ActivationReceipt{}, err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return ActivationReceipt{}, ErrPolicyUnavailable
	}
	if activation.Selector == nil {
		return service.publishFleetTx(ctx, tx, queries, instanceID, now, minter, tokenID, uuid.Nil, uuid.Nil, activation.IdempotencyDigest, activation.RequestFingerprint, nil, activation.Input)
	}
	return service.publishScopedTx(ctx, tx, queries, instanceID, now, minter, tokenID, activation.IdempotencyDigest, activation.RequestFingerprint, selector, activation.Input)
}

// lockFleetApplyAuthority takes the instance lock first, as the browser half
// does, then re-checks live in this transaction: the token is unrevoked,
// unexpired, apply-scoped, minted through the fresh-capability gate by this
// user; the minter is an active Owner allowed apply with a native credential,
// or under OIDC session authority with an active OIDC identity instead.
func lockFleetApplyAuthority(ctx context.Context, tx pgx.Tx, queries *policydb.Queries, tokenID, minter uuid.UUID) (uuid.UUID, error) {
	instanceRow, err := queries.LockPolicyInstance(ctx)
	if err != nil {
		return uuid.Nil, publishFailure(err)
	}
	instanceID, _, err := policyInstance(instanceRow)
	if err != nil {
		return uuid.Nil, err
	}
	var locked uuid.UUID
	err = tx.QueryRow(ctx, `SELECT token.id FROM api_tokens AS token
		JOIN api_token_scopes AS scope ON scope.token_id=token.id AND scope.scope='fleet-config:apply'
		WHERE token.id=$1 AND token.created_by_user_id=$2 AND token.revoked_at IS NULL AND token.expires_at > clock_timestamp() AND token.apply_mint_gated
		FOR UPDATE OF token`, tokenID, minter).Scan(&locked)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, ErrActivationForbidden
	}
	if err != nil {
		return uuid.Nil, publishFailure(err)
	}
	// Serialise with lifecycle changes before reading the current assignment.
	err = tx.QueryRow(ctx, `SELECT id FROM users WHERE id=$1 AND state='active' AND removed_at IS NULL FOR UPDATE`, minter).Scan(&locked)
	var role string
	if err == nil {
		err = tx.QueryRow(ctx, `SELECT role FROM access_assignments WHERE user_id=$1 FOR UPDATE`, minter).Scan(&role)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, ErrActivationForbidden
	}
	if err != nil {
		return uuid.Nil, publishFailure(err)
	}
	if authz.Role(role) != authz.Owner || !authz.Allows(authz.Role(role), authz.FleetConfigApply) {
		return uuid.Nil, ErrActivationForbidden
	}
	// There is no session or grant check here to require the minter's active
	// OIDC identity, so this entry requires it.
	if _, err := auth.ResolveActiveUserPrincipal(ctx, tx, minter, auth.LockNone); errors.Is(err, auth.ErrSessionUnavailable) {
		return uuid.Nil, ErrActivationForbidden
	} else if err != nil {
		return uuid.Nil, publishFailure(err)
	}
	return instanceID, nil
}
