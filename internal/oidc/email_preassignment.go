package oidc

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/emailaddress"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// pendingEmailClaim contains only the canonical address from the already
// verified ID token. Neither provider profile data nor an asserted SCIM
// username can construct this claim.
type pendingEmailClaim struct {
	cipher    *brewcrypto.TxCipherFactory
	canonical string
}

func (service *Service) pendingEmailClaim(verified verifiedIdentity) *pendingEmailClaim {
	claims := verified.contact
	if service.startupBinding == nil || service.contactCipher == nil || claims == nil || claims.Email == nil || claims.EmailVerified == nil || !*claims.EmailVerified {
		return nil
	}
	canonical, err := emailaddress.Canonical(*claims.Email)
	if err != nil {
		return nil
	}
	return &pendingEmailClaim{cipher: service.contactCipher, canonical: canonical}
}

// consume runs only on an ordinary browser sign-in for an unknown subject,
// with the active connection row locked and its issuer and configuration
// checked. Both the insertion and the deletion roll back if login fails.
func (claim *pendingEmailClaim) consume(ctx context.Context, tx pgx.Tx, connectionID uuid.UUID, identity Identity) (lockedOIDCIdentity, bool, error) {
	if claim == nil {
		return lockedOIDCIdentity{}, false, nil
	}
	canonical := []byte(claim.canonical)
	defer clear(canonical)
	index, err := claim.cipher.EmailAssignmentIndexInTx(ctx, tx, canonical)
	if err != nil {
		return lockedOIDCIdentity{}, false, unavailable(obs.CauseIdentityLookupFailed)
	}
	var result lockedOIDCIdentity
	var eligible bool
	var roles []string
	var local bool
	// The user row, not the pending row, is locked first. Disable, remove and
	// role changes take the user before touching its pending assignment.
	err = tx.QueryRow(ctx, `
SELECT u.id, u.state='active' AND u.removed_at IS NULL
FROM oidc_email_preassignments p JOIN users u ON u.id=p.user_id
WHERE p.connection_id=$1 AND p.issuer=$2 AND p.email_blind_index=$3
FOR UPDATE OF u`, connectionID, identity.Issuer, index[:]).Scan(&result.userID, &eligible)
	if errors.Is(err, pgx.ErrNoRows) {
		return lockedOIDCIdentity{}, false, nil
	}
	if err != nil {
		return lockedOIDCIdentity{}, false, unavailable(obs.CauseIdentityLookupFailed)
	}
	if err := tx.QueryRow(ctx, `SELECT array_agg(role),coalesce(bool_and(role_source IS NOT DISTINCT FROM 'local'),false) FROM access_assignments WHERE user_id=$1`, result.userID).Scan(&roles, &local); err != nil {
		return lockedOIDCIdentity{}, false, unavailable(obs.CauseUserInactive)
	}
	if !eligible || !local || len(roles) == 0 {
		return lockedOIDCIdentity{}, false, unavailable(obs.CauseUserInactive)
	}
	for _, name := range roles {
		role := authz.Role(name)
		if role == authz.Owner || (!authz.ValidRole(role) && role != authz.Custom) {
			return lockedOIDCIdentity{}, false, unavailable(obs.CauseUserInactive)
		}
	}
	var seen bool
	if err := tx.QueryRow(ctx, `
SELECT EXISTS (SELECT 1 FROM oidc_identities WHERE (connection_id=$1 AND subject=$2) OR user_id=$3)
    OR EXISTS (SELECT 1 FROM user_email_identities WHERE blind_index_version=1 AND blind_index=$4 AND state IN ('active','verified'))`, connectionID, identity.Subject, result.userID, index[:]).Scan(&seen); err != nil {
		return lockedOIDCIdentity{}, false, unavailable(obs.CauseIdentityLookupFailed)
	}
	if seen {
		return lockedOIDCIdentity{}, false, unavailable(obs.CauseUserInactive)
	}
	if err := tx.QueryRow(ctx, `INSERT INTO oidc_identities (connection_id, issuer, subject, user_id) VALUES ($1,$2,$3,$4) RETURNING id`, connectionID, identity.Issuer, identity.Subject, result.userID).Scan(&result.identityID); err != nil {
		return lockedOIDCIdentity{}, false, unavailable(obs.CauseIdentityProvisioningFailed)
	}
	deleted, err := tx.Exec(ctx, `DELETE FROM oidc_email_preassignments WHERE user_id=$1 AND connection_id=$2 AND issuer=$3 AND email_blind_index=$4`, result.userID, connectionID, identity.Issuer, index[:])
	if err != nil || deleted.RowsAffected() != 1 {
		return lockedOIDCIdentity{}, false, unavailable(obs.CauseIdentityLookupFailed)
	}
	result.hasRole = true
	result.boundEmail = true
	return result, true, nil
}
