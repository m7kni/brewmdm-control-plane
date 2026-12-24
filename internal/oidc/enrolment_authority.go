package oidc

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"strconv"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

// CheckEnrolmentEntitlementTx applies the shared directory policy to an OIDC
// identity that the caller has already verified and locked, along with its
// user. It neither checks whether the portal is open nor creates a session.
// An empty refusal admits the identity.
func CheckEnrolmentEntitlementTx(ctx context.Context, tx pgx.Tx, identityID uuid.UUID, groups []string) (audit.UserEnrolmentRefusal, error) {
	var inactiveInDirectory, member bool
	if err := tx.QueryRow(ctx, `SELECT
    EXISTS (SELECT 1 FROM scim_identities AS directory WHERE directory.oidc_identity_id = $1 AND NOT directory.active),
    EXISTS (SELECT 1 FROM scim_identities AS directory
JOIN scim_group_memberships AS membership ON membership.scim_identity_id = directory.id AND membership.connection_id = directory.connection_id
WHERE directory.oidc_identity_id = $1 AND directory.active AND membership.external_group_id = ANY($2::text[]))`, identityID, groups).Scan(&inactiveInDirectory, &member); err != nil {
		return "", ErrUnavailable
	}
	if inactiveInDirectory {
		return audit.UserEnrolmentUserInactive, nil
	}
	if len(groups) > 0 && !member {
		return audit.UserEnrolmentGroupNotAllowed, nil
	}
	return "", nil
}

// enrolmentAuthorityDigest binds the page session to the locally verified
// identity and the exact connection and startup trust that verified it. The
// digest carries no token or portable credential and is never sent to clients.
func enrolmentAuthorityDigest(binding *StartupBinding, connection Connection, userID, identityID uuid.UUID, subject string) [sha256.Size]byte {
	digest := sha256.New()
	writeFrames(digest, "brewmdm.oidc-enrolment-authority/v1", binding.connectionID.String(), string(binding.trustDigest[:]),
		strconv.FormatInt(connection.ConfigRevision, 10), string(connection.ConfigDigest[:]), connection.Issuer, subject, userID.String(), identityID.String())
	var result [sha256.Size]byte
	copy(result[:], digest.Sum(nil))
	return result
}

// LockEnrolmentIdentityTx revalidates the exact startup trust and verified
// identity of a portal sign-in in the caller's deciding transaction. It makes
// no provider calls and never falls back to another connection or identity.
func (factory *StartupBoundAuthenticationFactory) LockEnrolmentIdentityTx(ctx context.Context, tx pgx.Tx, identity EnrolmentIdentity) (bool, error) {
	if factory == nil || factory.binding == nil || tx == nil || identity.UserID == uuid.Nil || identity.IdentityID == uuid.Nil || identity.AuthorityDigest == ([sha256.Size]byte{}) {
		return false, ErrUnavailable
	}
	binding := factory.binding
	persisted, err := readActiveBinding(ctx, tx, true)
	if err != nil {
		return false, ErrUnavailable
	}
	if persisted == nil || persisted.id != binding.connectionID || subtle.ConstantTimeCompare(persisted.trustDigest, binding.trustDigest[:]) != 1 {
		return false, nil
	}
	// Binding writers hold the connection lock before touching the selector.
	selector, err := readEmergencySelector(ctx, tx, false)
	if err != nil {
		return false, ErrUnavailable
	}
	if !binding.trust.boundTo(persisted, selector) {
		return false, nil
	}
	var subject string
	err = tx.QueryRow(ctx, `SELECT subject FROM oidc_identities
WHERE id = $1 AND user_id = $2 AND connection_id = $3 AND issuer = $4 AND state = 'active'
FOR SHARE`, identity.IdentityID, identity.UserID, binding.connectionID, persisted.connection.Issuer).Scan(&subject)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, ErrUnavailable
	}
	if subject == "" || subject == selector.subject {
		return false, nil
	}
	var active bool
	err = tx.QueryRow(ctx, `SELECT state = 'active' FROM users WHERE id = $1 FOR SHARE`, identity.UserID).Scan(&active)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !active {
		return false, nil
	}
	if err != nil {
		return false, ErrUnavailable
	}
	expected := enrolmentAuthorityDigest(binding, persisted.connection, identity.UserID, identity.IdentityID, subject)
	return subtle.ConstantTimeCompare(identity.AuthorityDigest[:], expected[:]) == 1, nil
}
