package oidc

import (
	"context"
	"encoding/json"
	strictjson "encoding/json/v2"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Only a fresh schema carries a fresh row. This binding consumes that
// eligibility even if the operator has not configured an address yet. The
// address itself is not stored and never changes the OIDC trust digest.
func bindFirstOwnerInstall(ctx context.Context, tx pgx.Tx, connection uuid.UUID) (bool, error) {
	result, err := tx.Exec(ctx, `UPDATE oidc_first_owner_install
SET state = 'pending', connection_id = $1
WHERE singleton AND state = 'fresh'`, connection)
	if err != nil {
		return false, ErrStartupBindingUnavailable
	}
	return result.RowsAffected() == 1, nil
}

// closeFirstOwnerInstall ends eligibility when the initial namespace changes
// or a binding is installed by offline apply rather than first startup.
// Lifecycle assignment and grant consumption also settle the same row.
func closeFirstOwnerInstall(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `UPDATE oidc_first_owner_install SET state = 'closed'
WHERE singleton AND state IN ('fresh', 'pending')`); err != nil {
		return ErrStartupBindingUnavailable
	}
	return nil
}

// matchesFirstOwnerEmail is not an identity lookup or mailbox verification.
// It admits only one exact top-level email from an already verified ID token.
// In this one ceremony the provider's email_verified claim is irrelevant.
func matchesFirstOwnerEmail(payload []byte, want string) bool {
	if want == "" {
		return false
	}
	var members map[string]json.RawMessage
	if strictjson.Unmarshal(payload, &members) != nil {
		return false
	}
	for name := range members {
		if name != "email" && strings.EqualFold(name, "email") {
			return false
		}
	}
	var address string
	return strictjson.Unmarshal(members["email"], &address) == nil && config.ValidInitialOwnerEmail(address) && sameSecretString(address, want)
}

// completeFirstOwner can only run on an ordinary sign-in callback after the
// normal token verifier and emergency dispatch. A non-grant goes to the
// existing subject-based login path without changing its policy.
func (service *Service) completeFirstOwner(ctx context.Context, claimed claimedAuthorization, verified verifiedIdentity) (GeneralSession, bool, error) {
	binding := service.startupBinding
	if binding == nil || !matchesFirstOwnerEmail(verified.payload, binding.trust.initialOwnerEmail()) {
		return GeneralSession{}, false, nil
	}
	contact := service.prepareContact(ctx, verified, true)
	var session GeneralSession
	granted := false
	err := storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		// Same Owner-first lock order as emergency/bootstrap, binding apply and
		// Access lifecycle. Connection precedes any identity, user or session.
		if err := auth.AcquireOwnerInvariantLock(ctx, tx); err != nil {
			return unavailable(obs.CauseIdentityLookupFailed)
		}
		current, err := lockCurrentConnectionConfig(ctx, tx, claimed.connectionID)
		if err != nil || !sameConnectionConfig(current, claimed.connection) || current.Issuer != verified.identity.Issuer {
			return unavailable(obs.CauseConnectionConfigDrift)
		}
		if err := service.requireCurrentStartupBinding(ctx, tx, claimed.connectionID); err != nil {
			return err
		}
		if err := refuseReservedSubjectTx(ctx, tx, claimed.connectionID, verified.identity); err != nil {
			return err
		}
		// An existing subject keeps its own account and role, including a
		// disabled identity. JIT is neither a prerequisite nor turned on.
		result, err := tx.Exec(ctx, `UPDATE oidc_first_owner_install SET state = 'granted'
WHERE singleton AND state = 'pending' AND connection_id = $1
  AND NOT EXISTS (SELECT 1 FROM oidc_identities WHERE connection_id = $1 AND subject = $2)
  AND NOT EXISTS (SELECT 1 FROM access_assignments WHERE role = 'owner' AND role_source IS DISTINCT FROM 'emergency')
  AND EXISTS (SELECT 1 FROM oidc_admission_policy WHERE singleton AND NOT jit_enabled)`, claimed.connectionID, verified.identity.Subject)
		if err != nil {
			return unavailable(obs.CauseIdentityLookupFailed)
		}
		if result.RowsAffected() == 0 {
			return nil
		}
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return unavailable(obs.CauseDatabaseClockUnreadable)
		}
		if !strictlyBeforeTokenExpiry(now, verified.expiresAt) {
			return unavailable(obs.CauseIDTokenExpiredAtMint)
		}
		identity := lockedOIDCIdentity{hasRole: true}
		if err := tx.QueryRow(ctx, `WITH person AS (INSERT INTO users (state) VALUES ('active') RETURNING id)
INSERT INTO access_assignments (user_id,role,role_source,limited) SELECT id,'owner','local',false FROM person RETURNING user_id`).Scan(&identity.userID); err != nil {
			return unavailable(obs.CauseUserProvisioningFailed)
		}
		if err := tx.QueryRow(ctx, `INSERT INTO oidc_identities (connection_id, issuer, subject, user_id)
VALUES ($1, $2, $3, $4) RETURNING id`, claimed.connectionID, verified.identity.Issuer, verified.identity.Subject, identity.userID).Scan(&identity.identityID); err != nil {
			return unavailable(obs.CauseIdentityProvisioningFailed)
		}
		session, err = service.sessionMinter.MintGeneralSession(ctx, tx, identity.userID, identity.identityID)
		if err != nil || session.ID == uuid.Nil || session.UserID != identity.userID || len(session.SessionToken) == 0 || len(session.CSRFToken) == 0 {
			return unavailable(obs.CauseSessionMintFailed)
		}
		if err := startWithoutElevation(ctx, tx, session, now); err != nil {
			return err
		}
		service.projectDisplay(ctx, tx, claimed.connectionID, identity, verified)
		service.projectContact(ctx, tx, identity, contact)
		for _, build := range []func(string) (audit.Entry, error){audit.NewUserAuthenticated, audit.NewOIDCFirstOwnerGranted} {
			entry, err := build(identity.userID.String())
			if err != nil {
				return unavailable(obs.CauseAuditEntryInvalid)
			}
			if err := service.auditor.Append(ctx, tx, entry); err != nil {
				return unavailable(obs.CauseAuditAppendFailed)
			}
		}
		granted = true
		return nil
	})
	if err != nil {
		clear(session.SessionToken)
		clear(session.CSRFToken)
		return GeneralSession{}, false, err
	}
	return session, granted, nil
}
