package oidc

import (
	"bytes"
	"context"
	"encoding/json"
	strictjson "encoding/json/v2"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// The configured emergency Owner (#1666). Only a fully verified ID token for
// the reserved (connection, subject) can create, sign in or elevate the
// protected Owner. Its dedicated top-level claim must be JSON boolean true,
// the bound exact string, or a list with just that string. A verified
// assertion of the reserved subject whose claim is missing or false
// advances the emergency generation and revokes every session and
// grant derived from the emergency assignment before it is refused. An
// attempt records the generation it started under, so a callback begun
// before any such change can neither grant nor revoke anything.
//
// Lock order, shared with the deployment apply: the owner-invariant advisory
// lock, the protected Owner's minted API tokens, the connection row, the
// selector row, then identity and user rows. For step-up, the attempt
// and initiating session are locked after those rows, in that order.

type entitlementVerdict uint8

const (
	entitlementAmbiguous entitlementVerdict = iota
	entitlementGranted
	entitlementAbsent
)

// evaluateEmergencyEntitlement reads top-level members as a stream so a
// duplicate or case alias cannot be silently resolved. Missing and false
// are verified negatives. All other non-matches are ambiguous.
func evaluateEmergencyEntitlement(payload []byte, claim string, exactValue *string) entitlementVerdict {
	if len(payload) == 0 || claim == "" {
		return entitlementAmbiguous
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	if start, err := decoder.Token(); err != nil || start != json.Delim('{') {
		return entitlementAmbiguous
	}
	found := 0
	aliased := false
	var value json.RawMessage
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return entitlementAmbiguous
		}
		name, ok := key.(string)
		if !ok {
			return entitlementAmbiguous
		}
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return entitlementAmbiguous
		}
		switch {
		case name == claim:
			found++
			value = raw
		case strings.EqualFold(name, claim):
			aliased = true
		}
	}
	if end, err := decoder.Token(); err != nil || end != json.Delim('}') {
		return entitlementAmbiguous
	}
	if _, err := decoder.Token(); err != io.EOF || found > 1 || aliased {
		return entitlementAmbiguous
	}
	if found == 0 {
		return entitlementAbsent
	}
	value = bytes.TrimSpace(value)
	switch string(value) {
	case "true":
		return entitlementGranted
	case "false":
		return entitlementAbsent
	}
	if exactValue != nil && matchesExactEntitlement(value, *exactValue) {
		return entitlementGranted
	}
	return entitlementAmbiguous
}

func matchesExactEntitlement(value json.RawMessage, exact string) bool {
	if len(value) == 0 {
		return false
	}
	// A strict decoder rejects broken Unicode rather than replacing it with
	// another character that could match the configured string.
	switch value[0] {
	case '"':
		var text string
		return strictjson.Unmarshal(value, &text) == nil && text == exact
	case '[':
		var items []*string
		return strictjson.Unmarshal(value, &items) == nil && len(items) == 1 && items[0] != nil && *items[0] == exact
	default:
		return false
	}
}

// reservedSubject is an unlocked locator: the final transaction rechecks it
// under the selector row lock.
func (service *Service) reservedSubject(ctx context.Context, connectionID uuid.UUID, identity Identity) (bool, error) {
	var reserved bool
	if err := service.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM oidc_emergency_selectors WHERE connection_id = $1 AND subject = $2)`, connectionID, identity.Subject).Scan(&reserved); err != nil {
		return false, unavailable(obs.CauseIdentityLookupFailed)
	}
	return reserved, nil
}

// refuseReservedSubjectTx is the ordinary path's guard, taken after the
// connection lock: an ordinary sign-in or step-up never resolves the reserved
// subject, whatever composition is serving.
func refuseReservedSubjectTx(ctx context.Context, tx pgx.Tx, connectionID uuid.UUID, identity Identity) error {
	var reserved bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM oidc_emergency_selectors WHERE connection_id = $1 AND subject = $2)`, connectionID, identity.Subject).Scan(&reserved); err != nil {
		return unavailable(obs.CauseIdentityLookupFailed)
	}
	if reserved {
		return confirmedLoginRefusal{unavailable(obs.CauseEmergencyCompositionAbsent)}
	}
	return nil
}

// requireCurrentStartupBinding is the stale-binding refusal: a startup-bound
// service acts only while the active row is still the binding it started
// with. Callers hold the connection row lock.
func (service *Service) requireCurrentStartupBinding(ctx context.Context, tx pgx.Tx, connectionID uuid.UUID) error {
	if service.startupBinding == nil {
		return nil
	}
	if connectionID != service.startupBinding.connectionID {
		return unavailable(obs.CauseStartupBindingStale)
	}
	current, err := startupBindingCurrent(ctx, tx, service.startupBinding, false)
	if err != nil || !current {
		return unavailable(obs.CauseStartupBindingStale)
	}
	return nil
}

// emergencyRefusal is committed with its revocation and audit, then
// returned to the caller as the refused authentication.
type emergencyRefusal struct{ cause obs.AuthenticationCause }

// completeEmergency finishes a sign-in (stepUpSession nil) or an
// identity-provider step-up of stepUpSession for the reserved subject.
func (service *Service) completeEmergency(ctx context.Context, claimed claimedAuthorization, verified verifiedIdentity, display *preparedOIDCDisplay, stepUpSession uuid.UUID) (GeneralSession, error) {
	if service.startupBinding == nil {
		return GeneralSession{}, unavailable(obs.CauseEmergencyCompositionAbsent)
	}
	var session GeneralSession
	var refusal *emergencyRefusal
	contact := service.prepareContact(ctx, verified, stepUpSession == uuid.Nil)
	err := storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		refusal = nil
		if err := auth.AcquireOwnerInvariantLock(ctx, tx); err != nil {
			return unavailable(obs.CauseIdentityLookupFailed)
		}
		locator, err := readEmergencySelector(ctx, tx, false)
		if err != nil || locator == nil {
			return unavailable(obs.CauseIdentityLookupFailed)
		}
		if locator.protectedUserID != nil {
			if err := apitoken.LockMintedTokensInTx(ctx, tx, *locator.protectedUserID); err != nil {
				return unavailable(obs.CauseIdentityLookupFailed)
			}
		}
		current, err := lockCurrentConnectionConfig(ctx, tx, claimed.connectionID)
		if err != nil || !sameConnectionConfig(current, claimed.connection) || current.Issuer != verified.identity.Issuer {
			return unavailable(obs.CauseConnectionConfigDrift)
		}
		if err := service.requireCurrentStartupBinding(ctx, tx, claimed.connectionID); err != nil {
			return err
		}
		selector, err := readEmergencySelector(ctx, tx, true)
		if err != nil || selector == nil || selector.connectionID != claimed.connectionID || selector.subject != verified.identity.Subject ||
			!sameOptionalUUID(selector.protectedUserID, locator.protectedUserID) {
			return unavailable(obs.CauseIdentityLookupFailed)
		}
		trust := service.startupBinding.trust
		if !trust.matchesEmergencySelector(claimed.connectionID, selector) {
			return unavailable(obs.CauseStartupBindingStale)
		}
		var identity lockedOIDCIdentity
		var now time.Time
		if stepUpSession == uuid.Nil {
			now, err = storepkg.DatabaseNow(ctx, tx)
			if err != nil {
				return unavailable(obs.CauseDatabaseClockUnreadable)
			}
		} else {
			identity, _, err = service.lockOrCreateProtectedOwner(ctx, tx, claimed.connectionID, verified.identity, selector, nil, time.Time{}, false)
			if err != nil {
				return err
			}
			now, err = lockStepUpCompletion(ctx, tx, claimed, identity, stepUpSession)
			if err != nil {
				return err
			}
		}
		if !strictlyBeforeTokenExpiry(now, verified.expiresAt) {
			return unavailable(obs.CauseIDTokenExpiredAtMint)
		}
		if stepUpSession != uuid.Nil {
			// The same future bound the ordinary step-up applies.
			leeway, err := stepUpAuthTimeLeeway()
			if err != nil || verified.authTime.IsZero() || verified.authTime.After(now.Add(leeway)) {
				return unavailable(obs.CauseStepUpAuthTimeStale)
			}
		}
		protected := ""
		if selector.protectedUserID != nil {
			protected = selector.protectedUserID.String()
		}
		if claimed.emergencyGeneration == nil || *claimed.emergencyGeneration != selector.generation {
			// A callback that began before the emergency authority last changed
			// is obsolete: it neither grants nor revokes.
			if err := appendEmergencyDenial(ctx, tx, service.auditor, protected, selector.generation, audit.OIDCEmergencyStaleGeneration); err != nil {
				return err
			}
			refusal = &emergencyRefusal{cause: obs.CauseEmergencyGenerationStale}
			return nil
		}
		if stepUpSession != uuid.Nil {
			if err := setStepUpOutcome(ctx, tx, claimed.attemptID, "completed"); err != nil {
				return err
			}
		}
		switch evaluateEmergencyEntitlement(verified.payload, selector.claim, trust.emergencyClaimValue) {
		case entitlementAbsent:
			generation, err := advanceEmergencyGeneration(ctx, tx, now)
			if err != nil {
				return err
			}
			if err := revokeEmergencyAuthority(ctx, tx, selector.protectedUserID, now); err != nil {
				return err
			}
			if err := appendEmergencyDenial(ctx, tx, service.auditor, protected, generation, audit.OIDCEmergencyEntitlementMissing); err != nil {
				return err
			}
			refusal = &emergencyRefusal{cause: obs.CauseEmergencyEntitlementMissing}
			return nil
		case entitlementGranted:
		default:
			if err := appendEmergencyDenial(ctx, tx, service.auditor, protected, selector.generation, audit.OIDCEmergencyEntitlementAmbiguous); err != nil {
				return err
			}
			refusal = &emergencyRefusal{cause: obs.CauseEmergencyEntitlementAmbiguous}
			return nil
		}
		var bootstrapped bool
		if stepUpSession != uuid.Nil {
			if err := recordStepUpProof(ctx, tx, claimed, identity, stepUpSession, now); err != nil {
				return err
			}
		} else {
			identity, bootstrapped, err = service.lockOrCreateProtectedOwner(ctx, tx, claimed.connectionID, verified.identity, selector, display, now, true)
			if err != nil {
				return err
			}
			session, err = service.sessionMinter.MintGeneralSession(ctx, tx, identity.userID, identity.identityID)
			if err != nil || session.ID == uuid.Nil || session.UserID != identity.userID || len(session.SessionToken) == 0 || len(session.CSRFToken) == 0 {
				return unavailable(obs.CauseSessionMintFailed)
			}
			if err := startWithoutElevation(ctx, tx, session, now); err != nil {
				return err
			}
			service.projectDisplay(ctx, tx, claimed.connectionID, identity, verified)
			storeOptionalDisplay(ctx, tx, display, identity)
			service.projectContact(ctx, tx, identity, contact)
		}
		entries := make([]func() (audit.Entry, error), 0, 3)
		entries = append(entries, func() (audit.Entry, error) { return audit.NewUserAuthenticated(identity.userID.String()) })
		if bootstrapped {
			entries = append(entries, func() (audit.Entry, error) {
				return audit.NewOIDCEmergencyUse(audit.OIDCEmergencyBootstrapped, identity.userID.String(), selector.generation)
			})
		}
		use := audit.OIDCEmergencySignedIn
		if stepUpSession != uuid.Nil {
			use = audit.OIDCEmergencyElevated
		}
		entries = append(entries, func() (audit.Entry, error) {
			return audit.NewOIDCEmergencyUse(use, identity.userID.String(), selector.generation)
		})
		for _, build := range entries {
			entry, err := build()
			if err != nil {
				return unavailable(obs.CauseAuditEntryInvalid)
			}
			if err := service.auditor.Append(ctx, tx, entry); err != nil {
				return unavailable(obs.CauseAuditAppendFailed)
			}
		}
		return nil
	})
	if err != nil {
		clear(session.SessionToken)
		clear(session.CSRFToken)
		return GeneralSession{}, err
	}
	if refusal != nil {
		clear(session.SessionToken)
		clear(session.CSRFToken)
		return GeneralSession{}, unavailable(refusal.cause)
	}
	return session, nil
}

// lockOrCreateProtectedOwner resolves the protected Owner under the selector
// lock. The first qualifying sign-in creates exactly one active Owner and its
// identity; every later one reuses them and requires both still to be the
// intact protected binding. A step-up never creates.
func (service *Service) lockOrCreateProtectedOwner(ctx context.Context, tx pgx.Tx, connectionID uuid.UUID, identity Identity, selector *persistedSelector, display *preparedOIDCDisplay, now time.Time, create bool) (lockedOIDCIdentity, bool, error) {
	if selector.protectedUserID == nil {
		if !create {
			return lockedOIDCIdentity{}, false, unavailable(obs.CauseStepUpIdentityMismatch)
		}
		// The reserved subject is never provisioned by any other writer; an
		// existing row means the reservation was bypassed, so refuse.
		var collision bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM oidc_identities WHERE connection_id = $1 AND subject = $2)`, connectionID, identity.Subject).Scan(&collision); err != nil {
			return lockedOIDCIdentity{}, false, unavailable(obs.CauseIdentityLookupFailed)
		}
		if collision {
			return lockedOIDCIdentity{}, false, unavailable(obs.CauseEmergencyBindingConflict)
		}
		created := lockedOIDCIdentity{userID: uuid.New(), identityID: uuid.New(), hasRole: true}
		if display != nil && display.candidate.jit {
			created.userID, created.identityID = display.candidate.ids.userID, display.candidate.ids.identityID
		}
		if err := withEmergencyWriter(ctx, tx, func() error {
			if _, err := tx.Exec(ctx, `WITH person AS (INSERT INTO users (id,state) VALUES ($1,'active') RETURNING id)
INSERT INTO access_assignments (user_id,role,role_source,limited) SELECT id,'owner','emergency',false FROM person`, created.userID); err != nil {
				return unavailable(obs.CauseUserProvisioningFailed)
			}
			if _, err := tx.Exec(ctx, `INSERT INTO oidc_identities (id, connection_id, issuer, subject, user_id) VALUES ($1, $2, $3, $4, $5)`,
				created.identityID, connectionID, identity.Issuer, identity.Subject, created.userID); err != nil {
				return unavailable(obs.CauseIdentityProvisioningFailed)
			}
			result, err := tx.Exec(ctx, `UPDATE oidc_emergency_selectors SET protected_user_id = $1, protected_identity_id = $2, updated_at = $3 WHERE singleton AND protected_user_id IS NULL`,
				created.userID, created.identityID, now)
			if err != nil || result.RowsAffected() != 1 {
				return unavailable(obs.CauseEmergencyBindingConflict)
			}
			return nil
		}); err != nil {
			return lockedOIDCIdentity{}, false, err
		}
		return created, true, nil
	}
	var identityID, userID uuid.UUID
	if err := tx.QueryRow(ctx, `
SELECT id, user_id FROM oidc_identities
WHERE id = $1 AND user_id = $2 AND connection_id = $3 AND issuer = $4 AND subject = $5 AND state = 'active'
FOR UPDATE`, *selector.protectedIdentityID, *selector.protectedUserID, connectionID, identity.Issuer, identity.Subject).Scan(&identityID, &userID); err != nil {
		return lockedOIDCIdentity{}, false, unavailable(obs.CauseEmergencyBindingConflict)
	}
	var locked uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT u.id FROM users u JOIN access_assignments a ON a.user_id=u.id
WHERE u.id=$1 AND u.state='active' AND u.removed_at IS NULL AND a.role='owner' AND a.role_source='emergency' AND NOT a.limited FOR UPDATE OF u,a`, userID).Scan(&locked); err != nil || locked != userID {
		return lockedOIDCIdentity{}, false, unavailable(obs.CauseUserInactive)
	}
	return lockedOIDCIdentity{identityID: identityID, userID: userID, hasRole: true}, false, nil
}

// withEmergencyWriter marks only these statements as the emergency writer
// that the reserved-identity triggers admit.
func withEmergencyWriter(ctx context.Context, tx pgx.Tx, write func() error) error {
	if _, err := tx.Exec(ctx, `SELECT set_config('brewmdm.oidc_emergency_writer', 'on', true)`); err != nil {
		return unavailable(obs.CauseIdentityProvisioningFailed)
	}
	writeErr := write()
	if _, err := tx.Exec(ctx, `SELECT set_config('brewmdm.oidc_emergency_writer', 'off', true)`); err != nil && writeErr == nil {
		writeErr = unavailable(obs.CauseIdentityProvisioningFailed)
	}
	return writeErr
}

func advanceEmergencyGeneration(ctx context.Context, tx pgx.Tx, now time.Time) (int64, error) {
	var generation int64
	if err := tx.QueryRow(ctx, `UPDATE oidc_emergency_selectors SET generation = generation + 1, updated_at = $1 WHERE singleton RETURNING generation`, now).Scan(&generation); err != nil {
		return 0, unavailable(obs.CauseIdentityLookupFailed)
	}
	return generation, nil
}

// revokeEmergencyAuthority ends every browser session and machine grant the
// protected Owner holds. The minted tokens were locked before the connection.
func revokeEmergencyAuthority(ctx context.Context, tx pgx.Tx, protectedUserID *uuid.UUID, now time.Time) error {
	if protectedUserID == nil {
		return nil
	}
	if _, err := tx.Exec(ctx, `UPDATE sessions SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL`, *protectedUserID, now); err != nil {
		return unavailable(obs.CauseIdentityLookupFailed)
	}
	// The revoking authority is the emergency assignment itself, so the
	// revocation is attributed to the protected Owner whose grants end.
	if err := apitoken.RevokeMintedTokensInTx(ctx, tx, *protectedUserID, *protectedUserID, "", now); err != nil {
		return unavailable(obs.CauseIdentityLookupFailed)
	}
	return nil
}

func appendEmergencyDenial(ctx context.Context, tx pgx.Tx, auditor audit.Appender, protectedUserID string, generation int64, outcome audit.OIDCEmergencyDenialOutcome) error {
	entry, err := audit.NewOIDCEmergencyDenied(protectedUserID, generation, outcome)
	if err != nil {
		return unavailable(obs.CauseAuditEntryInvalid)
	}
	if err := auditor.Append(ctx, tx, entry); err != nil {
		return unavailable(obs.CauseAuditAppendFailed)
	}
	return nil
}

// startWithoutElevation gives a startup-bound sign-in no elevated window,
// even when the provider reused an existing login: its proof starts at the
// edge of the window, exactly where End now leaves one. Elevation comes only
// from an in-place identity-provider step-up.
func startWithoutElevation(ctx context.Context, tx pgx.Tx, session GeneralSession, now time.Time) error {
	result, err := tx.Exec(ctx, `UPDATE sessions SET fresh_at = $3 WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL`, session.ID, session.UserID, now.Add(-authz.FreshnessWindow))
	if err != nil || result.RowsAffected() != 1 {
		return unavailable(obs.CauseSessionMintFailed)
	}
	return nil
}

func sameOptionalUUID(left, right *uuid.UUID) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return *left == *right
}

// prepareEmergencyDisplay seals optional display claims for the protected
// Owner's candidate IDs. It never decides admission: any failure yields no
// projection, and the sign-in continues without one.
func (service *Service) prepareEmergencyDisplay(ctx context.Context, claimed claimedAuthorization, verified verifiedIdentity) *preparedOIDCDisplay {
	if verified.display == nil || service.fixtureDisplayCipher == nil {
		return nil
	}
	var candidate displayIdentityCandidate
	var userID, identityID *uuid.UUID
	err := service.pool.QueryRow(ctx, `SELECT protected_user_id, protected_identity_id FROM oidc_emergency_selectors WHERE connection_id = $1 AND subject = $2`,
		claimed.connectionID, verified.identity.Subject).Scan(&userID, &identityID)
	switch {
	case err != nil:
		return nil
	case userID == nil || identityID == nil:
		candidate = displayIdentityCandidate{ids: lockedOIDCIdentity{userID: uuid.New(), identityID: uuid.New()}, jit: true}
	default:
		candidate = displayIdentityCandidate{ids: lockedOIDCIdentity{userID: *userID, identityID: *identityID}}
	}
	prepared, err := service.sealDisplay(ctx, claimed, verified, candidate)
	if err != nil {
		return nil
	}
	return prepared
}

// storeOptionalDisplay revalidates the envelope and candidate IDs and stores
// the projection inside a savepoint; any failure leaves no projection and
// does not affect the sign-in.
func storeOptionalDisplay(ctx context.Context, tx pgx.Tx, display *preparedOIDCDisplay, identity lockedOIDCIdentity) {
	if display == nil {
		return
	}
	savepoint, err := tx.Begin(ctx)
	if err != nil {
		return
	}
	if err := display.lockEnvelope(ctx, savepoint); err != nil {
		_ = savepoint.Rollback(ctx)
		return
	}
	if err := display.replace(ctx, savepoint, identity); err != nil {
		_ = savepoint.Rollback(ctx)
		return
	}
	_ = savepoint.Commit(ctx)
}
