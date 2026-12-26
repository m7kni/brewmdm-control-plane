package auth

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// Proof is how recent a browser session's identity-provider proof must be.
type Proof bool

const (
	// SignedIn accepts a live session at any proof age.
	SignedIn Proof = false
	// StepUp also requires a proof inside authz.FreshnessWindow.
	StepUp Proof = true
)

// RequireActorCapability is the one authority check for a change a person can
// make in the console: the caller is a live browser session holding capability,
// with the proof the change asks for, or an admitted agent credential whose
// issuer is still an active Owner or Admin holding it. A credential has no
// step-up to give and stands in for its issuer on every console route open to
// automation, so a service that calls this needs no agent rule of its own. A
// few routes stay with a person; the route manifest names them (personOnly),
// and no credential reaches their services. Capability locks are held through
// commit.
func RequireActorCapability(ctx context.Context, tx pgx.Tx, actor Session, now time.Time, capability authz.Capability, proof Proof) error {
	if actor.AgentGrant != nil {
		return requireAdmittedGrant(ctx, tx, actor, false, capability)
	}
	user, session, err := OperationIdentity(actor)
	if err != nil || actor.ReadGrant != nil {
		return ErrSessionUnavailable
	}
	return requireLockedSessionCapability(ctx, tx, user, session, now, capability, bool(proof))
}

// RequireActorAdministrative locks a live Owner or Admin session or the admitted
// grant and its issuer. Only an explicit administrative route can admit an
// Admin credential with no named capability.
func RequireActorAdministrative(ctx context.Context, tx pgx.Tx, actor Session, now time.Time, proof Proof) error {
	if actor.AgentGrant != nil {
		return requireAdmittedGrant(ctx, tx, actor, false)
	}
	user, session, err := OperationIdentity(actor)
	if err != nil || actor.ReadGrant != nil {
		return ErrSessionUnavailable
	}
	return requireAdministrativeSession(ctx, tx, user, session, now, bool(proof), LockUpdate)
}

// RequireActorOwner is RequireActorCapability for a change that needs the Owner
// role itself.
func RequireActorOwner(ctx context.Context, tx pgx.Tx, actor Session, now time.Time, proof Proof) error {
	if actor.AgentGrant != nil {
		return requireAdmittedGrant(ctx, tx, actor, true)
	}
	user, session, err := OperationIdentity(actor)
	if err != nil || actor.ReadGrant != nil {
		return ErrSessionUnavailable
	}
	return requireNativeOwnerSession(ctx, tx, user, session, now, bool(proof))
}

// requireAdmittedGrant rechecks the grant this request was admitted under. The
// route boundary matched the grant's capability to the route; its issuer must
// also hold every capability the service asks for, and structural Owner when
// ownerOnly is set.
func requireAdmittedGrant(ctx context.Context, tx pgx.Tx, actor Session, ownerOnly bool, capabilities ...authz.Capability) error {
	admitted, ok := AdmittedAgent(ctx)
	if !ok || actor.ReadGrant != nil || admitted.UserID != actor.UserID || *admitted.AgentGrant != *actor.AgentGrant {
		return ErrSessionUnavailable
	}
	if ownerOnly {
		return RequireAgentOwnerGrant(ctx, tx, actor, actor.AgentGrant.Capability, true, capabilities...)
	}
	return RequireAgentGrant(ctx, tx, actor, actor.AgentGrant.Capability, true, capabilities...)
}

// AgentCredentialExpiry is when the credential behind a checked grant ends. What
// a credential issues must not work for longer. Call it after the authority
// check, in the same transaction.
func AgentCredentialExpiry(ctx context.Context, tx pgx.Tx, grant AgentGrant) (time.Time, error) {
	var expiresAt time.Time
	err := tx.QueryRow(ctx, `SELECT expires_at FROM api_tokens WHERE id=$1`, grant.TokenID).Scan(&expiresAt)
	return expiresAt, err
}

// ObserveActorPrincipal resolves the role and capabilities behind a read, for
// what the read offers its caller next. It takes no locks and grants nothing:
// each change checks its own authority. A scoped read token has no principal.
func ObserveActorPrincipal(ctx context.Context, tx pgx.Tx, actor Session, now time.Time) (Principal, error) {
	user, session, err := OperationIdentity(actor)
	if err != nil || actor.ReadGrant != nil {
		return Principal{}, ErrSessionUnavailable
	}
	if actor.AgentGrant == nil {
		return ResolveSessionPrincipal(ctx, tx, user, session, now, LockNone)
	}
	if err := RequireAgentGrant(ctx, tx, actor, actor.AgentGrant.Capability, false); err != nil {
		return Principal{}, err
	}
	return ResolveActiveUserPrincipal(ctx, tx, user, LockNone)
}
