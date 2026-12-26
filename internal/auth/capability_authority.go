package auth

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// Every helper below records its decision through obs.RecordAuthorizationDecision,
// which pitches the two decisions at different levels on purpose: a refusal is
// emitted at warn so it survives the default BREWMDM_LOG_LEVEL of info, while an
// allowed decision stays at debug because it fires on every authorized request
// and carries nothing the request record does not already have. See
// obs.RecordAuthorizationDecision for the reasoning.

// RequireActiveUserCapability resolves delegated background authority from
// the current database user row. It carries no session authority and is only
// for a transaction that will atomically materialize a previously frozen
// intent, such as an operation schedule. Interactive callers must use the
// session-bound helpers below.
func RequireActiveUserCapability(ctx context.Context, tx pgx.Tx, userID uuid.UUID, capability authz.Capability) error {
	if tx == nil || userID == uuid.Nil || !authz.ValidCapability(capability) {
		return ErrSessionUnavailable
	}
	principal, err := resolveActiveUserPrincipal(ctx, tx, userID)
	allowed := false
	if err == nil {
		allowed, err = decidePrincipalCapability(ctx, tx, principal, uuid.NullUUID{}, capability, false)
	}
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, ErrSessionUnavailable) || err == nil && !allowed {
		obs.RecordAuthorizationDecision(ctx, capability, obs.DecisionDenied)
		return ErrSessionUnavailable
	}
	if err != nil {
		return fmt.Errorf("resolve active user capability authority: %w", err)
	}
	obs.RecordAuthorizationDecision(ctx, capability, obs.DecisionAllowed)
	return nil
}

// RequireSessionCapabilityRead resolves current browser authority without row
// locks so authorization and projection can share one read-only Repeatable
// Read snapshot. Mutating callers must use RequireSessionCapability instead.
func RequireSessionCapabilityRead(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time, capability authz.Capability) error {
	return requireSessionRead(ctx, tx, userID, sessionID, now, capability)
}

func requireSessionRead(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time, capability authz.Capability, prerequisites ...authz.Capability) error {
	if tx == nil || userID == uuid.Nil || sessionID == uuid.Nil || now.IsZero() || !authz.ValidCapability(capability) {
		return ErrSessionUnavailable
	}
	principal, err := ResolveSessionPrincipal(ctx, tx, userID, sessionID, now, LockNone)
	allowed := false
	if err == nil {
		allowed, err = decidePrincipalCapability(ctx, tx, principal, uuid.NullUUID{}, capability, false, prerequisites...)
	}
	if errors.Is(err, ErrSessionUnavailable) || err == nil && !allowed {
		obs.RecordAuthorizationDecision(ctx, capability, obs.DecisionDenied)
		return ErrSessionUnavailable
	}
	if err != nil {
		return fmt.Errorf("resolve read session capability authority: %w", err)
	}
	obs.RecordAuthorizationDecision(ctx, capability, obs.DecisionAllowed)
	return nil
}

// RequireSessionCapability locks and resolves the current database role for a
// live general browser session. Callers provide only row identities; no role or
// browser-projected capability participates in the decision.
//
// now may be the calling node's clock. A node that lags honours a session past
// its idle or absolute end by the skew, and one that leads ends it early by the
// skew; both limits are far longer than skew between nodes that keep time.
func RequireSessionCapability(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time, capability authz.Capability) error {
	if tx == nil || userID == uuid.Nil || sessionID == uuid.Nil || now.IsZero() || !authz.ValidCapability(capability) {
		return ErrSessionUnavailable
	}
	principal, err := ResolveSessionPrincipal(ctx, tx, userID, sessionID, now, LockUpdate)
	allowed := false
	if err == nil {
		allowed, err = decidePrincipalCapability(ctx, tx, principal, uuid.NullUUID{}, capability, false)
	}
	if errors.Is(err, ErrSessionUnavailable) || err == nil && !allowed {
		obs.RecordAuthorizationDecision(ctx, capability, obs.DecisionDenied)
		return ErrSessionUnavailable
	}
	if err != nil {
		return fmt.Errorf("resolve session capability authority: %w", err)
	}
	obs.RecordAuthorizationDecision(ctx, capability, obs.DecisionAllowed)
	return nil
}

// RequireFreshSessionCapability is the step-up check (#1550): the live OIDC
// session holds the capability and its identity-provider proof is inside
// authz.FreshnessWindow. Use it only for the step-up set in
// docs/design/custom-rbac-and-sensitive-access-audit.md section 11; routine
// work uses RequireRoutineSessionCapability.
func RequireFreshSessionCapability(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time, capability authz.Capability) error {
	return requireLockedSessionCapability(ctx, tx, userID, sessionID, now, capability, true)
}

// RequireRoutineSessionCapability is the routine check (#1550): exactly the
// provenance RequireFreshSessionCapability applies, on the normal signed-in
// session at any proof age. Idle and absolute session lifetimes still apply.
func RequireRoutineSessionCapability(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time, capability authz.Capability) error {
	return requireLockedSessionCapability(ctx, tx, userID, sessionID, now, capability, false)
}

// RequireFreshRawProfileSession authorizes raw profile uploads by users with
// OperationsCreate and a fresh proof.
func RequireFreshRawProfileSession(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time) error {
	return requireLockedSessionCapability(ctx, tx, userID, sessionID, now, authz.OperationsCreate, true)
}

// RequireRoutineRawProfileSession is RequireFreshRawProfileSession on the
// normal signed-in session: profile upload is routine authoring (#1550).
func RequireRoutineRawProfileSession(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time) error {
	return requireLockedSessionCapability(ctx, tx, userID, sessionID, now, authz.OperationsCreate, false)
}

// RequireFreshAgentCredentialSession checks access.mutate with fresh session
// proof for agent credential issuance. The issuer must separately require an
// Owner or Admin assignment in the same transaction.
func RequireFreshAgentCredentialSession(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time) error {
	return requireLockedSessionCapability(ctx, tx, userID, sessionID, now, authz.AccessMutate, true)
}

func requireLockedSessionCapability(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time, capability authz.Capability, fresh bool) error {
	if tx == nil || userID == uuid.Nil || sessionID == uuid.Nil || now.IsZero() || !authz.ValidCapability(capability) {
		return ErrSessionUnavailable
	}
	allowed, _, err := requireOIDCSessionAuthority(ctx, tx, userID, sessionID, now, LockUpdate, capability, fresh)
	return recordSessionCapability(ctx, capability, allowed, err, "resolve OIDC session capability authority")
}

// recordSessionCapability records one capability decision and folds every
// refusal into ErrSessionUnavailable.
func recordSessionCapability(ctx context.Context, capability authz.Capability, allowed bool, err error, operation string) error {
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, ErrSessionUnavailable) || err == nil && !allowed {
		obs.RecordAuthorizationDecision(ctx, capability, obs.DecisionDenied)
		return ErrSessionUnavailable
	}
	if err != nil {
		return fmt.Errorf("%s: %w", operation, err)
	}
	obs.RecordAuthorizationDecision(ctx, capability, obs.DecisionAllowed)
	return nil
}

// RequireFreshEnrollmentSessionCapability resolves fresh enrollment authority
// while retaining FOR SHARE locks on every provenance row until the caller's
// transaction ends. The shared locks exclude revocation, demotion and
// identity disable updates, but remain compatible with the KEY
// SHARE lock taken by enrollment-effect foreign keys.
//
// This helper is deliberately scoped to enrollment transactions whose
// aggregate lock order can otherwise invert with an endpoint completion. It
// does not change the lock strength of the general mutator helper above.
func RequireFreshEnrollmentSessionCapability(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, capability authz.Capability) (time.Time, error) {
	return requireEnrollmentSessionAuthority(ctx, tx, userID, sessionID, capability, true)
}

// RequireRoutineEnrollmentSessionCapability is
// RequireFreshEnrollmentSessionCapability, with the same FOR SHARE lock order
// and provenance, on the normal signed-in session: enrolment approval is
// routine (#1550), pre-authorised enrolment repair and revocation included.
func RequireRoutineEnrollmentSessionCapability(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, capability authz.Capability) (time.Time, error) {
	return requireEnrollmentSessionAuthority(ctx, tx, userID, sessionID, capability, false)
}

func requireEnrollmentSessionAuthority(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, capability authz.Capability, fresh bool) (time.Time, error) {
	if tx == nil || userID == uuid.Nil || sessionID == uuid.Nil || !authz.ValidCapability(capability) {
		return time.Time{}, ErrSessionUnavailable
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return time.Time{}, err
	}
	allowed, observedAt, err := requireOIDCSessionAuthority(ctx, tx, userID, sessionID, now, LockShare, capability, fresh)
	return observedAt.UTC(), recordSessionCapability(ctx, capability, allowed, err, "resolve OIDC enrollment session authority")
}

// freshEnough applies the step-up window when fresh is set. A session that
// holds the authority and refuses only on the window marks the request
// step-up-required, so the console can confirm with the identity provider in
// place (RecordStepUpRequired). Routine checks never consult the window.
func freshEnough(ctx context.Context, fresh bool, freshAt, now time.Time) bool {
	if !fresh {
		return true
	}
	if authz.IsFresh(freshAt.UTC(), now.UTC()) {
		return true
	}
	RecordStepUpRequired(ctx)
	return false
}

// RequireFleetSessionCapability enforces one fleet-wide capability on a live
// locked browser session, ignoring any device targets attached to ctx.
func RequireFleetSessionCapability(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time, capability authz.Capability, fresh bool) error {
	return RequireFleetSessionCapabilities(ctx, tx, userID, sessionID, now, fresh, capability)
}

// RequireFleetSessionCapabilities enforces all listed capabilities on one
// complete fleet-wide role assignment of a live locked browser session.
func RequireFleetSessionCapabilities(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time, fresh bool, capabilities ...authz.Capability) error {
	if tx == nil || userID == uuid.Nil || sessionID == uuid.Nil || now.IsZero() || len(capabilities) == 0 {
		return ErrSessionUnavailable
	}
	for _, capability := range capabilities {
		if !authz.ValidCapability(capability) {
			return ErrSessionUnavailable
		}
	}
	principal, err := ResolveSessionPrincipal(ctx, tx, userID, sessionID, now, LockUpdate)
	allowed := false
	if err == nil {
		decision, decideErr := Decide(ctx, tx, Actor{Principal: principal}, Operation{
			Key:   "fleet." + string(capabilities[0]),
			AnyOf: []Requirement{{All: slices.Clone(capabilities), Fresh: fresh}},
		})
		allowed, err = decision.Result == Permit, decideErr
	}
	return recordSessionCapability(ctx, capabilities[0], allowed, err, "resolve fleet session capability authority")
}

// RequireFleetAdministrativeCapability enforces an explicit Owner or Admin
// preset holding all listed capabilities fleet-wide on a live locked browser
// session. Custom roles never satisfy this check, even if they hold the named
// capabilities.
func RequireFleetAdministrativeCapability(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time, fresh bool, capabilities ...authz.Capability) error {
	if tx == nil || userID == uuid.Nil || sessionID == uuid.Nil || now.IsZero() || len(capabilities) == 0 {
		return ErrSessionUnavailable
	}
	for _, capability := range capabilities {
		if !authz.ValidCapability(capability) {
			return ErrSessionUnavailable
		}
	}
	principal, err := ResolveSessionPrincipal(ctx, tx, userID, sessionID, now, LockUpdate)
	allowed := false
	if err == nil {
		decision, decideErr := Decide(ctx, tx, Actor{Principal: principal}, Operation{
			Key:   "admin." + string(capabilities[0]),
			AnyOf: []Requirement{{All: slices.Clone(capabilities), Presets: authz.AdministrativePresets(), Fresh: fresh}},
		})
		allowed, err = decision.Result == Permit, decideErr
	}
	return recordSessionCapability(ctx, capabilities[0], allowed, err, "resolve administrative capability authority")
}

// RequireFleetActiveUserCapability enforces one fleet-wide capability on a
// locked active user without a browser session (for example scheduled
// materialisation of an install that adds a Homebrew tap).
func RequireFleetActiveUserCapability(ctx context.Context, tx pgx.Tx, userID uuid.UUID, capability authz.Capability) error {
	if tx == nil || userID == uuid.Nil || !authz.ValidCapability(capability) {
		return ErrSessionUnavailable
	}
	principal, err := resolveActiveUserPrincipal(ctx, tx, userID)
	allowed := false
	if err == nil {
		decision, decideErr := Decide(ctx, tx, Actor{Principal: principal}, OperationFor("fleet.active."+string(capability), capability))
		allowed, err = decision.Result == Permit, decideErr
	}
	return recordSessionCapability(ctx, capability, allowed, err, "resolve fleet active user capability authority")
}

// RequireTargetedSessionCapability enforces one capability on a live locked
// browser session covering every named target (or fleet-wide if no targets are
// supplied).
func RequireTargetedSessionCapability(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time, capability authz.Capability, fresh bool, targets ...devicescope.Target) error {
	if tx == nil || userID == uuid.Nil || sessionID == uuid.Nil || now.IsZero() || !authz.ValidCapability(capability) {
		return ErrSessionUnavailable
	}
	principal, err := ResolveSessionPrincipal(ctx, tx, userID, sessionID, now, LockUpdate)
	allowed := false
	if err == nil {
		actor := Actor{Principal: principal}
		op := Operation{
			Key:   "target." + string(capability),
			AnyOf: []Requirement{{All: []authz.Capability{capability}, Fresh: fresh}},
		}
		if len(targets) == 0 {
			decision, decideErr := Decide(ctx, tx, actor, op)
			allowed, err = decision.Result == Permit, decideErr
		} else {
			qualified, qualErr := QualifyForList(ctx, tx, actor, op)
			if errors.Is(qualErr, ErrSessionUnavailable) {
				allowed, err = false, nil
			} else if qualErr != nil {
				allowed, err = false, qualErr
			} else {
				restricted, restErr := AccessRestricted(ctx, tx, actor, qualified)
				if restErr != nil {
					allowed, err = false, restErr
				} else if !restricted {
					allowed, err = true, nil
				} else {
					decision, decideErr := Decide(ctx, tx, actor, op, targets...)
					allowed, err = decision.Result == Permit, decideErr
				}
			}
		}
	}
	return recordSessionCapability(ctx, capability, allowed, err, "resolve targeted session capability authority")
}
