package auth

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
)

// AgentGrant identifies an admitted use of a credential issued by an active
// Owner or Admin. A delegated call has no browser session ID, cookie, or
// freshness timestamp.
type AgentGrant struct {
	TokenID    uuid.UUID
	UseID      uuid.UUID
	Capability authz.Capability
}

// RequireAgentGrant rechecks the exact admitted use and the live issuer in the
// service transaction. Mutations retain token and issuer locks through commit.
// An empty capability denotes a structural route (not a wildcard): when ctx
// carries a route Operation with explicit Presets, those presets decide between
// Owner-only and Owner-or-Admin eligibility; otherwise it fails closed to a
// structural Owner.
func RequireAgentGrant(ctx context.Context, tx pgx.Tx, session Session, capability authz.Capability, mutation bool, extra ...authz.Capability) error {
	return requireAgentGrant(ctx, tx, session, capability, mutation, false, extra...)
}

// RequireAgentOwnerGrant is RequireAgentGrant for a service check that still
// requires a structural Owner issuer (never an Admin), even when the route
// itself carries a non-empty capability or AdministrativePresets.
func RequireAgentOwnerGrant(ctx context.Context, tx pgx.Tx, session Session, capability authz.Capability, mutation bool, extra ...authz.Capability) error {
	return requireAgentGrant(ctx, tx, session, capability, mutation, true, extra...)
}

func requireAgentGrant(ctx context.Context, tx pgx.Tx, session Session, capability authz.Capability, mutation, structuralOwner bool, extra ...authz.Capability) error {
	grant := session.AgentGrant
	if tx == nil || grant == nil || session.SelectedGrant != nil || session.ReadGrant != nil || grant.Capability != capability || grant.TokenID == uuid.Nil || grant.UseID == uuid.Nil || session.ID != "" || session.Scope != "" {
		return ErrSessionUnavailable
	}
	user, err := canonicalid.Read(session.UserID)
	if err != nil {
		return ErrSessionUnavailable
	}
	// Match lifecycle lock order: token first, then user.
	lock := ""
	if mutation {
		lock = " FOR SHARE OF t"
	}
	var expiry time.Time
	err = tx.QueryRow(ctx, `SELECT t.expires_at FROM api_tokens t
JOIN api_token_scopes s ON s.token_id=t.id AND s.scope='agent:operations'
JOIN api_token_audit_events e ON e.actor_token_id=t.id AND e.id=$3 AND e.actor_user_id=t.created_by_user_id AND e.operation='use'
WHERE t.id=$1 AND t.created_by_user_id=$2 AND t.revoked_at IS NULL
AND NOT EXISTS (SELECT FROM access_token_limits WHERE token_id=t.id)`+lock, grant.TokenID, user, grant.UseID).Scan(&expiry)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrSessionUnavailable
	}
	if err != nil {
		return err
	}
	mode := LockNone
	if mutation {
		mode = LockShare
	}
	principal, err := ResolveActiveUserPrincipal(ctx, tx, user, mode)
	if err != nil {
		return err
	}
	var now time.Time
	if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return err
	}
	if !expiry.After(now) {
		return ErrSessionUnavailable
	}
	required := make([]authz.Capability, 0, len(extra)+1)
	if capability != "" {
		required = append(required, capability)
	}
	required = append(required, extra...)
	presets := authz.AdministrativePresets()
	if structuralOwner {
		presets = authz.StructuralOwnerPresets()
	}
	op, targets, hasOp := combineAgentGrantOperation(ctx, presets, required, capability == "")
	if len(op.AnyOf) == 0 {
		return ErrSessionUnavailable
	}
	actor := Actor{Principal: principal, TokenUse: session.AgentUseID()}
	qualified := qualifyAssignments(ctx, actor, op, false)
	if len(qualified) == 0 {
		return ErrSessionUnavailable
	}
	if !hasOp {
		return nil
	}
	restricted, err := AccessRestricted(ctx, tx, actor, qualified)
	if err != nil {
		return err
	}
	if !restricted {
		return nil
	}
	if len(targets) == 0 {
		if devicescope.PlanRoute(devicescope.Route{Key: op.Key, Governed: true}).Outcome == devicescope.Narrow {
			return nil
		}
		return ErrSessionUnavailable
	}
	decision, err := Decide(ctx, tx, actor, op, targets...)
	if err != nil {
		return err
	}
	if decision.Result != Permit {
		return ErrSessionUnavailable
	}
	return nil
}

func combineAgentGrantOperation(ctx context.Context, presets []authz.Role, required []authz.Capability, structuralCheck bool) (Operation, []devicescope.Target, bool) {
	ctxOp, targets, hasOp := OperationFromContext(ctx)
	if !hasOp || ctxOp.Key == "" || len(ctxOp.AnyOf) == 0 {
		fallbackPresets := presets
		if structuralCheck {
			fallbackPresets = authz.StructuralOwnerPresets()
		}
		return Operation{
			Key:   "agent.grant",
			AnyOf: []Requirement{{All: required, Presets: fallbackPresets}},
		}, nil, false
	}
	clauses := make([]Requirement, 0, len(ctxOp.AnyOf))
	for _, req := range ctxOp.AnyOf {
		if req.PersonOnly {
			continue
		}
		var allowedPresets []authz.Role
		switch {
		case len(req.Presets) > 0:
			intersected := make([]authz.Role, 0, len(presets))
			for _, preset := range presets {
				if slices.Contains(req.Presets, preset) {
					intersected = append(intersected, preset)
				}
			}
			if len(intersected) == 0 {
				continue
			}
			allowedPresets = intersected
		case structuralCheck:
			// Capability-only clauses on mixed routes (such as needsWithOwnerAgent)
			// never widen an empty-capability structural check beyond Owner.
			allowedPresets = authz.StructuralOwnerPresets()
		default:
			allowedPresets = presets
		}
		all := slices.Clone(req.All)
		for _, cap := range required {
			if !slices.Contains(all, cap) {
				all = append(all, cap)
			}
		}
		clauses = append(clauses, Requirement{
			All:     all,
			Presets: allowedPresets,
		})
	}
	return Operation{Key: ctxOp.Key, AnyOf: clauses}, targets, true
}

// PrincipalMatchesAgentOperation reports whether principal satisfies the
// context-carried route Operation (if any) under agent-credential rules
// (AdministrativePresets intersected with any explicit route Presets, and
// excluding PersonOnly clauses) and the required scope on the same grant.
func PrincipalMatchesAgentOperation(ctx context.Context, principal Principal, capability authz.Capability) bool {
	op, _, _ := combineAgentGrantOperation(ctx, authz.AdministrativePresets(), []authz.Capability{capability}, false)
	if len(op.AnyOf) == 0 {
		return false
	}
	return len(qualifyAssignments(ctx, Actor{Principal: principal}, op, false)) > 0
}

// RequireAgentUse checks the credential behind an earlier admitted use again, for
// work that was deferred since: the credential must still be live and its issuer
// must still hold capability. A credential or issuer that no longer qualifies is
// ErrSessionUnavailable. lock holds both until the transaction ends.
func RequireAgentUse(ctx context.Context, tx pgx.Tx, use uuid.UUID, capability authz.Capability, lock bool) error {
	grant := AgentGrant{UseID: use, Capability: capability}
	var issuer uuid.UUID
	err := tx.QueryRow(ctx, `SELECT actor_token_id,actor_user_id FROM api_token_audit_events WHERE id=$1 AND operation='use' AND actor_user_id IS NOT NULL`, use).Scan(&grant.TokenID, &issuer)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrSessionUnavailable
	}
	if err != nil {
		return err
	}
	return RequireAgentGrant(ctx, tx, Session{UserID: issuer.String(), AgentGrant: &grant}, capability, lock)
}

// HoldAgentUses locks the credentials behind earlier admitted uses, and their issuers,
// until the transaction ends, so that a revocation follows what the caller sends or
// prevents it. It decides nothing: RequireAgentUse does, afterwards. It never waits, so
// it cannot deadlock with a caller that holds other rows. A row that someone is changing
// is the database's lock_not_available error.
func HoldAgentUses(ctx context.Context, tx pgx.Tx, uses []uuid.UUID) error {
	if len(uses) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `SELECT FROM api_token_audit_events e
JOIN api_tokens t ON t.id=e.actor_token_id
JOIN users u ON u.id=e.actor_user_id
WHERE e.id=ANY($1) AND e.operation='use'
ORDER BY t.id,u.id FOR SHARE OF t,u NOWAIT`, uses)
	return err
}

// AgentDeviceSecretsScope is a separate, opt-in permission on an agent grant.
const AgentDeviceSecretsScope = "agent:device-secrets"

// RequireAgentDeviceSecrets rechecks both the route authority and the extra
// permission. Hold the credential and issuer through audited reads and writes;
// a metadata-only read can use one read-only snapshot instead.
func RequireAgentDeviceSecrets(ctx context.Context, tx pgx.Tx, session Session, capability authz.Capability, lock bool) error {
	if err := RequireAgentGrant(ctx, tx, session, capability, lock); err != nil {
		return err
	}
	var scope string
	suffix := ""
	if lock {
		suffix = " FOR SHARE"
	}
	err := tx.QueryRow(ctx, `SELECT scope FROM api_token_scopes WHERE token_id=$1 AND scope=$2`+suffix, session.AgentGrant.TokenID, AgentDeviceSecretsScope).Scan(&scope)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrSessionUnavailable
	}
	return err
}

// RequireAgentOperation checks a bearer actor across service interfaces that
// carry the actor ID but not the session. It never admits an absent grant.
func RequireAgentOperation(ctx context.Context, tx pgx.Tx, user uuid.UUID, capability authz.Capability, deviceSecrets bool, extra ...authz.Capability) error {
	actor, ok := AdmittedAgent(ctx)
	if !ok || actor.UserID != user.String() {
		return ErrSessionUnavailable
	}
	if deviceSecrets {
		return RequireAgentDeviceSecrets(ctx, tx, actor, capability, true)
	}
	return RequireAgentGrant(ctx, tx, actor, capability, true, extra...)
}

// RequireAgentOwnerOperation is RequireAgentOperation for a service check that
// still requires a structural Owner issuer (never an Admin).
func RequireAgentOwnerOperation(ctx context.Context, tx pgx.Tx, user uuid.UUID, capability authz.Capability, deviceSecrets bool, extra ...authz.Capability) error {
	actor, ok := AdmittedAgent(ctx)
	if !ok || actor.UserID != user.String() {
		return ErrSessionUnavailable
	}
	if deviceSecrets {
		if err := RequireAgentOwnerGrant(ctx, tx, actor, capability, true, extra...); err != nil {
			return err
		}
		var scope string
		err := tx.QueryRow(ctx, `SELECT scope FROM api_token_scopes WHERE token_id=$1 AND scope=$2 FOR SHARE`, actor.AgentGrant.TokenID, AgentDeviceSecretsScope).Scan(&scope)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrSessionUnavailable
		}
		return err
	}
	return RequireAgentOwnerGrant(ctx, tx, actor, capability, true, extra...)
}

// OperationIdentity keeps a bearer use distinct from any browser session. An
// empty session identifier is valid only on an admitted agent grant.
func OperationIdentity(session Session) (uuid.UUID, uuid.UUID, error) {
	if session.SelectedGrant != nil {
		return uuid.Nil, uuid.Nil, ErrSessionUnavailable
	}
	user, err := canonicalid.Read(session.UserID)
	if err != nil {
		return uuid.Nil, uuid.Nil, ErrSessionUnavailable
	}
	if session.AgentGrant != nil && session.ID == "" && session.Scope == "" {
		return user, uuid.Nil, nil
	}
	sid, err := canonicalid.Read(session.ID)
	if session.AgentGrant != nil || err != nil || session.Scope != GeneralSession {
		return uuid.Nil, uuid.Nil, ErrSessionUnavailable
	}
	return user, sid, nil
}

// AgentUseID attributes a stored effect to the admitted credential use.
// Callers must already have rechecked the actor in the effect transaction.
func (session Session) AgentUseID() uuid.NullUUID {
	if grant := session.AgentGrant; session.SelectedGrant == nil && grant != nil && grant.UseID != uuid.Nil {
		return uuid.NullUUID{UUID: grant.UseID, Valid: true}
	}
	return uuid.NullUUID{}
}

// OperationDigest keeps receipt keys distinct between browser and bearer
// calls and between two credentials issued by the same person.
func OperationDigest(session Session, browserKey string) [sha256.Size]byte {
	if session.AgentGrant != nil {
		browserKey = "brewmdm.agent-operation/v1:" + session.AgentGrant.TokenID.String() + ":" + browserKey
	}
	if grant := session.SelectedGrant; grant != nil {
		browserKey = "brewmdm.selected-operation/v1:" + grant.TokenID.String() + ":" + grant.Action + ":" + browserKey
	}
	return sha256.Sum256([]byte(browserKey))
}

// AgentEnrolmentProfilesScope is the named capability a person gives an agent
// credential, beside agent:operations, to issue MDM enrolment profiles. The
// apitoken package mints and admits it.
const AgentEnrolmentProfilesScope = "agent:enrolment-profiles"

// AgentEnrolmentPreauthorizationsScope is the named capability a person gives
// an agent credential, beside agent:operations, to mint single-use enrolment
// pre-authorisations within fixed bounds.
const AgentEnrolmentPreauthorizationsScope = "agent:enrolment-preauthorizations"

// AgentPreauthorizationGrant holds the immutable bounds the issuer fixed when
// granting an agent credential the single-use enrolment pre-authorisation scope.
type AgentPreauthorizationGrant struct {
	TargetGroupID          uuid.UUID
	EndpointUpdateVariant  string
	Placement              *string
	MaximumLifetimeSeconds int32
	TokenExpiresAt         time.Time
}

// RequireAgentPreauthorizationGrant rechecks the admitted use, the live issuer
// holding approve_device_enrollment, the explicit scope and the stored grant
// bounds, holding token, grant and issuer locks through commit.
func RequireAgentPreauthorizationGrant(ctx context.Context, tx pgx.Tx, session Session) (AgentPreauthorizationGrant, error) {
	return requireAgentPreauthorizationGrant(ctx, tx, session, true)
}

// RequireAgentPreauthorizationIssuer checks that the credential use that minted
// a pre-authorisation would still be allowed to mint one: a device may use the
// authorisation only while its issuing credential and issuer still hold the
// grant. With lock set the locks are held through commit; a read snapshot
// passes false.
func RequireAgentPreauthorizationIssuer(ctx context.Context, tx pgx.Tx, userID, tokenID, useID uuid.UUID, lock bool) (AgentPreauthorizationGrant, error) {
	return requireAgentPreauthorizationGrant(ctx, tx, Session{
		UserID:     userID.String(),
		AgentGrant: &AgentGrant{TokenID: tokenID, UseID: useID, Capability: authz.ApproveDeviceEnrollment},
	}, lock)
}

func requireAgentPreauthorizationGrant(ctx context.Context, tx pgx.Tx, session Session, lock bool) (AgentPreauthorizationGrant, error) {
	if err := RequireAgentGrant(ctx, tx, session, authz.ApproveDeviceEnrollment, lock); err != nil {
		return AgentPreauthorizationGrant{}, err
	}
	suffix := ""
	grantLock := ""
	if lock {
		suffix = " FOR SHARE"
		grantLock = " FOR SHARE OF g"
	}
	var scope string
	err := tx.QueryRow(ctx, `SELECT scope FROM api_token_scopes WHERE token_id=$1 AND scope=$2`+suffix, session.AgentGrant.TokenID, AgentEnrolmentPreauthorizationsScope).Scan(&scope)
	if errors.Is(err, pgx.ErrNoRows) {
		return AgentPreauthorizationGrant{}, ErrSessionUnavailable
	}
	if err != nil {
		return AgentPreauthorizationGrant{}, err
	}
	var grant AgentPreauthorizationGrant
	err = tx.QueryRow(ctx, `SELECT g.target_group_id,g.endpoint_update_variant,g.placement,g.maximum_lifetime_seconds,t.expires_at
FROM api_token_preauthorization_grants g
JOIN api_tokens t ON t.id=g.token_id
WHERE g.token_id=$1`+grantLock, session.AgentGrant.TokenID).Scan(
		&grant.TargetGroupID, &grant.EndpointUpdateVariant, &grant.Placement, &grant.MaximumLifetimeSeconds, &grant.TokenExpiresAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return AgentPreauthorizationGrant{}, ErrSessionUnavailable
	}
	if err != nil {
		return AgentPreauthorizationGrant{}, err
	}
	grant.TokenExpiresAt = grant.TokenExpiresAt.UTC()
	return grant, nil
}

// RequireAgentEnrolmentProfileGrant is RequireAgentGrant for a use that issues
// an MDM enrolment profile. Beyond the live grant it requires, held through
// commit, the named capability on this exact credential. The principal resolver
// has already required the issuer's active OIDC identity, so a grant never
// outlives the issuer's own authority to issue.
func RequireAgentEnrolmentProfileGrant(ctx context.Context, tx pgx.Tx, session Session) error {
	return requireAgentEnrolmentProfileGrant(ctx, tx, session, true)
}

// RequireEnrolmentProfileIssuer requires that the credential use that issued an
// enrolment profile would still be allowed to: a device may use the profile
// only while its issuing credential holds the grant. With lock set the grant is
// held through commit; a projection passes false.
func RequireEnrolmentProfileIssuer(ctx context.Context, tx pgx.Tx, userID, tokenID, useID uuid.UUID, lock bool) error {
	return requireAgentEnrolmentProfileGrant(ctx, tx, Session{UserID: userID.String(), AgentGrant: &AgentGrant{TokenID: tokenID, UseID: useID, Capability: authz.IdentityManage}}, lock)
}

func requireAgentEnrolmentProfileGrant(ctx context.Context, tx pgx.Tx, session Session, lock bool) error {
	if err := RequireAgentGrant(ctx, tx, session, authz.IdentityManage, lock); err != nil {
		return err
	}
	suffix := ""
	if lock {
		suffix = " FOR SHARE"
	}
	var scope string
	err := tx.QueryRow(ctx, `SELECT scope FROM api_token_scopes WHERE token_id=$1 AND scope=$2`+suffix, session.AgentGrant.TokenID, AgentEnrolmentProfilesScope).Scan(&scope)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrSessionUnavailable
	}
	if err != nil {
		return err
	}
	return nil
}

// RequireActorCapabilityRead checks the actual credential inside the caller's
// read snapshot. The supplied session can identify either a browser or an agent.
func RequireActorCapabilityRead(ctx context.Context, tx pgx.Tx, actor Session, now time.Time, capability authz.Capability) error {
	if actor.SelectedGrant != nil {
		return ErrSessionUnavailable
	}
	if actor.ReadGrant != nil {
		return RequireReadGrant(ctx, tx, actor, capability)
	}
	if actor.AgentGrant != nil {
		return RequireAgentGrant(ctx, tx, actor, capability, false)
	}
	user, eu := canonicalid.Read(actor.UserID)
	sid, es := canonicalid.Read(actor.ID)
	if eu != nil || es != nil || actor.Scope != authz.GeneralSession {
		return ErrSessionUnavailable
	}
	return RequireSessionCapabilityRead(ctx, tx, user, sid, now, capability)
}

// RequireActorSecondaryRead checks an additional read inside an operation
// whose primary authority the caller already checks. For agents, require the
// request's exact admitted use and recheck both capabilities on its live issuer.
// A scoped read token cannot borrow the issuer's other capabilities.
func RequireActorSecondaryRead(ctx context.Context, tx pgx.Tx, actor Session, now time.Time, primary, read authz.Capability, mutation bool) error {
	if actor.SelectedGrant != nil {
		return ErrSessionUnavailable
	}
	if actor.ReadGrant != nil {
		if primary != read {
			return ErrSessionUnavailable
		}
		return RequireReadGrant(ctx, tx, actor, read)
	}
	if actor.AgentGrant == nil {
		user, eu := canonicalid.Read(actor.UserID)
		sid, es := canonicalid.Read(actor.ID)
		if eu != nil || es != nil || actor.Scope != authz.GeneralSession {
			return ErrSessionUnavailable
		}
		return requireSessionRead(ctx, tx, user, sid, now, read, primary)
	}
	admitted, ok := AdmittedAgent(ctx)
	if !ok || primary == "" || actor.ReadGrant != nil || admitted.UserID != actor.UserID || *admitted.AgentGrant != *actor.AgentGrant {
		return ErrSessionUnavailable
	}
	return RequireAgentGrant(ctx, tx, actor, primary, mutation, read)
}

type admittedAgentKey struct{}

// WithAdmittedAgent carries a delegated principal over service interfaces
// that take user and session IDs. The request authenticator supplies it.
func WithAdmittedAgent(ctx context.Context, actor Session) context.Context {
	return context.WithValue(ctx, admittedAgentKey{}, actor)
}

// WithoutAdmittedAgent drops the delegated principal from ctx. Work that
// runs under an authority other than the admitted use (a materialiser applying
// accepted Owner work) uses it so it cannot link a second effect to that use.
//
// It is for the cohort materialiser only (internal/mdm/cohort/choices.go).
// Consumers such as step-up and the FileVault reveal route read AdmittedAgent to refuse delegated calls, so a caller that drops
// the principal would defeat that refusal.
// TestWithoutAdmittedAgentHasOnlyTheMaterialiserCaller enforces the single caller.
func WithoutAdmittedAgent(ctx context.Context) context.Context {
	return context.WithValue(ctx, admittedAgentKey{}, nil)
}

func AdmittedAgent(ctx context.Context) (Session, bool) {
	actor, ok := ctx.Value(admittedAgentKey{}).(Session)
	return actor, ok && actor.AgentGrant != nil && actor.SelectedGrant == nil
}

// ReadActor preserves browser identity for legacy read APIs. An empty session
// ID only denotes delegation when the request authenticator bound the same user.
func ReadActor(ctx context.Context, userID, sessionID string) Session {
	if actor, ok := AdmittedAgent(ctx); ok && actor.UserID == userID && sessionID == "" {
		return actor
	}
	return Session{UserID: userID, ID: sessionID, Scope: GeneralSession}
}

// CheckAdmittedAgent supplements a service's existing browser authorization
// when the request carries a grant admitted by the API router.
func CheckAdmittedAgent(ctx context.Context, tx pgx.Tx, userID string, capability authz.Capability, mutation bool) error {
	actor, delegated := AdmittedAgent(ctx)
	if !delegated {
		return nil
	}
	if actor.UserID != userID {
		return ErrSessionUnavailable
	}
	return RequireAgentGrant(ctx, tx, actor, capability, mutation)
}

// RecordAgentResource links a committed effect to its credential use. Callers
// insert it in the transaction that creates or changes the resource. A use
// holds one row: a request that writes several rows calls this once, naming
// the primary resource.
func RecordAgentResource(ctx context.Context, tx pgx.Tx, resourceID string) error {
	actor, ok := AdmittedAgent(ctx)
	if !ok {
		return nil
	}
	_, err := tx.Exec(ctx, "INSERT INTO api_agent_resource_effects(use_event_id,resource_id) VALUES ($1,$2::uuid)", actor.AgentGrant.UseID, resourceID)
	return err
}
