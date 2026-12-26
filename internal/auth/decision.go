package auth

import (
	"context"
	"errors"
	"math"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
)

func compareUUID(a, b uuid.UUID) int { return slices.Compare(a[:], b[:]) }

func validSystemJob(purpose, opKey string) bool {
	return (purpose == SystemPurposeDynamicAppRemoval && opKey == OpKeyDynamicAppRemoval) ||
		(purpose == SystemPurposeScriptRetry && opKey == OpKeyScriptRetry)
}

func validRequirementClause(req Requirement) bool {
	if len(req.All) == 0 && len(req.Presets) == 0 {
		return false
	}
	for _, capability := range req.All {
		if !authz.ValidCapability(capability) || capability == authz.ManageAuthenticators {
			return false
		}
	}
	for _, preset := range req.Presets {
		if !authz.ValidRole(preset) {
			return false
		}
	}
	return true
}

func assignmentMatchesClause(assignment Assignment, req Requirement) bool {
	if assignment.ID == uuid.Nil {
		return false
	}
	if len(req.Presets) > 0 && !slices.Contains(req.Presets, assignment.Role) {
		return false
	}
	return assignment.Capabilities.HasAll(req.All...)
}

func qualifyAssignments(ctx context.Context, actor Actor, op Operation, checkFresh bool) []uuid.UUID {
	if op.Key == "" || len(op.AnyOf) == 0 {
		return nil
	}
	if actor.SystemJob || actor.Principal.UserID == uuid.Nil || len(actor.Principal.Assignments) == 0 || actor.Purpose != "" {
		return nil
	}
	delegated := actor.TokenUse.Valid
	if !delegated && ctx != nil {
		_, delegated = AdmittedAgent(ctx)
	}
	var qualified []uuid.UUID
	for _, req := range op.AnyOf {
		if !validRequirementClause(req) {
			continue
		}
		if req.PersonOnly && delegated {
			continue
		}
		var clauseMatches []uuid.UUID
		for _, assignment := range actor.Principal.Assignments {
			if assignmentMatchesClause(assignment, req) {
				clauseMatches = append(clauseMatches, assignment.ID)
			}
		}
		if len(clauseMatches) == 0 {
			continue
		}
		if checkFresh && req.Fresh && !delegated {
			if !freshEnough(ctx, true, actor.Principal.oidc.provedAt, actor.Principal.observedAt) {
				continue
			}
		}
		qualified = append(qualified, clauseMatches...)
	}
	if len(qualified) == 0 {
		return nil
	}
	slices.SortFunc(qualified, compareUUID)
	return slices.Compact(qualified)
}

func normalizeTokenGroups(groups []uuid.UUID) (any, bool) {
	if groups == nil {
		return nil, true
	}
	if len(groups) == 0 {
		return []uuid.UUID{}, true
	}
	cleaned := make([]uuid.UUID, 0, len(groups))
	for _, id := range groups {
		if id == uuid.Nil {
			return nil, false
		}
		cleaned = append(cleaned, id)
	}
	slices.SortFunc(cleaned, compareUUID)
	return slices.Compact(cleaned), true
}

func validTarget(target devicescope.Target) (int64, bool) {
	if target.ID == uuid.Nil {
		return 0, false
	}
	switch target.Kind {
	case devicescope.TargetEndpoint, devicescope.TargetEnrolment, devicescope.TargetDevice, devicescope.TargetGroup:
		return 0, true
	case devicescope.TargetGroupRevision:
		if target.Revision == 0 || target.Revision > math.MaxInt64 {
			return 0, false
		}
		return int64(target.Revision), true
	default:
		return 0, false
	}
}

func isSingleDeviceTarget(targets []devicescope.Target) bool {
	if len(targets) != 1 {
		return false
	}
	switch targets[0].Kind {
	case devicescope.TargetEndpoint, devicescope.TargetEnrolment, devicescope.TargetDevice:
		return true
	default:
		return false
	}
}

func isSingleGroupTarget(targets []devicescope.Target) bool {
	if len(targets) != 1 {
		return false
	}
	switch targets[0].Kind {
	case devicescope.TargetGroup, devicescope.TargetGroupRevision:
		return true
	default:
		return false
	}
}

func allGroupTargets(targets []devicescope.Target) bool {
	if len(targets) == 0 {
		return false
	}
	for _, target := range targets {
		if target.Kind != devicescope.TargetGroup && target.Kind != devicescope.TargetGroupRevision {
			return false
		}
	}
	return true
}

// Decide evaluates one Operation and zero or more Targets for actor inside tx.
// Every target requires one complete role assignment supplying all capabilities
// and prerequisites of a matching Requirement clause and covering that target.
// No targets means a global (fleet-wide) check. Missing actors, empty sets,
// invalid clauses or uncovered targets fail closed. Storage errors return an
// error and never Permit.
func Decide(ctx context.Context, tx pgx.Tx, actor Actor, op Operation, targets ...devicescope.Target) (Decision, error) {
	return decideCoverage(ctx, tx, actor, op, nil, targets...)
}

// auditFailure is only for a dispatch audit. Never put an unreadable
// endpoint in Decision.FailedTargets or return its identity to the requester.
func decideCoverage(ctx context.Context, tx pgx.Tx, actor Actor, op Operation, auditFailure *devicescope.Target, targets ...devicescope.Target) (Decision, error) {
	if tx == nil {
		return Decision{Result: Deny}, ErrSessionUnavailable
	}
	if op.Key == "" {
		return Decision{Result: Deny}, nil
	}
	var personArg any
	var idsArg any
	var qualified []uuid.UUID
	var tokenGroupsArg any
	if actor.SystemJob {
		if actor.Principal.UserID != uuid.Nil || len(actor.Principal.Assignments) != 0 ||
			actor.TokenUse.Valid || len(actor.TokenGroups) != 0 ||
			!validSystemJob(actor.Purpose, op.Key) {
			return Decision{Result: Deny}, nil
		}
	} else {
		var ok bool
		tokenGroupsArg, ok = normalizeTokenGroups(actor.TokenGroups)
		if !ok {
			return Decision{Result: Deny}, nil
		}
		qualified = qualifyAssignments(ctx, actor, op, true)
		if len(qualified) == 0 {
			return Decision{Result: Deny}, nil
		}
		personArg = actor.Principal.UserID
		idsArg = qualified
	}
	return decideQualified(ctx, tx, actor, personArg, idsArg, qualified, tokenGroupsArg, auditFailure, targets...)
}

func qualifyingStructuralOwner(principal Principal, qualified []uuid.UUID) (uuid.UUID, bool) {
	var best uuid.UUID
	found := false
	for _, assignment := range principal.Assignments {
		if !authz.IsStructuralOwner(assignment.Role) || !slices.Contains(qualified, assignment.ID) {
			continue
		}
		if !found || compareUUID(assignment.ID, best) < 0 {
			best = assignment.ID
			found = true
		}
	}
	return best, found
}

func decideQualified(ctx context.Context, tx pgx.Tx, actor Actor, personArg, idsArg any, qualified []uuid.UUID, tokenGroupsArg any, auditFailure *devicescope.Target, targets ...devicescope.Target) (Decision, error) {
	ownerAssignmentID, isFleetOwner := uuid.Nil, false
	if !actor.SystemJob && actor.TokenGroups == nil {
		ownerAssignmentID, isFleetOwner = qualifyingStructuralOwner(actor.Principal, qualified)
	}
	if len(targets) == 0 || (len(targets) == 1 && targets[0].Kind == devicescope.TargetNone) {
		if isFleetOwner {
			return Decision{
				Result:    Permit,
				Qualified: qualified,
				Evidence: []Evidence{{
					Target:     devicescope.Target{Kind: devicescope.TargetNone},
					Assignment: uuid.NullUUID{UUID: ownerAssignmentID, Valid: true},
					TokenUse:   actor.TokenUse,
				}},
			}, nil
		}
		var assignmentID uuid.NullUUID
		err := tx.QueryRow(ctx, `SELECT a.assignment_id
FROM public.access_rows($1::uuid, $2::uuid[], $3::boolean, $4::uuid[]) AS a
WHERE a.fleet
ORDER BY a.assignment_id NULLS FIRST
LIMIT 1`, personArg, idsArg, actor.SystemJob, tokenGroupsArg).Scan(&assignmentID)
		if errors.Is(err, pgx.ErrNoRows) {
			return Decision{Result: Deny, Qualified: qualified}, nil
		}
		if err != nil {
			return Decision{Result: Deny}, err
		}
		return Decision{
			Result:    Permit,
			Qualified: qualified,
			Evidence: []Evidence{{
				Target:     devicescope.Target{Kind: devicescope.TargetNone},
				Assignment: assignmentID,
				TokenUse:   actor.TokenUse,
			}},
		}, nil
	}

	kinds := make([]string, len(targets))
	ids := make([]uuid.UUID, len(targets))
	revisions := make([]int64, len(targets))
	hasGroupTarget := false
	for i, target := range targets {
		rev, ok := validTarget(target)
		if !ok {
			return Decision{Result: Deny, Qualified: qualified}, nil
		}
		if target.Kind == devicescope.TargetGroup || target.Kind == devicescope.TargetGroupRevision {
			hasGroupTarget = true
		}
		kinds[i] = string(target.Kind)
		ids[i] = target.ID
		revisions[i] = rev
	}
	if isFleetOwner && !hasGroupTarget {
		evidence := make([]Evidence, len(targets))
		for i, target := range targets {
			evidence[i] = Evidence{
				Target:     target,
				Assignment: uuid.NullUUID{UUID: ownerAssignmentID, Valid: true},
				TokenUse:   actor.TokenUse,
			}
		}
		return Decision{Result: Permit, Qualified: qualified, Evidence: evidence}, nil
	}

	rows, err := tx.Query(ctx, `SELECT
	CASE req.kind
		WHEN 'endpoint' THEN public.access_endpoint($1::uuid, $2::uuid[], $3::boolean, $4::uuid[], req.target_id)
		WHEN 'enrolment' THEN public.access_enrolment($1::uuid, $2::uuid[], $3::boolean, $4::uuid[], req.target_id)
		WHEN 'device' THEN public.access_endpoint($1::uuid, $2::uuid[], $3::boolean, $4::uuid[], req.target_id)
			OR public.access_enrolment($1::uuid, $2::uuid[], $3::boolean, $4::uuid[], req.target_id)
		WHEN 'group' THEN public.access_group($1::uuid, $2::uuid[], $3::boolean, $4::uuid[], req.target_id, NULL::bigint)
		WHEN 'group-revision' THEN req.target_revision > 0 AND public.access_group($1::uuid, $2::uuid[], $3::boolean, $4::uuid[], req.target_id, req.target_revision)
		ELSE false
	END AS admitted,
	ev.assignment_id,
	ev.group_id,
	COALESCE(ev.published_revision, 0)
FROM unnest($5::text[], $6::uuid[], $7::bigint[]) WITH ORDINALITY AS req(kind, target_id, target_revision, ord)
LEFT JOIN LATERAL (
	SELECT cov.assignment_id, cov.group_id, cov.published_revision
	FROM (
		SELECT a.assignment_id, NULL::uuid AS group_id,
			CASE WHEN req.kind = 'group' THEN COALESCE((SELECT g.current_revision FROM public.device_groups g WHERE g.id = req.target_id), 0)
			     WHEN req.kind = 'group-revision' THEN req.target_revision
			     ELSE 0 END AS published_revision
		FROM public.access_rows($1::uuid, $2::uuid[], $3::boolean, $4::uuid[]) a
		WHERE a.fleet
		UNION ALL
		SELECT a.assignment_id, g.id AS group_id,
			CASE WHEN req.kind = 'group-revision' THEN req.target_revision ELSE g.current_revision END AS published_revision
		FROM public.access_rows($1::uuid, $2::uuid[], $3::boolean, $4::uuid[]) a
		JOIN public.device_groups g ON g.id = a.group_id
		WHERE NOT a.fleet AND (
			(req.kind IN ('endpoint', 'device') AND EXISTS (
				SELECT 1 FROM public.device_group_memberships m
				WHERE m.group_id = g.id AND m.revision = g.current_revision AND m.endpoint_id = req.target_id
			))
			OR (req.kind IN ('enrolment', 'device') AND (
				EXISTS (
					SELECT 1 FROM public.device_group_enrolment_memberships m
					WHERE m.group_id = g.id AND m.revision = g.current_revision AND m.enrolment_id = req.target_id
				)
				OR EXISTS (
					SELECT 1 FROM public.mdm_enrolments e
					JOIN public.mdm_agent_device_correlations c ON c.device_channel_id = e.device_channel_id
					JOIN public.device_group_memberships m
						ON m.group_id = g.id AND m.revision = g.current_revision AND m.endpoint_id = c.agent_device_id
					WHERE e.id = req.target_id AND c.status = 'verified'
				)
			))
			OR (req.kind IN ('group', 'group-revision') AND g.id = req.target_id)
		)
	) cov
	ORDER BY cov.assignment_id NULLS FIRST, cov.group_id NULLS FIRST
	LIMIT 1
) ev ON true
ORDER BY req.ord`, personArg, idsArg, actor.SystemJob, tokenGroupsArg, kinds, ids, revisions)
	if err != nil {
		return Decision{Result: Deny}, err
	}
	defer rows.Close()

	evidence := make([]Evidence, 0, len(targets))
	var failed []devicescope.Target
	allAdmitted := true
	idx := 0
	for rows.Next() {
		if idx >= len(targets) {
			return Decision{Result: Deny}, errors.New("access decision returned unexpected rows")
		}
		var admitted bool
		var assignmentID, groupID uuid.NullUUID
		var publishedRevision int64
		if err := rows.Scan(&admitted, &assignmentID, &groupID, &publishedRevision); err != nil {
			return Decision{Result: Deny}, err
		}
		if !admitted {
			allAdmitted = false
			failed = append(failed, targets[idx])
		}
		evidence = append(evidence, Evidence{
			Target:            targets[idx],
			Assignment:        assignmentID,
			Group:             groupID,
			TokenUse:          actor.TokenUse,
			PublishedRevision: publishedRevision,
		})
		idx++
	}
	if err := rows.Err(); err != nil {
		return Decision{Result: Deny}, err
	}
	if idx != len(targets) {
		return Decision{Result: Deny}, errors.New("access decision returned incomplete rows")
	}
	if allAdmitted {
		return Decision{Result: Permit, Qualified: qualified, Evidence: evidence}, nil
	}
	if auditFailure != nil {
		*auditFailure = failed[0]
		return Decision{Result: Deny, Qualified: qualified}, nil
	}
	if !actor.SystemJob {
		readable, err := ReadableTargets(ctx, tx, actor, targets...)
		if err != nil {
			return Decision{Result: Deny}, err
		}
		if !readable {
			if isSingleDeviceTarget(targets) || isSingleGroupTarget(targets) {
				return Decision{Result: Invisible, Qualified: qualified}, nil
			}
			return Decision{Result: Deny, Qualified: qualified}, nil
		}
		return Decision{Result: Deny, Qualified: qualified, FailedTargets: failed}, nil
	}
	return Decision{Result: Deny, Qualified: qualified}, nil
}

// ReadableTargets reports whether actor holds a complete fleet.read assignment
// (or device-groups.read when checking group targets) covering every target.
// Callers use this before naming failing targets in a batch refusal so hidden
// and missing targets remain indistinguishable.
func ReadableTargets(ctx context.Context, tx pgx.Tx, actor Actor, targets ...devicescope.Target) (bool, error) {
	if tx == nil || len(targets) == 0 {
		return false, nil
	}
	readOp := OperationFor("access.readable-target", authz.FleetRead)
	if allGroupTargets(targets) {
		readOp = Operation{
			Key: "access.readable-group-target",
			AnyOf: []Requirement{
				{All: []authz.Capability{authz.DeviceGroupsRead}},
				{All: []authz.Capability{authz.FleetRead}},
			},
		}
	}
	qualified := qualifyAssignments(ctx, actor, readOp, false)
	if len(qualified) == 0 {
		return false, nil
	}
	tokenGroupsArg, ok := normalizeTokenGroups(actor.TokenGroups)
	if !ok {
		return false, nil
	}
	kinds := make([]string, len(targets))
	ids := make([]uuid.UUID, len(targets))
	revisions := make([]int64, len(targets))
	for i, target := range targets {
		rev, valid := validTarget(target)
		if !valid {
			return false, nil
		}
		kinds[i] = string(target.Kind)
		ids[i] = target.ID
		revisions[i] = rev
	}
	var allReadable bool
	err := tx.QueryRow(ctx, `SELECT COALESCE(bool_and(
	CASE req.kind
		WHEN 'endpoint' THEN public.access_endpoint($1::uuid, $2::uuid[], false, $3::uuid[], req.target_id)
		WHEN 'enrolment' THEN public.access_enrolment($1::uuid, $2::uuid[], false, $3::uuid[], req.target_id)
		WHEN 'device' THEN public.access_endpoint($1::uuid, $2::uuid[], false, $3::uuid[], req.target_id)
			OR public.access_enrolment($1::uuid, $2::uuid[], false, $3::uuid[], req.target_id)
		WHEN 'group' THEN public.access_group($1::uuid, $2::uuid[], false, $3::uuid[], req.target_id, NULL::bigint)
		WHEN 'group-revision' THEN req.target_revision > 0 AND public.access_group($1::uuid, $2::uuid[], false, $3::uuid[], req.target_id, req.target_revision)
		ELSE false
	END
), false)
FROM unnest($4::text[], $5::uuid[], $6::bigint[]) AS req(kind, target_id, target_revision)`,
		actor.Principal.UserID, qualified, tokenGroupsArg, kinds, ids, revisions).Scan(&allReadable)
	return allReadable, err
}

// AnyReadableTargets reports whether actor holds a complete read assignment
// covering at least one of targets. Stored-object mutation services use it to
// distinguish an invisible object (404, zero visible targets) from a visible
// object whose full target set the caller cannot mutate (403).
func AnyReadableTargets(ctx context.Context, tx pgx.Tx, actor Actor, targets ...devicescope.Target) (bool, error) {
	if tx == nil || len(targets) == 0 {
		return false, nil
	}
	readOp := Operation{
		Key: "access.any-readable-target",
		AnyOf: []Requirement{
			{All: []authz.Capability{authz.OperationsRead}},
			{All: []authz.Capability{authz.FleetRead}},
		},
	}
	if allGroupTargets(targets) {
		readOp = Operation{
			Key: "access.any-readable-group-target",
			AnyOf: []Requirement{
				{All: []authz.Capability{authz.DeviceGroupsRead}},
				{All: []authz.Capability{authz.FleetRead}},
			},
		}
	}
	qualified := qualifyAssignments(ctx, actor, readOp, false)
	if len(qualified) == 0 {
		return false, nil
	}
	tokenGroupsArg, ok := normalizeTokenGroups(actor.TokenGroups)
	if !ok {
		return false, nil
	}
	kinds := make([]string, len(targets))
	ids := make([]uuid.UUID, len(targets))
	revisions := make([]int64, len(targets))
	for i, target := range targets {
		rev, valid := validTarget(target)
		if !valid {
			return false, nil
		}
		kinds[i] = string(target.Kind)
		ids[i] = target.ID
		revisions[i] = rev
	}
	var anyReadable bool
	err := tx.QueryRow(ctx, `SELECT COALESCE(bool_or(
	CASE req.kind
		WHEN 'endpoint' THEN public.access_endpoint($1::uuid, $2::uuid[], false, $3::uuid[], req.target_id)
		WHEN 'enrolment' THEN public.access_enrolment($1::uuid, $2::uuid[], false, $3::uuid[], req.target_id)
		WHEN 'device' THEN public.access_endpoint($1::uuid, $2::uuid[], false, $3::uuid[], req.target_id)
			OR public.access_enrolment($1::uuid, $2::uuid[], false, $3::uuid[], req.target_id)
		WHEN 'group' THEN public.access_group($1::uuid, $2::uuid[], false, $3::uuid[], req.target_id, NULL::bigint)
		WHEN 'group-revision' THEN req.target_revision > 0 AND public.access_group($1::uuid, $2::uuid[], false, $3::uuid[], req.target_id, req.target_revision)
		ELSE false
	END
), false)
FROM unnest($4::text[], $5::uuid[], $6::bigint[]) AS req(kind, target_id, target_revision)`,
		actor.Principal.UserID, qualified, tokenGroupsArg, kinds, ids, revisions).Scan(&anyReadable)
	return anyReadable, err
}

// QualifyForList returns the sorted, distinct assignment IDs qualifying for op
// so list queries can evaluate access_rows once per request. It denies before
// querying when no complete role assignment matches.
func QualifyForList(ctx context.Context, tx pgx.Tx, actor Actor, op Operation) ([]uuid.UUID, error) {
	if tx == nil || op.Key == "" {
		return nil, ErrSessionUnavailable
	}
	if actor.SystemJob {
		if actor.Principal.UserID != uuid.Nil || len(actor.Principal.Assignments) != 0 ||
			actor.TokenUse.Valid || len(actor.TokenGroups) != 0 ||
			!validSystemJob(actor.Purpose, op.Key) {
			return nil, ErrSessionUnavailable
		}
		return nil, nil
	}
	if _, ok := normalizeTokenGroups(actor.TokenGroups); !ok {
		return nil, ErrSessionUnavailable
	}
	qualified := qualifyAssignments(ctx, actor, op, true)
	if len(qualified) == 0 {
		return nil, ErrSessionUnavailable
	}
	return qualified, nil
}

// AccessRestricted reports whether the qualifying assignment set is restricted
// (true) or includes at least one fleet-wide complete assignment (false).
func AccessRestricted(ctx context.Context, tx pgx.Tx, actor Actor, qualified []uuid.UUID) (bool, error) {
	if tx == nil {
		return true, ErrSessionUnavailable
	}
	if actor.SystemJob {
		if actor.Principal.UserID != uuid.Nil || len(actor.Principal.Assignments) != 0 ||
			actor.TokenUse.Valid || len(actor.TokenGroups) != 0 {
			return true, nil
		}
		var restricted bool
		err := tx.QueryRow(ctx, `SELECT public.access_restricted(NULL::uuid, NULL::uuid[], true, NULL::uuid[])`).Scan(&restricted)
		return restricted, err
	}
	if actor.Principal.UserID == uuid.Nil || len(qualified) == 0 {
		return true, nil
	}
	if actor.TokenGroups == nil {
		if _, ok := qualifyingStructuralOwner(actor.Principal, qualified); ok {
			return false, nil
		}
	}
	tokenGroupsArg, ok := normalizeTokenGroups(actor.TokenGroups)
	if !ok {
		return true, nil
	}
	var restricted bool
	err := tx.QueryRow(ctx, `SELECT public.access_restricted($1::uuid, $2::uuid[], false, $3::uuid[])`,
		actor.Principal.UserID, qualified, tokenGroupsArg).Scan(&restricted)
	return restricted, err
}

// ResolveActorForSession resolves the live Actor (browser session, agent grant
// issuer or read-scoped token issuer) inside tx so list and detail services
// never pass NULL actors to access_* SQL functions.
func ResolveActorForSession(ctx context.Context, tx pgx.Tx, session Session, now time.Time, capability authz.Capability, mode LockMode) (Actor, error) {
	if tx == nil || session.SelectedGrant != nil || !authz.ValidCapability(capability) {
		return Actor{}, ErrSessionUnavailable
	}
	if session.ReadGrant != nil {
		if err := RequireReadGrant(ctx, tx, session, capability); err != nil {
			return Actor{}, err
		}
		userID, err := canonicalid.Read(session.UserID)
		if err != nil {
			return Actor{}, ErrSessionUnavailable
		}
		principal, err := ResolveActiveUserPrincipal(ctx, tx, userID, LockNone)
		if err != nil {
			return Actor{}, err
		}
		return Actor{
			Principal: principal,
			TokenUse:  uuid.NullUUID{UUID: session.ReadGrant.UseID, Valid: session.ReadGrant.UseID != uuid.Nil},
		}, nil
	}
	if session.AgentGrant != nil {
		if err := RequireAgentGrant(ctx, tx, session, capability, mode != LockNone); err != nil {
			return Actor{}, err
		}
		userID, err := canonicalid.Read(session.UserID)
		if err != nil {
			return Actor{}, ErrSessionUnavailable
		}
		lock := LockNone
		if mode != LockNone {
			lock = LockShare
		}
		principal, err := ResolveActiveUserPrincipal(ctx, tx, userID, lock)
		if err != nil {
			return Actor{}, err
		}
		principal.restrictToAgentGrants()
		if len(principal.Assignments) == 0 {
			return Actor{}, ErrSessionUnavailable
		}
		return Actor{
			Principal: principal,
			TokenUse:  session.AgentUseID(),
		}, nil
	}
	userID, err := canonicalid.Read(session.UserID)
	sessionID, sessionErr := canonicalid.Read(session.ID)
	if err != nil || sessionErr != nil || session.Scope != GeneralSession {
		return Actor{}, ErrSessionUnavailable
	}
	principal, err := ResolveSessionPrincipal(ctx, tx, userID, sessionID, now, mode)
	if err != nil {
		return Actor{}, err
	}
	return Actor{Principal: principal}, nil
}

// Only freshly resolved principals may be filtered in place.
func (p *Principal) restrictToAgentGrants() {
	p.Assignments = slices.DeleteFunc(p.Assignments, func(a Assignment) bool {
		return !authz.CanIssueAgentGrant(a.Role)
	})
}

// combineOperationFor intersects a context-carried Operation with an
// explicitly required capability from a Require* helper so a caller never drops
// either the route's operation clauses or the service's capability requirement.
func combineOperationFor(ctx context.Context, capability authz.Capability, fresh bool) (Operation, []devicescope.Target, bool) {
	op, targets, hasOp := OperationFromContext(ctx)
	if !hasOp || op.Key == "" || len(op.AnyOf) == 0 {
		return Operation{
			Key:   "capability." + string(capability),
			AnyOf: []Requirement{{All: []authz.Capability{capability}, Fresh: fresh}},
		}, nil, false
	}
	clauses := make([]Requirement, 0, len(op.AnyOf))
	for _, req := range op.AnyOf {
		all := slices.Clone(req.All)
		if !slices.Contains(all, capability) {
			all = append(all, capability)
		}
		clauses = append(clauses, Requirement{
			All:        all,
			Presets:    slices.Clone(req.Presets),
			PersonOnly: req.PersonOnly,
			Fresh:      fresh,
		})
	}
	return Operation{Key: op.Key, AnyOf: clauses}, targets, true
}

func decidePrincipalCapability(ctx context.Context, tx pgx.Tx, principal Principal, tokenUse uuid.NullUUID, capability authz.Capability, fresh bool, prerequisites ...authz.Capability) (bool, error) {
	actor := Actor{Principal: principal, TokenUse: tokenUse}
	op, targets, hasOp := combineOperationFor(ctx, capability, fresh)
	for i := range op.AnyOf {
		op.AnyOf[i].All = append(op.AnyOf[i].All, prerequisites...)
	}
	qualified, err := QualifyForList(ctx, tx, actor, op)
	if errors.Is(err, ErrSessionUnavailable) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !hasOp || (len(targets) == 0 && devicescope.Narrowed(ctx)) {
		return true, nil
	}
	restricted, err := AccessRestricted(ctx, tx, actor, qualified)
	if err != nil {
		return false, err
	}
	if !restricted {
		// A fleet-wide complete assignment covers every device and group in
		// the fleet; let the handler return 404 when a named target does not
		// exist rather than refusing with 403 at the capability check.
		return true, nil
	}
	decision, err := Decide(ctx, tx, actor, op, targets...)
	if err != nil {
		return false, err
	}
	return decision.Result == Permit, nil
}

// HasCompleteCapability reports whether at least one assignment on p holds all
// listed capabilities. Used for read-only projection hints when no target
// evaluation is required; service authorization decisions must use Decide.
func (p Principal) HasCompleteCapability(capabilities ...authz.Capability) bool {
	if len(capabilities) == 0 {
		return false
	}
	for _, assignment := range p.Assignments {
		if assignment.ID != uuid.Nil && assignment.Capabilities.HasAll(capabilities...) {
			return true
		}
	}
	return false
}

// HasFleetCapability reports whether at least one unrestricted (fleet-wide)
// assignment on principal holds all listed capabilities, checked through Decide
// inside tx.
func HasFleetCapability(ctx context.Context, tx pgx.Tx, principal Principal, capabilities ...authz.Capability) (bool, error) {
	if tx == nil || len(capabilities) == 0 {
		return false, nil
	}
	decision, err := Decide(ctx, tx, Actor{Principal: principal}, OperationFor("fleet.capability", capabilities...))
	if err != nil {
		return false, err
	}
	return decision.Result == Permit, nil
}

// HasPreset reports whether at least one assignment on p holds one of presets
// (and every listed capability, if any).
func (p Principal) HasPreset(presets []authz.Role, capabilities ...authz.Capability) bool {
	if len(presets) == 0 {
		return false
	}
	for _, assignment := range p.Assignments {
		if assignment.ID != uuid.Nil && slices.Contains(presets, assignment.Role) && assignment.Capabilities.HasAll(capabilities...) {
			return true
		}
	}
	return false
}
