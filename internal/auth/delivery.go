package auth

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

const (
	deliveryEntryCap      = 100 * time.Millisecond
	deliveryRetryMinPause = 10 * time.Millisecond
	deliveryRetryMaxPause = 50 * time.Millisecond
)

// Handoff is the outcome of CheckDelivery at device handoff or scheduled
// dispatch.
type Handoff uint8

const (
	Defer Handoff = iota
	Allow
	Close
)

// Pending describes one queued work entry awaiting delivery or dispatch
// recheck.
type Pending struct {
	RequestID, UserID uuid.UUID
	TokenUse          uuid.NullUUID
	Operation         Operation
	// FleetCapability is a fleet-wide prerequisite on the same grant, such as
	// changing a software source as part of an otherwise targeted install.
	FleetCapability authz.Capability
	// LockRequesterForUpdate takes a nested writer's required lock strength
	// at the normal requester lock position.
	LockRequesterForUpdate bool
	Target                 devicescope.Target
	// AdditionalEndpoints belong to the same indivisible dispatch as Target.
	// All must be covered; the audit names the first failure or Target on success.
	AdditionalEndpoints []uuid.UUID
	ExpiresAt           time.Time
	SystemPurpose       string
}

// Delivery is the decision returned by CheckDelivery, including the closed
// reason and the matching assignment/group/approval/token evidence.
type Delivery struct {
	Result   Handoff
	Reason   string
	Evidence Evidence
}

// DeliveryProductCheck runs a per-product check (such as script approval or
// package offer validation) inside the same entry savepoint before CheckDelivery
// commits the savepoint and keeps the acquired share locks through outer commit.
type DeliveryProductCheck func(ctx context.Context, tx pgx.Tx, actor Actor, decision Delivery) (Delivery, error)

// CheckDelivery rechecks authority, credential use, expiry and current
// published group membership inside an entry savepoint using non-blocking locks
// (NOWAIT), bounded to the earlier of deadline and 100 ms from entry.
//
// On lock contention (SQLSTATE 55P03) it rolls back the entry savepoint and
// retries at most once after 10 to 50 ms jitter if time remains. On exhaustion,
// timeout or storage unavailability it rolls back the savepoint, increments
// brewmdm.delivery.deferred once with reason busy, timeout or unavailable, and
// returns Defer without aborting the outer transaction. Failure to open or
// recover the savepoint returns an error so the caller aborts the fetch.
func CheckDelivery(ctx context.Context, tx pgx.Tx, p Pending, deadline time.Time) (Delivery, error) {
	return CheckDeliveryWith(ctx, tx, p, deadline, nil)
}

// CheckDeliveryWith behaves like CheckDelivery and runs extra inside the same
// savepoint when the base authority and scope check permits delivery.
func CheckDeliveryWith(ctx context.Context, tx pgx.Tx, p Pending, deadline time.Time, extra DeliveryProductCheck) (result Delivery, err error) {
	if ctx == nil || tx == nil {
		obs.RecordDeliveryDeferred(ctx, obs.DeliveryDeferredUnavailable)
		return Delivery{Result: Defer, Reason: string(obs.DeliveryDeferredUnavailable)}, ErrSessionUnavailable
	}
	if p.Operation.Key == "" {
		return Delivery{
			Result:   Close,
			Reason:   string(audit.AccessDeliveryRequesterEnded),
			Evidence: Evidence{Target: p.Target, TokenUse: p.TokenUse},
		}, nil
	}
	if p.Target.Kind != devicescope.TargetNone {
		if _, ok := validTarget(p.Target); !ok {
			return Delivery{
				Result:   Close,
				Reason:   string(audit.AccessDeliveryRequesterEnded),
				Evidence: Evidence{Target: p.Target, TokenUse: p.TokenUse},
			}, nil
		}
	}

	entryCap := deliveryEntryCap
	if fixture := deliveryFixtureFrom(ctx); fixture != nil {
		entryCap = fixtureEntryCap
		defer fixture.record(&result)
	}
	entryDeadline := time.Now().Add(entryCap)
	if !deadline.IsZero() && deadline.Before(entryDeadline) {
		entryDeadline = deadline
	}
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(entryDeadline) {
		entryDeadline = ctxDeadline
	}

	for attempt := range 2 {
		if ctx.Err() != nil {
			obs.RecordDeliveryDeferred(ctx, obs.DeliveryDeferredTimeout)
			return Delivery{Result: Defer, Reason: string(obs.DeliveryDeferredTimeout)}, nil
		}
		remaining := time.Until(entryDeadline)
		if remaining <= 0 {
			obs.RecordDeliveryDeferred(ctx, obs.DeliveryDeferredTimeout)
			return Delivery{Result: Defer, Reason: string(obs.DeliveryDeferredTimeout)}, nil
		}

		decision, deferReason, retryable, err := checkDeliveryAttempt(ctx, tx, p, entryDeadline, extra)
		if err != nil {
			// Unrecoverable savepoint/transaction error aborts the fetch.
			return Delivery{}, err
		}
		if decision.Result != Defer {
			return decision, nil
		}
		if retryable && attempt == 0 {
			// #nosec G404 -- retry jitter, not a security value.
			pause := deliveryRetryMinPause + rand.N(deliveryRetryMaxPause-deliveryRetryMinPause+1)
			if time.Until(entryDeadline) > pause {
				timer := time.NewTimer(pause)
				select {
				case <-ctx.Done():
					timer.Stop()
					obs.RecordDeliveryDeferred(ctx, obs.DeliveryDeferredTimeout)
					return Delivery{Result: Defer, Reason: string(obs.DeliveryDeferredTimeout)}, nil
				case <-timer.C:
				}
				continue
			}
		}
		obs.RecordDeliveryDeferred(ctx, deferReason)
		return Delivery{Result: Defer, Reason: string(deferReason)}, nil
	}
	obs.RecordDeliveryDeferred(ctx, obs.DeliveryDeferredBusy)
	return Delivery{Result: Defer, Reason: string(obs.DeliveryDeferredBusy)}, nil
}

func checkDeliveryAttempt(ctx context.Context, tx pgx.Tx, p Pending, deadline time.Time, extra DeliveryProductCheck) (Delivery, obs.DeliveryDeferralReason, bool, error) {
	sp, err := tx.Begin(ctx)
	if err != nil {
		return Delivery{}, obs.DeliveryDeferredUnavailable, false, err
	}
	rollbackDefer := func(reason obs.DeliveryDeferralReason, retryable bool) (Delivery, obs.DeliveryDeferralReason, bool, error) {
		if rbErr := sp.Rollback(ctx); rbErr != nil {
			return Delivery{}, obs.DeliveryDeferredUnavailable, false, rbErr
		}
		return Delivery{Result: Defer, Reason: string(reason)}, reason, retryable, nil
	}
	classifyErr := func(opErr error) (Delivery, obs.DeliveryDeferralReason, bool, error) {
		reason, retryable := classifyDeliveryError(ctx, opErr)
		return rollbackDefer(reason, retryable)
	}

	// Keep the outer context on the connection. Entry timeouts must be
	// recoverable server errors, not client cancellations that close pgx.
	var prevTimeout string
	var dbNow time.Time
	budgetMS := time.Until(deadline).Milliseconds()
	if budgetMS <= 0 {
		return rollbackDefer(obs.DeliveryDeferredTimeout, false)
	}
	// Install the budget before the lock statements in the same exchange.
	// Each statement still gets a fresh read-committed snapshot.
	var batch pgx.Batch
	batch.Queue(`WITH prior AS MATERIALIZED (SELECT current_setting('statement_timeout') AS timeout)
		SELECT timeout, clock_timestamp(), set_config('statement_timeout', $1, true) FROM prior`, fmt.Sprintf("%dms", budgetMS)).QueryRow(func(row pgx.Row) error {
		var at time.Time
		if err := row.Scan(&prevTimeout, &at, nil); err != nil {
			return err
		}
		dbNow = at
		return nil
	})

	var credentialExpiry time.Time
	commitDecision := func(d Delivery) (Delivery, obs.DeliveryDeferralReason, bool, error) {
		if time.Until(deadline) <= 0 {
			return rollbackDefer(obs.DeliveryDeferredTimeout, false)
		}
		var now time.Time
		if err := sp.QueryRow(ctx, `SELECT clock_timestamp(), set_config('statement_timeout', $1, true)`, pgx.QueryExecModeExec, prevTimeout).Scan(&now, nil); err != nil {
			return classifyErr(err)
		}
		if d.Result == Allow && !credentialExpiry.IsZero() && !credentialExpiry.After(now) {
			d.Result, d.Reason = Close, string(audit.AccessDeliveryCredentialEnded)
		}
		if !p.ExpiresAt.IsZero() && !p.ExpiresAt.After(now) {
			d.Result, d.Reason = Close, string(audit.AccessDeliveryExpired)
		}
		if err := sp.Commit(ctx); err != nil {
			return Delivery{}, obs.DeliveryDeferredUnavailable, false, err
		}
		return d, "", false, nil
	}

	// Decide reads membership in a later statement under the lease.
	var principal Principal
	var tokenRecord deliveryTokenRecord
	var state string
	var removed, activeIdentity bool
	batch.Queue(`SELECT singleton FROM group_protected_target_lease WHERE singleton FOR SHARE NOWAIT`).QueryRow(func(row pgx.Row) error {
		return row.Scan(nil)
	})
	if p.SystemPurpose == "" && p.UserID != uuid.Nil {
		// Scope writers lock the subject user for update. Holding this row
		// and the group lease pins both scope and publication through commit.
		var user *pgx.QueuedQuery
		if p.LockRequesterForUpdate {
			user = batch.Queue(`SELECT state, removed_at IS NOT NULL FROM users WHERE id=$1 FOR UPDATE NOWAIT`, p.UserID)
		} else {
			user = batch.Queue(`SELECT state, removed_at IS NOT NULL FROM users WHERE id=$1 FOR SHARE NOWAIT`, p.UserID)
		}
		user.QueryRow(func(row pgx.Row) error {
			err := row.Scan(&state, &removed)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil // No role: close below rather than defer a missing requester.
			}
			return err
		})
		// Lock every custom role before reading capabilities in the next
		// statement, without spending a round trip per assignment.
		batch.Queue(`SELECT cr.id FROM custom_roles cr JOIN access_assignments a ON a.custom_role_id=cr.id
 WHERE a.user_id=$1 ORDER BY cr.id FOR SHARE OF cr NOWAIT`, p.UserID)
		batch.Queue(`SELECT `+assignmentFields+`, `+activeOIDCActorSQL+`
 FROM (SELECT $1::uuid AS user_id) requester
 JOIN users user_record ON user_record.id=requester.user_id`+assignmentJoin, p.UserID).Query(func(rows pgx.Rows) error {
			var err error
			principal, err = collectPrincipal(ctx, sp, rows, &p.UserID, LockNone, &activeIdentity)
			if errors.Is(err, ErrSessionUnavailable) {
				return nil
			}
			return err
		})
		if p.TokenUse.Valid {
			queueDeliveryToken(&batch, p, &tokenRecord)
		}
	}
	batchErr := sp.SendBatch(ctx, &batch).Close()
	// The first result can prove expiry even when a later NOWAIT lock
	// failed. Roll back the speculative reads, locks and timeout before
	// reporting expiry; a failed rollback must still abort the fetch.
	if !dbNow.IsZero() && !p.ExpiresAt.IsZero() && !p.ExpiresAt.After(dbNow) {
		if time.Until(deadline) <= 0 {
			return rollbackDefer(obs.DeliveryDeferredTimeout, false)
		}
		if err := sp.Rollback(ctx); err != nil {
			return Delivery{}, obs.DeliveryDeferredUnavailable, false, err
		}
		return Delivery{
			Result:   Close,
			Reason:   string(audit.AccessDeliveryExpired),
			Evidence: Evidence{Target: p.Target, TokenUse: p.TokenUse},
		}, "", false, nil
	}
	if batchErr != nil {
		return classifyErr(batchErr)
	}

	var actor Actor
	if p.SystemPurpose != "" {
		if p.UserID != uuid.Nil || p.TokenUse.Valid || !validSystemJob(p.SystemPurpose, p.Operation.Key) {
			return commitDecision(Delivery{
				Result:   Close,
				Reason:   string(audit.AccessDeliveryRequesterEnded),
				Evidence: Evidence{Target: p.Target},
			})
		}
		actor = SystemJobActor(p.SystemPurpose)
	} else {
		if p.UserID == uuid.Nil || state != "active" || removed || len(principal.Assignments) == 0 || !activeIdentity {
			return commitDecision(Delivery{
				Result:   Close,
				Reason:   string(audit.AccessDeliveryRequesterEnded),
				Evidence: Evidence{Target: p.Target, TokenUse: p.TokenUse},
			})
		}

		actor = Actor{Principal: principal, TokenUse: p.TokenUse}
		if p.TokenUse.Valid {
			actor, credentialExpiry, err = tokenRecord.actor(p, principal)
			if errors.Is(err, ErrSessionUnavailable) || (err == nil && !credentialExpiry.After(dbNow)) {
				return commitDecision(Delivery{
					Result:   Close,
					Reason:   string(audit.AccessDeliveryCredentialEnded),
					Evidence: Evidence{Target: p.Target, TokenUse: p.TokenUse},
				})
			}
			if err != nil {
				return classifyErr(err)
			}
		}
		if len(qualifyAssignments(ctx, actor, p.Operation, false)) == 0 {
			return commitDecision(Delivery{
				Result:   Close,
				Reason:   string(audit.AccessDeliveryRequesterEnded),
				Evidence: Evidence{Target: p.Target, TokenUse: p.TokenUse},
			})
		}
	}

	// An endpoint grant can never supply a missing fleet-wide prerequisite.
	// Decide that first: a slow or unavailable membership lookup must not
	// defer a request whose requester is already known to lack authority.
	if p.FleetCapability != "" {
		actor.Principal.Assignments = slices.DeleteFunc(actor.Principal.Assignments, func(a Assignment) bool {
			return a.Limited || !a.Capabilities.Has(p.FleetCapability)
		})
		fleet, err := Decide(ctx, sp, actor, p.Operation)
		if err != nil {
			return classifyErr(err)
		}
		if actor.SystemJob || fleet.Result != Permit {
			return commitDecision(Delivery{
				Result: Close, Reason: string(audit.AccessDeliveryRequesterEnded),
				Evidence: Evidence{Target: p.Target, TokenUse: p.TokenUse},
			})
		}
	}

	// Re-read published group membership in a later statement under the held lease.
	var targets []devicescope.Target
	failed := p.Target
	var decision Decision
	if len(p.AdditionalEndpoints) == 0 {
		if p.Target.Kind != devicescope.TargetNone {
			targets = []devicescope.Target{p.Target}
		}
		decision, err = Decide(ctx, sp, actor, p.Operation, targets...)
	} else {
		if p.Target.Kind != devicescope.TargetEndpoint {
			return rollbackDefer(obs.DeliveryDeferredUnavailable, false)
		}
		targets = make([]devicescope.Target, 1+len(p.AdditionalEndpoints))
		targets[0] = p.Target
		for i, id := range p.AdditionalEndpoints {
			targets[i+1] = devicescope.Target{Kind: devicescope.TargetEndpoint, ID: id}
		}
		decision, err = decideCoverage(ctx, sp, actor, p.Operation, &failed, targets...)
	}
	if err != nil {
		return classifyErr(err)
	}
	if decision.Result != Permit {
		return commitDecision(Delivery{
			Result:   Close,
			Reason:   string(audit.AccessDeliveryScopeEnded),
			Evidence: Evidence{Target: failed, TokenUse: p.TokenUse},
		})
	}

	ev := Evidence{Target: p.Target, TokenUse: p.TokenUse}
	if len(decision.Evidence) > 0 {
		ev = decision.Evidence[0]
	}
	out := Delivery{
		Result:   Allow,
		Reason:   string(audit.AccessDeliveryAllowed),
		Evidence: ev,
	}
	if extra != nil {
		out, err = extra(ctx, sp, actor, out)
		if err != nil {
			return classifyErr(err)
		}
		if out.Result == Defer {
			reason := obs.DeliveryDeferralReason(out.Reason)
			if reason == "" {
				reason = obs.DeliveryDeferredBusy
			}
			return rollbackDefer(reason, reason == obs.DeliveryDeferredBusy)
		}
	}
	return commitDecision(out)
}

// OpKeyPackageInstallDelivery identifies the one-target approved package
// handoff. Never use it for generic operations or package management.
const OpKeyPackageInstallDelivery = "packages.install.deliver"

type deliveryTokenRecord struct {
	found         bool
	tokenID       uuid.UUID
	user          uuid.NullUUID
	expiry        time.Time
	limited       *bool
	hasAgentScope bool
	actions       []string
	groups        []uuid.UUID
	action        string
}

func selectedDeliveryAction(p Pending) string {
	switch {
	case p.Operation.Key == "managedscript.run-now.deliver" && p.Target.Kind == devicescope.TargetEndpoint:
		return "scripts:run"
	case p.Operation.Key == OpKeyPackageInstallDelivery && (p.Target.Kind == devicescope.TargetEnrolment || p.Target.Kind == devicescope.TargetEndpoint) && len(p.AdditionalEndpoints) == 0:
		return "packages:install"
	default:
		return ""
	}
}

// queueDeliveryToken loads and share-locks the presenting API token in the
// savepoint's initial batch (after group lease, user and custom roles) so
// token-backed handoffs do not spend extra round trips inside deliveryEntryCap.
func queueDeliveryToken(batch *pgx.Batch, p Pending, out *deliveryTokenRecord) {
	out.action = selectedDeliveryAction(p)
	batch.Queue(`SELECT e.actor_token_id, e.actor_user_id, t.expires_at, l.limited,
 EXISTS(SELECT FROM api_token_scopes WHERE token_id=t.id AND scope='agent:operations'),
 CASE WHEN e.actor_user_id IS NULL THEN ARRAY(SELECT action FROM access_token_actions WHERE token_id=t.id ORDER BY action) END,
 CASE WHEN e.actor_user_id IS NULL THEN ARRAY(SELECT group_id FROM access_token_groups WHERE token_id=t.id ORDER BY group_id) END
FROM api_token_audit_events e
JOIN api_tokens t ON t.id=e.actor_token_id
LEFT JOIN access_token_limits l ON l.token_id=t.id
WHERE e.id=$1 AND e.operation='use' AND e.actor_kind='api-token' AND e.actor_token_id=e.subject_token_id
 AND t.created_by_user_id=$2 AND t.revoked_at IS NULL
 AND ((e.actor_user_id IS NULL AND l.token_id IS NOT NULL AND $3<>'' AND e.scopes=ARRAY[$3]::text[] AND NOT EXISTS (SELECT FROM api_token_scopes WHERE token_id=t.id))
  OR (e.actor_user_id=$2 AND l.token_id IS NULL))
FOR SHARE OF t NOWAIT`, p.TokenUse.UUID, p.UserID, out.action).QueryRow(func(row pgx.Row) error {
		err := row.Scan(&out.tokenID, &out.user, &out.expiry, &out.limited, &out.hasAgentScope, &out.actions, &out.groups)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err == nil {
			out.found = true
		}
		return err
	})
}

func (r deliveryTokenRecord) actor(p Pending, principal Principal) (Actor, time.Time, error) {
	if !r.found {
		return Actor{}, time.Time{}, ErrSessionUnavailable
	}
	if !r.user.Valid {
		if r.limited == nil {
			return Actor{}, time.Time{}, ErrSessionUnavailable
		}
		grant := SelectedGrant{TokenID: r.tokenID, UseID: p.TokenUse.UUID, Action: r.action}
		actor, err := (selectedTerms{expiry: r.expiry, limited: *r.limited, actions: r.actions, groups: r.groups}).actor(principal, grant)
		return actor, r.expiry, err
	}
	principal.restrictToAgentGrants()
	if !r.hasAgentScope || len(principal.Assignments) == 0 {
		return Actor{}, time.Time{}, ErrSessionUnavailable
	}
	return Actor{Principal: principal, TokenUse: p.TokenUse}, r.expiry, nil
}

func classifyDeliveryError(ctx context.Context, err error) (obs.DeliveryDeferralReason, bool) {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "55P03":
			return obs.DeliveryDeferredBusy, true
		case "57014":
			return obs.DeliveryDeferredTimeout, false
		}
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || (ctx != nil && ctx.Err() != nil) {
		return obs.DeliveryDeferredTimeout, false
	}
	return obs.DeliveryDeferredUnavailable, false
}

// DeliveryAuditEntry builds the access.delivery.decision audit entry for one
// non-deferred delivery outcome.
func DeliveryAuditEntry(p Pending, d Delivery, at time.Time) (audit.Entry, error) {
	var actor uuid.NullUUID
	if p.SystemPurpose == "" && p.UserID != uuid.Nil {
		actor = uuid.NullUUID{UUID: p.UserID, Valid: true}
	}
	assignment := d.Evidence.Assignment
	if !actor.Valid {
		assignment = uuid.NullUUID{}
	}
	tokenUse := d.Evidence.TokenUse
	if !tokenUse.Valid {
		tokenUse = p.TokenUse
	}
	targetID := d.Evidence.Target.ID
	if targetID == uuid.Nil {
		targetID = p.Target.ID
	}
	return audit.NewAccessDeliveryDecision(audit.AccessDeliveryDecisionFact{
		Actor:      actor,
		RequestID:  p.RequestID,
		Target:     targetID,
		Assignment: assignment,
		Approval:   d.Evidence.Approval,
		TokenUse:   tokenUse,
		Reason:     audit.AccessDeliveryDecisionReason(d.Reason),
		At:         at.UTC(),
	})
}

// DeliveryUse links a personal command to its admitted credential, if any.
func DeliveryUse(agent *Session) uuid.NullUUID {
	if agent == nil {
		return uuid.NullUUID{}
	}
	return agent.AgentUseID()
}

// AdmittedUse is for operations that receive the actor through the request context.
func AdmittedUse(ctx context.Context) uuid.NullUUID {
	actor, _ := AdmittedAgent(ctx)
	return actor.AgentUseID()
}

// DeliveryPrincipalSQL is part of the locked selection, so checking a queue
// needs no query per person. Like ResolveActiveUserPrincipal with LockNone it
// reads one committed snapshot without reversing the user/device lock order.
// requester supplies user_id, agent_use_id, secrets and exactly one of
// endpoint_id or enrolment_id (the other is NULL::uuid). Only assignments
// covering that target can supply rights. Do not join assignments outside
// this expression: each queue entry must still yield exactly one row.
const DeliveryPrincipalSQL = `(SELECT jsonb_build_object(
 'user', person.id, 'delegated', requester.agent_use_id IS NOT NULL,
 'assignments', (SELECT jsonb_agg(jsonb_build_object(
   'assignment', a.id, 'limited', a.limited, 'role', a.role,
   'custom', custom.id, 'revision', custom.revision, 'retired', custom.retired_at IS NOT NULL,
   'grants', ARRAY(SELECT capability FROM custom_role_capabilities WHERE role_id=custom.id)) ORDER BY a.id)
 FROM access_assignments a LEFT JOIN custom_roles custom ON custom.id=a.custom_role_id
 WHERE a.user_id=person.id AND CASE
   WHEN requester.endpoint_id IS NOT NULL AND requester.enrolment_id IS NULL
     THEN public.access_endpoint(person.id,ARRAY[a.id],false,NULL::uuid[],requester.endpoint_id)
   WHEN requester.enrolment_id IS NOT NULL AND requester.endpoint_id IS NULL
     THEN public.access_enrolment(person.id,ARRAY[a.id],false,NULL::uuid[],requester.enrolment_id)
   ELSE false END))
 FROM users person
 WHERE person.id=requester.user_id AND person.state='active' AND person.removed_at IS NULL
 AND EXISTS (SELECT FROM access_assignments WHERE user_id=person.id` + assignmentSetHaving + `)
 AND (requester.agent_use_id IS NULL OR EXISTS (
   SELECT FROM api_token_audit_events e JOIN api_tokens t ON t.id=e.actor_token_id
   JOIN api_token_scopes s ON s.token_id=t.id AND s.scope='agent:operations'
   WHERE e.id=requester.agent_use_id AND e.operation='use' AND e.actor_user_id=person.id
   AND t.created_by_user_id=person.id AND t.revoked_at IS NULL AND t.expires_at>clock_timestamp()
   AND NOT EXISTS (SELECT FROM access_token_limits WHERE token_id=t.id)
   AND (NOT requester.secrets OR EXISTS (SELECT FROM api_token_scopes extra WHERE extra.token_id=t.id AND extra.scope='` + AgentDeviceSecretsScope + `'))))
 AND ` + activeOIDCActorSQL + `)`

// DeliveryPrincipal contains only the facts needed by the request route's
// principal resolver. A missing or retired role grants no capabilities.
type DeliveryPrincipal struct {
	Delegated   bool
	User        uuid.UUID
	Assignments []DeliveryAssignment
}

// DeliveryAssignment is one live grant covering the selected queue target.
type DeliveryAssignment struct {
	Assignment uuid.UUID
	Limited    bool
	Role       authz.Role
	Custom     uuid.UUID
	Revision   int64
	Retired    bool
	Grants     []string
}

func (d *DeliveryPrincipal) satisfies(req Requirement, fleet bool) bool {
	if d == nil || d.User == uuid.Nil || !validRequirementClause(req) {
		return false
	}
	for _, a := range d.Assignments {
		if (fleet && a.Limited) || (d.Delegated && !authz.CanIssueAgentGrant(a.Role)) {
			continue
		}
		record := assignmentRecord{
			assignment: Assignment{ID: a.Assignment, Role: a.Role, Limited: a.Limited, CustomRoleID: uuid.NullUUID{UUID: a.Custom, Valid: a.Custom != uuid.Nil}},
			custom:     customRole{revision: a.Revision, retired: a.Retired, stored: a.Grants},
		}
		p, err := record.principal(d.User)
		if err == nil && assignmentMatchesClause(p.Assignments[0], req) {
			return true
		}
	}
	return false
}

// Has requires one covering assignment with every listed capability.
func (d *DeliveryPrincipal) Has(rights ...authz.Capability) bool {
	return d.satisfies(Requirement{All: rights}, false)
}

// HasFleetWide requires all rights on one unrestricted assignment.
func (d *DeliveryPrincipal) HasFleetWide(rights ...authz.Capability) bool {
	return d.satisfies(Requirement{All: rights}, true)
}

// HasPreset checks a structural role and its prerequisites together.
func (d *DeliveryPrincipal) HasPreset(presets []authz.Role, rights ...authz.Capability) bool {
	return len(presets) > 0 && d.satisfies(Requirement{Presets: presets, All: rights}, false)
}

// IsOwner reports structural Owner authority on this delivery.
func (d *DeliveryPrincipal) IsOwner() bool {
	return d.HasPreset(authz.StructuralOwnerPresets())
}
