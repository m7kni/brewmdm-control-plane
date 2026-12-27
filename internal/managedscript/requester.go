package managedscript

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
)

const (
	// remediationPostureCap bounds the read-only posture re-evaluation savepoint
	// that runs before CheckDeliveryWith acquires authority and group-lease locks.
	remediationPostureCap   = 2 * time.Second
	savepointRollbackCap    = 5 * time.Second
	pgQueryCanceledSQLState = "57014"
)

// Everyone who asks for a script that a Mac already has queued gets a row of their
// own with the first row's expiry. Rows for one Mac, script, revision and expiry are
// therefore one run. The Mac gets it once, under one row's ID.

// Until every writer runs the new version, a Run now queued after the
// migration can have its credential use only on the original audit event.
// Never let such a request fall back to the Owner's personal authority.
const requestAgentUse = `COALESCE(q.agent_use_id,
 (SELECT (e.data->>'agentUseId')::uuid FROM audit_events e WHERE e.occurred_at=q.requested_at AND e.event_type='managed-script.run-requested'
  AND e.actor_user_id=q.requested_by_user_id AND e.subject_id=q.script_id AND e.data ? 'agentUseId' LIMIT 1))`

// openRequest is one open request and what decides whether it may still run. A retry
// has no requester. Scheduled (starts_at) and remediation (episode_id) requests
// are isolated under their own request ID and never coalesce by expiry.
type openRequest struct {
	work                Work
	requester           uuid.NullUUID
	agentUse            uuid.NullUUID // the credential use that asked, if an agent did
	requestedAt         time.Time
	startsAt            *time.Time
	episodeID           uuid.NullUUID
	remediationPolicy   uuid.NullUUID
	remediationRevision *int32
	attempt             *int16
}

func (r openRequest) isolated() bool {
	return r.startsAt != nil || r.episodeID.Valid
}

type requesterOutcome struct {
	pending          auth.Pending
	delivery         auth.Delivery
	requestedAt      time.Time
	alreadyCompleted bool
}

// precheckRemediationPosture evaluates the Mac's current compliance posture
// inside a bounded-timeout savepoint before CheckDeliveryWith acquires any
// authority or group_protected_target_lease locks. Because the outer fetch
// transaction already holds managed_endpoints FOR UPDATE (via
// ResolveActiveSession), the Mac's endpoint activity cannot mutate underneath
// this read, and CheckDeliveryWith subsequently re-checks policy static-group
// membership under the group lease and verifies credential and request expiry
// at commit.
func precheckRemediationPosture(ctx context.Context, tx pgx.Tx, device, policyID uuid.UUID, policyRevision int, deadline time.Time) (posture.RemediationDeliveryDecision, obs.DeliveryDeferralReason, bool, error) {
	postureDeadline := time.Now().Add(remediationPostureCap)
	if !deadline.IsZero() && deadline.Before(postureDeadline) {
		postureDeadline = deadline
	}
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(postureDeadline) {
		postureDeadline = ctxDeadline
	}
	if ctx.Err() != nil || time.Until(postureDeadline) <= 0 {
		obs.RecordDeliveryDeferred(ctx, obs.DeliveryDeferredTimeout)
		return 0, obs.DeliveryDeferredTimeout, true, nil
	}
	sp, err := tx.Begin(ctx)
	if err != nil {
		return 0, obs.DeliveryDeferredUnavailable, false, err
	}
	rollbackDefer := func(opErr error) (posture.RemediationDeliveryDecision, obs.DeliveryDeferralReason, bool, error) {
		rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), savepointRollbackCap)
		defer rbCancel()
		if rbErr := sp.Rollback(rbCtx); rbErr != nil {
			return 0, obs.DeliveryDeferredUnavailable, false, rbErr
		}
		reason := obs.DeliveryDeferredUnavailable
		var pgErr *pgconn.PgError
		if ctx.Err() != nil || time.Until(postureDeadline) <= 0 || (errors.As(opErr, &pgErr) && pgErr.Code == pgQueryCanceledSQLState) {
			reason = obs.DeliveryDeferredTimeout
		}
		obs.RecordDeliveryDeferred(ctx, reason)
		return 0, reason, true, nil
	}
	budgetMS := max(time.Until(postureDeadline).Milliseconds(), 1)
	var prevTimeout string
	if err := sp.QueryRow(ctx, `WITH prior AS MATERIALIZED (SELECT current_setting('statement_timeout') AS timeout)
		SELECT timeout, set_config('statement_timeout', $1, true) FROM prior`,
		fmt.Sprintf("%dms", budgetMS)).Scan(&prevTimeout, nil); err != nil {
		return rollbackDefer(err)
	}
	decision, err := posture.CheckRemediationDelivery(ctx, sp, device, policyID, policyRevision)
	if err != nil {
		return rollbackDefer(err)
	}
	if _, err := sp.Exec(ctx, `SELECT set_config('statement_timeout', $1, true)`, pgx.QueryExecModeExec, prevTimeout); err != nil {
		return rollbackDefer(err)
	}
	if err := sp.Commit(ctx); err != nil {
		return 0, obs.DeliveryDeferredUnavailable, false, err
	}
	return decision, "", false, nil
}

// checkRequester is the per-entry savepoint adapter over auth.CheckDeliveryWith.
// It runs the script revision, approval and request checks inside the same
// savepoint so the group lease, user, role, token, approval, script and request
// locks stay held through commit in lock order and a busy lock rolls back
// cleanly before one bounded jittered retry.
func checkRequester(ctx context.Context, tx pgx.Tx, device uuid.UUID, request openRequest, deadline time.Time) (requesterOutcome, error) {
	var expiresAt time.Time
	if request.work.Expires != nil {
		expiresAt = request.work.Expires.UTC()
	}
	target := devicescope.Target{Kind: devicescope.TargetEndpoint, ID: device}
	pending := auth.Pending{
		RequestID: request.work.EntryID,
		UserID:    request.requester.UUID,
		TokenUse:  request.agentUse,
		Operation: auth.OperationFor("managedscript.run-now.deliver", authz.FleetRead, authz.ScriptsRun),
		Target:    target,
		ExpiresAt: expiresAt,
	}
	var postureDecision posture.RemediationDeliveryDecision
	hasPostureDecision := false
	if request.episodeID.Valid && request.remediationPolicy.Valid && request.remediationRevision != nil && request.attempt != nil {
		decision, deferReason, deferred, err := precheckRemediationPosture(ctx, tx, device, request.remediationPolicy.UUID, int(*request.remediationRevision), deadline)
		if err != nil {
			return requesterOutcome{}, ErrUnavailable
		}
		if deferred {
			return requesterOutcome{
				pending:     pending,
				delivery:    auth.Delivery{Result: auth.Defer, Reason: string(deferReason)},
				requestedAt: request.requestedAt,
			}, nil
		}
		postureDecision = decision
		hasPostureDecision = true
	}
	alreadyCompleted := false
	approvalCheck := func(ctx context.Context, sp pgx.Tx, actor auth.Actor, decision auth.Delivery) (auth.Delivery, error) {
		alreadyCompleted = false
		// Lock order inside CheckDeliveryWith savepoint (after group lease,
		// user, scope, custom role and token): policy/approval, script,
		// episode attempt=0 (when different), request attempt=k.
		var approvalID uuid.UUID
		var hasLiveApproval bool
		inPolicyGroup := true
		var archived, superseded, scriptMissing bool
		var episodeEnded, episodeMissing bool
		var completed, notDue, requestMissing bool
		var batch pgx.Batch
		scanApproval := func(row pgx.Row) error {
			err := row.Scan(&approvalID)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			if err == nil {
				hasLiveApproval = true
				decision.Evidence.Approval = uuid.NullUUID{UUID: approvalID, Valid: true}
			}
			return err
		}
		if request.episodeID.Valid {
			if !request.remediationPolicy.Valid || request.remediationRevision == nil || request.attempt == nil {
				return auth.Delivery{
					Result:   auth.Close,
					Reason:   string(audit.AccessDeliveryApprovalEnded),
					Evidence: auth.Evidence{Target: target, Assignment: decision.Evidence.Assignment, TokenUse: request.agentUse},
				}, nil
			}
			// Compliance remediation requires the author to retain check-policy
			// management rights in addition to FleetRead/ScriptsRun on the Mac.
			policyDecision, policyErr := auth.Decide(ctx, sp, actor,
				auth.OperationFor("posture.check-policy.remediation.deliver", authz.IdentityManage))
			if policyErr != nil {
				return auth.Delivery{}, policyErr
			}
			if policyDecision.Result != auth.Permit {
				return auth.Delivery{
					Result:   auth.Close,
					Reason:   string(audit.AccessDeliveryRequesterEnded),
					Evidence: auth.Evidence{Target: target, Assignment: decision.Evidence.Assignment, TokenUse: request.agentUse},
				}, nil
			}
			batch.Queue(`SELECT a.id FROM posture_script_actions p
				JOIN compliance_check_policies pol ON pol.id=p.policy_id AND pol.current_revision=p.revision
				JOIN compliance_check_policy_revisions rev ON rev.policy_id=p.policy_id AND rev.revision=p.revision
				JOIN managed_script_assignments a ON a.id=p.approval_assignment_id
				WHERE p.policy_id=$1 AND p.revision=$2
				  AND pol.platform='macos' AND pol.retired_at IS NULL AND NOT rev.retired
				  AND rev.changed_by_user_id=$5 AND p.agent_use_id IS NOT DISTINCT FROM $6
				  AND p.script_id=$3 AND p.script_revision=$4 AND $7 <= p.retry_cap
				  AND a.script_id=$3 AND a.removed_at IS NULL AND a.approved_revision=$4
				FOR SHARE OF pol, a NOWAIT`,
				request.remediationPolicy.UUID, *request.remediationRevision,
				request.work.ScriptID, int64(request.work.Revision), // #nosec G115 -- read from positive bigint.
				request.requester.UUID, request.agentUse, *request.attempt).QueryRow(scanApproval)
			inPolicyGroup = false
			batch.Queue(`SELECT EXISTS (
				SELECT 1 FROM compliance_check_policy_groups assignment
				JOIN device_groups grp ON grp.id = assignment.group_id
				WHERE assignment.policy_id = $1 AND grp.current_revision > 0
				  AND NOT EXISTS (SELECT 1 FROM device_group_rules rule WHERE rule.group_id = grp.id)
				  AND (
					EXISTS (
						SELECT 1 FROM device_group_memberships m
						WHERE m.group_id = grp.id AND m.revision = grp.current_revision AND m.endpoint_id = $2
					)
					OR EXISTS (
						SELECT 1 FROM device_group_enrolment_memberships m
						JOIN mdm_enrolments e ON e.id = m.enrolment_id
						JOIN mdm_devices d ON d.device_channel_id = e.device_channel_id
						JOIN mdm_agent_device_correlations c ON c.device_channel_id = e.device_channel_id AND c.status = 'verified'
						WHERE m.group_id = grp.id AND m.revision = grp.current_revision
						  AND c.agent_device_id = $2
						  AND e.user_channel_id IS NULL AND e.enabled AND NOT e.checked_out
						  AND d.platform = 'macos'
						  AND NOT EXISTS (
							SELECT 1 FROM mdm_agent_device_correlations other
							WHERE other.agent_device_id = $2 AND other.id <> c.id AND other.status IN ('verified', 'high')
						  )
					)
				  )
			)`, request.remediationPolicy.UUID, device).QueryRow(func(row pgx.Row) error {
				return row.Scan(&inPolicyGroup)
			})
		} else {
			batch.Queue(`SELECT a.id FROM managed_script_assignments a
				WHERE a.script_id=$1 AND a.removed_at IS NULL AND a.approved_revision=$2
				ORDER BY a.id LIMIT 1 FOR SHARE NOWAIT`,
				request.work.ScriptID, int64(request.work.Revision)).QueryRow(scanApproval) // #nosec G115 -- read from positive bigint.
		}
		batch.Queue(`SELECT archived_at IS NOT NULL, latest_revision <> $2 FROM managed_scripts WHERE id=$1 FOR SHARE NOWAIT`,
			request.work.ScriptID, int64(request.work.Revision)).QueryRow(func(row pgx.Row) error { // #nosec G115 -- read from positive bigint.
			err := row.Scan(&archived, &superseded)
			if errors.Is(err, pgx.ErrNoRows) {
				scriptMissing = true
				return nil
			}
			return err
		})
		// Match sweepScriptRemediation's parent-before-child lock order: lock
		// attempt=0 (episode_id) before attempt=k (entry_id) when they differ.
		if request.episodeID.Valid && request.episodeID.UUID != request.work.EntryID {
			batch.Queue(`SELECT episode_ended_at IS NOT NULL FROM managed_script_run_requests WHERE id=$1 AND attempt=0 FOR SHARE NOWAIT`,
				request.episodeID.UUID).QueryRow(func(row pgx.Row) error {
				err := row.Scan(&episodeEnded)
				if errors.Is(err, pgx.ErrNoRows) {
					episodeMissing = true
					return nil
				}
				return err
			})
		}
		batch.Queue(`SELECT completed_at IS NOT NULL, starts_at IS NOT NULL AND starts_at > clock_timestamp()
			FROM managed_script_run_requests WHERE id=$1 FOR SHARE NOWAIT`,
			request.work.EntryID).QueryRow(func(row pgx.Row) error {
			err := row.Scan(&completed, &notDue)
			if errors.Is(err, pgx.ErrNoRows) {
				requestMissing = true
				return nil
			}
			return err
		})
		if err := sp.SendBatch(ctx, &batch).Close(); err != nil {
			return auth.Delivery{}, err
		}
		if notDue {
			alreadyCompleted = true
			return decision, nil
		}
		if scriptMissing || archived {
			return auth.Delivery{
				Result:   auth.Close,
				Reason:   string(audit.AccessDeliveryArchived),
				Evidence: auth.Evidence{Target: target, Assignment: decision.Evidence.Assignment, TokenUse: request.agentUse},
			}, nil
		}
		if superseded {
			return auth.Delivery{
				Result:   auth.Close,
				Reason:   string(audit.AccessDeliveryApprovalEnded),
				Evidence: auth.Evidence{Target: target, Assignment: decision.Evidence.Assignment, TokenUse: request.agentUse},
			}, nil
		}

		if !hasLiveApproval {
			// Compliance remediation pins an exact live approval assignment and
			// never falls back to personal scripts.manage approval.
			if request.episodeID.Valid {
				return auth.Delivery{
					Result:   auth.Close,
					Reason:   string(audit.AccessDeliveryApprovalEnded),
					Evidence: auth.Evidence{Target: target, Assignment: decision.Evidence.Assignment, TokenUse: request.agentUse},
				}, nil
			}
			// Without a live assignment approval, only a requester who has held
			// fleet-wide scripts.manage since queuing the request may keep it.
			// Even fleet-wide selected tokens cannot borrow their issuer's approval.
			var noPersonalApproval bool
			if err := sp.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM audit_events WHERE subject_id=$1 AND event_type IN ('user.role.changed','scim.user.role-changed') AND occurred_at>=$2)`,
				request.requester.UUID, request.requestedAt).Scan(&noPersonalApproval); err != nil {
				return auth.Delivery{}, err
			}
			if !noPersonalApproval && request.agentUse.Valid {
				if err := sp.QueryRow(ctx, `SELECT EXISTS (SELECT FROM api_token_audit_events u JOIN access_token_limits l ON l.token_id=u.actor_token_id WHERE u.id=$1)`,
					request.agentUse.UUID).Scan(&noPersonalApproval); err != nil {
					return auth.Delivery{}, err
				}
			}
			if noPersonalApproval {
				return auth.Delivery{
					Result:   auth.Close,
					Reason:   string(audit.AccessDeliveryApprovalEnded),
					Evidence: auth.Evidence{Target: target, Assignment: decision.Evidence.Assignment, TokenUse: request.agentUse},
				}, nil
			}
			manageDecision, err := auth.Decide(ctx, sp, actor,
				auth.OperationFor("managedscript.run-now.manage-deliver", authz.FleetRead, authz.ScriptsRun, authz.ScriptsManage))
			if err != nil {
				return auth.Delivery{}, err
			}
			if manageDecision.Result != auth.Permit {
				return auth.Delivery{
					Result:   auth.Close,
					Reason:   string(audit.AccessDeliveryApprovalEnded),
					Evidence: auth.Evidence{Target: target, Assignment: decision.Evidence.Assignment, TokenUse: request.agentUse},
				}, nil
			}
			if len(manageDecision.Evidence) > 0 && manageDecision.Evidence[0].Assignment.Valid {
				decision.Evidence.Assignment = manageDecision.Evidence[0].Assignment
			}
		}

		if request.episodeID.Valid {
			if !inPolicyGroup || (hasPostureDecision && postureDecision == posture.RemediationDeliveryCloseScope) {
				return auth.Delivery{
					Result:   auth.Close,
					Reason:   string(audit.AccessDeliveryScopeEnded),
					Evidence: auth.Evidence{Target: target, Assignment: decision.Evidence.Assignment, Approval: decision.Evidence.Approval, TokenUse: request.agentUse},
				}, nil
			}
		}

		if episodeMissing || episodeEnded || requestMissing || completed {
			alreadyCompleted = true
			return decision, nil
		}
		return decision, nil
	}
	delivery, err := auth.CheckDeliveryWith(ctx, tx, pending, deadline, approvalCheck)
	if err != nil {
		return requesterOutcome{}, ErrUnavailable
	}
	if delivery.Result == auth.Allow && !alreadyCompleted && hasPostureDecision && postureDecision == posture.RemediationDeliveryDefer {
		// Stale, missing, in-grace or ambiguous posture evidence defers
		// delivery without closing the request or ending the episode, while
		// preserving any Expired or CredentialEnded Close from commitDecision.
		alreadyCompleted = true
	}
	return requesterOutcome{
		pending:          pending,
		delivery:         delivery,
		requestedAt:      request.requestedAt,
		alreadyCompleted: alreadyCompleted,
	}, nil
}

// checkStandingRetry rechecks an assignment-backed standing retry using an
// explicit system actor and verifies that a live scheduled assignment with
// retry_count>0 still covers device inside the same savepoint.
func checkStandingRetry(ctx context.Context, tx pgx.Tx, device uuid.UUID, request openRequest, deadline time.Time) (requesterOutcome, error) {
	var expiresAt time.Time
	if request.work.Expires != nil {
		expiresAt = request.work.Expires.UTC()
	}
	target := devicescope.Target{Kind: devicescope.TargetEndpoint, ID: device}
	pending := auth.Pending{
		RequestID:     request.work.EntryID,
		Operation:     auth.Operation{Key: auth.OpKeyScriptRetry},
		Target:        target,
		ExpiresAt:     expiresAt,
		SystemPurpose: auth.SystemPurposeScriptRetry,
	}
	alreadyCompleted := false
	assignmentCheck := func(ctx context.Context, sp pgx.Tx, _ auth.Actor, decision auth.Delivery) (auth.Delivery, error) {
		alreadyCompleted = false
		var approvalID uuid.UUID
		var hasAssignment bool
		var archived, superseded, scriptMissing bool
		var completed, requestMissing bool
		var batch pgx.Batch
		batch.Queue(`SELECT a.id FROM managed_script_assignments a
			JOIN device_groups g ON g.id=a.group_id
			JOIN device_group_memberships m ON m.group_id=g.id AND m.revision=g.current_revision AND m.endpoint_id=$1
			WHERE a.script_id=$2 AND a.removed_at IS NULL AND a.frequency IN ('once','recurring') AND a.approved_revision=$3 AND a.retry_count>0
			ORDER BY a.id LIMIT 1 FOR SHARE OF a, g NOWAIT`,
			device, request.work.ScriptID, int64(request.work.Revision)).QueryRow(func(row pgx.Row) error { // #nosec G115 -- read from positive bigint.
			err := row.Scan(&approvalID)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			if err == nil {
				hasAssignment = true
				decision.Evidence.Approval = uuid.NullUUID{UUID: approvalID, Valid: true}
			}
			return err
		})
		batch.Queue(`SELECT archived_at IS NOT NULL, latest_revision <> $2 FROM managed_scripts WHERE id=$1 FOR SHARE NOWAIT`,
			request.work.ScriptID, int64(request.work.Revision)).QueryRow(func(row pgx.Row) error { // #nosec G115 -- read from positive bigint.
			err := row.Scan(&archived, &superseded)
			if errors.Is(err, pgx.ErrNoRows) {
				scriptMissing = true
				return nil
			}
			return err
		})
		batch.Queue(`SELECT completed_at IS NOT NULL FROM managed_script_run_requests WHERE id=$1 FOR SHARE NOWAIT`,
			request.work.EntryID).QueryRow(func(row pgx.Row) error {
			err := row.Scan(&completed)
			if errors.Is(err, pgx.ErrNoRows) {
				requestMissing = true
				return nil
			}
			return err
		})
		if err := sp.SendBatch(ctx, &batch).Close(); err != nil {
			return auth.Delivery{}, err
		}
		if scriptMissing || archived {
			return auth.Delivery{
				Result:   auth.Close,
				Reason:   string(audit.AccessDeliveryArchived),
				Evidence: auth.Evidence{Target: target},
			}, nil
		}
		if superseded {
			return auth.Delivery{
				Result:   auth.Close,
				Reason:   string(audit.AccessDeliveryApprovalEnded),
				Evidence: auth.Evidence{Target: target},
			}, nil
		}
		if !hasAssignment {
			return auth.Delivery{
				Result:   auth.Close,
				Reason:   string(audit.AccessDeliveryScopeEnded),
				Evidence: auth.Evidence{Target: target},
			}, nil
		}
		if requestMissing || completed {
			alreadyCompleted = true
			return decision, nil
		}
		return decision, nil
	}
	delivery, err := auth.CheckDeliveryWith(ctx, tx, pending, deadline, assignmentCheck)
	if err != nil {
		return requesterOutcome{}, ErrUnavailable
	}
	return requesterOutcome{
		pending:          pending,
		delivery:         delivery,
		requestedAt:      request.requestedAt,
		alreadyCompleted: alreadyCompleted,
	}, nil
}

// scriptClosedReason maps a CheckDelivery Close reason to the closed set
// permitted by managed_script_run_requests_closed_reason_check.
func scriptClosedReason(deliveryReason string) string {
	switch deliveryReason {
	case string(audit.AccessDeliveryExpired):
		return "expired"
	case string(audit.AccessDeliveryScopeEnded):
		return "scope-ended"
	case string(audit.AccessDeliveryApprovalEnded):
		return "approval-ended"
	case string(audit.AccessDeliveryArchived):
		return "archived"
	default:
		return "requester-ended"
	}
}

// runEntryID is independent of which requester still authorises delivery of an
// immediate coalesced Run now. The first row identifies the run even after that
// person's right ends. Prefer an ID already sent by an older server so a Mac
// never runs the same work twice. Scheduled and remediation rows never join here.
func runEntryID(ctx context.Context, tx pgx.Tx, device, script uuid.UUID, revision int64, expires time.Time) (uuid.UUID, error) {
	var id uuid.UUID
	err := tx.QueryRow(ctx, `SELECT q.id FROM managed_script_run_requests q
		WHERE q.device_id=$1 AND q.script_id=$2 AND q.script_revision=$3 AND q.expires_at=$4 AND q.origin='run-now'
		  AND q.starts_at IS NULL AND q.episode_id IS NULL
		ORDER BY EXISTS (SELECT FROM script_work_entries e JOIN script_work_documents d ON d.id=e.document_id
			WHERE d.device_id=q.device_id AND e.entry_id=q.id) DESC, q.requested_at,q.id LIMIT 1`,
		device, script, revision, expires).Scan(&id)
	if err != nil {
		return uuid.Nil, ErrUnavailable
	}
	return id, nil
}

// standingWork returns the requests that may still run, and closes any request
// that expired or whose requester, credential, scope or approval ended. A
// shared immediate run proceeds once while at least one authorised requester
// survives; scheduled and remediation requests are isolated by their own ID.
// The caller holds the Mac's row. Each delivery check locks its own entry.
func standingWork(ctx context.Context, tx pgx.Tx, device uuid.UUID, open []openRequest) ([]Work, error) {
	type run struct {
		isolated uuid.UUID
		script   uuid.UUID
		revision uint64
		expires  time.Time
	}
	runKey := func(request openRequest) run {
		var isolated uuid.UUID
		if request.isolated() {
			isolated = request.work.EntryID
		}
		return run{isolated, request.work.ScriptID, request.work.Revision, request.work.Expires.UTC()}
	}
	type closedRequest struct {
		id           uuid.UUID
		episodeID    uuid.NullUUID
		closedReason string
		outcome      requesterOutcome
		requester    bool
	}
	fetchDeadline, _ := ctx.Deadline()
	var work []Work
	var order []run
	asked := map[run][]openRequest{}
	outcomes := map[uuid.UUID]requesterOutcome{}
	var closed []closedRequest

	for _, request := range open {
		if request.work.Trigger == "retry" && !request.requester.Valid {
			outcome, err := checkStandingRetry(ctx, tx, device, request, fetchDeadline)
			if err != nil {
				return nil, err
			}
			if outcome.alreadyCompleted {
				continue
			}
			switch outcome.delivery.Result {
			case auth.Allow:
				given, err := handedOut(ctx, tx, device, request.work.EntryID)
				if err != nil {
					return nil, err
				}
				audited := false
				if given {
					audited, err = deliveryAudited(ctx, tx, outcome)
					if err != nil {
						return nil, err
					}
				}
				if !audited {
					request.work.Handoff = Handoff{outcome}
				}
				work = append(work, request.work)
			case auth.Defer:
				// Counted once by CheckDelivery; leave pending for next check-in.
			case auth.Close:
				closed = append(closed, closedRequest{
					id:           request.work.EntryID,
					closedReason: scriptClosedReason(outcome.delivery.Reason),
					outcome:      outcome,
				})
			}
			continue
		}
		if !request.requester.Valid {
			// A personal request without a requester fails closed.
			target := devicescope.Target{Kind: devicescope.TargetEndpoint, ID: device}
			outcome := requesterOutcome{
				pending: auth.Pending{RequestID: request.work.EntryID, Target: target},
				delivery: auth.Delivery{
					Result:   auth.Close,
					Reason:   string(audit.AccessDeliveryRequesterEnded),
					Evidence: auth.Evidence{Target: target},
				},
			}
			outcomes[request.work.EntryID] = outcome
			key := runKey(request)
			if asked[key] == nil {
				order = append(order, key)
			}
			asked[key] = append(asked[key], request)
			continue
		}
		outcome, err := checkRequester(ctx, tx, device, request, fetchDeadline)
		if err != nil {
			return nil, err
		}
		if outcome.alreadyCompleted {
			continue
		}
		outcomes[request.work.EntryID] = outcome
		key := runKey(request)
		if asked[key] == nil {
			order = append(order, key)
		}
		asked[key] = append(asked[key], request)
	}

	for _, key := range order {
		requests := asked[key]
		var authorised []requesterOutcome
		deferred := false
		for _, request := range requests {
			outcome := outcomes[request.work.EntryID]
			switch outcome.delivery.Result {
			case auth.Allow:
				authorised = append(authorised, outcome)
			case auth.Defer:
				deferred = true
			case auth.Close:
				closed = append(closed, closedRequest{
					id:           request.work.EntryID,
					episodeID:    request.episodeID,
					closedReason: scriptClosedReason(outcome.delivery.Reason),
					outcome:      outcome,
					requester:    true,
				})
			}
		}
		if len(authorised) != 0 {
			item := requests[0].work
			id := key.isolated
			if id == uuid.Nil {
				var err error
				id, err = runEntryID(ctx, tx, device, key.script, int64(item.Revision), key.expires) // #nosec G115 -- read from a positive bigint.
				if err != nil {
					return nil, err
				}
			}
			item.EntryID = id
			given, err := handedOut(ctx, tx, device, id)
			if err != nil {
				return nil, err
			}
			for _, outcome := range authorised {
				if given {
					audited, err := deliveryAudited(ctx, tx, outcome)
					if err != nil {
						return nil, err
					}
					if audited {
						continue
					}
				}
				item.Handoff = append(item.Handoff, outcome)
			}
			work = append(work, item)
		} else if !deferred {
			obs.Logger(ctx).InfoContext(ctx, "a queued script run ended because whoever asked for it may no longer run it",
				"deviceId", device.String(), "scriptId", key.script.String())
		}
	}

	var entries []audit.Entry
	for _, item := range closed {
		var at time.Time
		if item.episodeID.Valid && item.closedReason != "expired" {
			if item.episodeID.UUID == item.id {
				err := tx.QueryRow(ctx, `WITH now_ts AS (SELECT clock_timestamp() AS at)
 UPDATE managed_script_run_requests
 SET completed_at=now_ts.at, closed_reason=$2, episode_ended_at=COALESCE(episode_ended_at, GREATEST(requested_at, now_ts.at))
 FROM now_ts
 WHERE id=$1 AND completed_at IS NULL
 RETURNING completed_at`, item.id, item.closedReason).Scan(&at)
				if errors.Is(err, pgx.ErrNoRows) {
					continue
				}
				if err != nil {
					return nil, ErrUnavailable
				}
			} else {
				// Lock attempt=0 (parent) before updating attempt=k (child) to
				// preserve strict parent-before-child lock order with sweep.
				if _, err := tx.Exec(ctx, `SELECT 1 FROM managed_script_run_requests WHERE id=$1 AND attempt=0 FOR NO KEY UPDATE`, item.episodeID.UUID); err != nil {
					return nil, ErrUnavailable
				}
				err := tx.QueryRow(ctx, `UPDATE managed_script_run_requests SET completed_at=clock_timestamp(),closed_reason=$2
 WHERE id=$1 AND completed_at IS NULL RETURNING completed_at`, item.id, item.closedReason).Scan(&at)
				if errors.Is(err, pgx.ErrNoRows) {
					continue
				}
				if err != nil {
					return nil, ErrUnavailable
				}
				if _, err := tx.Exec(ctx, `UPDATE managed_script_run_requests SET episode_ended_at=GREATEST(requested_at, $2)
 WHERE id=$1 AND attempt=0 AND episode_ended_at IS NULL`, item.episodeID.UUID, at); err != nil {
					return nil, ErrUnavailable
				}
			}
		} else {
			err := tx.QueryRow(ctx, `UPDATE managed_script_run_requests SET completed_at=clock_timestamp(),closed_reason=$2
 WHERE id=$1 AND completed_at IS NULL RETURNING completed_at`, item.id, item.closedReason).Scan(&at)
			if errors.Is(err, pgx.ErrNoRows) {
				continue
			}
			if err != nil {
				return nil, ErrUnavailable
			}
		}
		if item.requester && (item.closedReason == "requester-ended" || item.closedReason == "scope-ended") {
			terminalEntry, err := audit.NewOperationTargetTerminal(audit.Server(), item.id.String(), device.String(), audit.OperationTargetAuthorityRevoked, audit.OperationTerminalAuthorityRevoked, at.UTC())
			if err != nil {
				return nil, ErrUnavailable
			}
			entries = append(entries, terminalEntry)
		}
		decisionEntry, err := auth.DeliveryAuditEntry(item.outcome.pending, item.outcome.delivery, at.UTC())
		if err != nil {
			return nil, ErrUnavailable
		}
		entries = append(entries, decisionEntry)
	}
	if len(entries) > 0 {
		if audit.NewPostgresAppender().AppendSet(ctx, tx, entries) != nil {
			return nil, ErrUnavailable
		}
	}
	return work, nil
}

// Handoff holds the unaudited requester decisions for one shared entry.
// Eligibility alone is not delivery: the composer may still omit this entry.
type Handoff []requesterOutcome

// RecordHandoffs records only requests in the selected document, in the same
// transaction that holds the device and persists any replacement document.
// The entry ID can differ from each surviving requester's own audit subject.
func RecordHandoffs(ctx context.Context, tx pgx.Tx, document uuid.UUID, pending map[string]Handoff) error {
	if len(pending) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT entry_id::text, statement_timestamp() FROM script_work_entries
		WHERE document_id=$1 AND purpose='library' AND trigger_kind IN ('run-now','retry')
		ORDER BY entry_id`, document)
	if err != nil {
		return ErrUnavailable
	}
	var entries []audit.Entry
	var id string
	var at time.Time
	if _, err := pgx.ForEachRow(rows, []any{&id, &at}, func() error {
		for _, allowed := range pending[id] {
			entry, err := auth.DeliveryAuditEntry(allowed.pending, allowed.delivery, at.UTC())
			if err != nil {
				return err
			}
			entries = append(entries, entry)
		}
		return nil
	}); err != nil {
		return ErrUnavailable
	}
	if err := audit.NewPostgresAppender().AppendSet(ctx, tx, entries); err != nil {
		return ErrUnavailable
	}
	return nil
}

// handedOut reports whether a document signed for the Mac ever held the request.
func handedOut(ctx context.Context, tx pgx.Tx, device, request uuid.UUID) (bool, error) {
	var given bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM script_work_documents d JOIN script_work_entries e ON e.document_id=d.id WHERE d.device_id=$1 AND e.entry_id=$2)`, device, request).Scan(&given); err != nil {
		return false, ErrUnavailable
	}
	return given, nil
}

// deliveryAudited reports whether a post-queue access.delivery.decision
// ("allowed") already recorded this exact surviving requester, assignment,
// approval basis and token use. A cached redelivery after a surviving-requester
// failover or a replacement live approval returns false so the new basis is
// audited.
func deliveryAudited(ctx context.Context, tx pgx.Tx, outcome requesterOutcome) (bool, error) {
	var assignment, approval, tokenUse *string
	if outcome.pending.SystemPurpose == "" && outcome.delivery.Evidence.Assignment.Valid {
		value := outcome.delivery.Evidence.Assignment.UUID.String()
		assignment = &value
	}
	if outcome.delivery.Evidence.Approval.Valid {
		value := outcome.delivery.Evidence.Approval.UUID.String()
		approval = &value
	}
	tu := outcome.delivery.Evidence.TokenUse
	if !tu.Valid {
		tu = outcome.pending.TokenUse
	}
	if tu.Valid {
		value := tu.UUID.String()
		tokenUse = &value
	}
	var recorded bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(
		SELECT 1 FROM audit_events e
		WHERE e.event_type='access.delivery.decision'
		  AND e.subject_id=$1
		  AND e.occurred_at > $2
		  AND e.data->>'reason'='allowed'
		  AND NOT EXISTS (SELECT FROM audit_events queued
			WHERE queued.event_type='managed-script.run-requested'
			AND queued.actor_user_id=e.actor_user_id AND queued.occurred_at=e.occurred_at
			AND queued.subject_id=(SELECT script_id FROM managed_script_run_requests WHERE id=$1))
		  AND e.data->>'assignment' IS NOT DISTINCT FROM $3
		  AND e.data->>'approval' IS NOT DISTINCT FROM $4
		  AND e.data->>'tokenUse' IS NOT DISTINCT FROM $5
	)`, outcome.pending.RequestID, outcome.requestedAt, assignment, approval, tokenUse).Scan(&recorded); err != nil {
		return false, ErrUnavailable
	}
	return recorded, nil
}
