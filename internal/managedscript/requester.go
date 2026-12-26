package managedscript

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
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
// has no requester.
type openRequest struct {
	work       Work
	requester  uuid.NullUUID
	agentUse   uuid.NullUUID // the credential use that asked, if an agent did
	archived   bool          // the script is archived
	superseded bool          // a newer script revision exists
}

type requesterOutcome struct {
	pending  auth.Pending
	delivery auth.Delivery
}

// checkRequester is the per-entry savepoint adapter over auth.CheckDeliveryWith.
// It runs the script approval check inside the same savepoint so the group
// lease, user, role, token and approving assignment locks stay held through
// commit and a busy lock rolls back cleanly before one bounded jittered retry.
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
	if request.archived {
		return requesterOutcome{
			pending: pending,
			delivery: auth.Delivery{
				Result:   auth.Close,
				Reason:   string(audit.AccessDeliveryArchived),
				Evidence: auth.Evidence{Target: target, TokenUse: request.agentUse},
			},
		}, nil
	}
	if request.superseded {
		return requesterOutcome{
			pending: pending,
			delivery: auth.Delivery{
				Result:   auth.Close,
				Reason:   string(audit.AccessDeliveryApprovalEnded),
				Evidence: auth.Evidence{Target: target, TokenUse: request.agentUse},
			},
		}, nil
	}
	approvalCheck := func(ctx context.Context, sp pgx.Tx, actor auth.Actor, decision auth.Delivery) (auth.Delivery, error) {
		// Lock the approving assignment (IDs ascending) inside the same savepoint.
		var approvalID uuid.UUID
		err := sp.QueryRow(ctx, `SELECT a.id FROM managed_script_assignments a
			WHERE a.script_id=$1 AND a.removed_at IS NULL AND a.approved_revision=$2
			ORDER BY a.id LIMIT 1 FOR SHARE NOWAIT`,
			request.work.ScriptID, int64(request.work.Revision)).Scan(&approvalID) // #nosec G115 -- read from positive bigint.
		if err == nil {
			decision.Evidence.Approval = uuid.NullUUID{UUID: approvalID, Valid: true}
			return decision, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return auth.Delivery{}, err
		}
		// Without a live assignment approval, only a requester holding
		// scripts.manage may directly approve a Run now request.
		manageDecision, err := auth.Decide(ctx, sp, actor,
			auth.OperationFor("managedscript.run-now.manage-deliver", authz.ScriptsManage))
		if err != nil {
			return auth.Delivery{}, err
		}
		if manageDecision.Result == auth.Permit {
			return decision, nil
		}
		return auth.Delivery{
			Result:   auth.Close,
			Reason:   string(audit.AccessDeliveryApprovalEnded),
			Evidence: auth.Evidence{Target: target, TokenUse: request.agentUse},
		}, nil
	}
	delivery, err := auth.CheckDeliveryWith(ctx, tx, pending, deadline, approvalCheck)
	if err != nil {
		return requesterOutcome{}, ErrUnavailable
	}
	return requesterOutcome{pending: pending, delivery: delivery}, nil
}

// checkStandingRetry rechecks an assignment-backed standing retry using an
// explicit system actor and verifies that a live assignment with retry_count>0
// still covers device inside the same savepoint.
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
	if request.archived {
		return requesterOutcome{
			pending: pending,
			delivery: auth.Delivery{
				Result:   auth.Close,
				Reason:   string(audit.AccessDeliveryArchived),
				Evidence: auth.Evidence{Target: target},
			},
		}, nil
	}
	if request.superseded {
		return requesterOutcome{
			pending: pending,
			delivery: auth.Delivery{
				Result:   auth.Close,
				Reason:   string(audit.AccessDeliveryApprovalEnded),
				Evidence: auth.Evidence{Target: target},
			},
		}, nil
	}
	assignmentCheck := func(ctx context.Context, sp pgx.Tx, _ auth.Actor, decision auth.Delivery) (auth.Delivery, error) {
		var approvalID uuid.UUID
		err := sp.QueryRow(ctx, `SELECT a.id FROM managed_script_assignments a
			JOIN device_groups g ON g.id=a.group_id
			JOIN device_group_memberships m ON m.group_id=g.id AND m.revision=g.current_revision AND m.endpoint_id=$1
			WHERE a.script_id=$2 AND a.removed_at IS NULL AND a.approved_revision=$3 AND a.retry_count>0
			ORDER BY a.id LIMIT 1 FOR SHARE OF a, g NOWAIT`,
			device, request.work.ScriptID, int64(request.work.Revision)).Scan(&approvalID) // #nosec G115 -- read from positive bigint.
		if err == nil {
			decision.Evidence.Approval = uuid.NullUUID{UUID: approvalID, Valid: true}
			return decision, nil
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.Delivery{
				Result:   auth.Close,
				Reason:   string(audit.AccessDeliveryScopeEnded),
				Evidence: auth.Evidence{Target: target},
			}, nil
		}
		return auth.Delivery{}, err
	}
	delivery, err := auth.CheckDeliveryWith(ctx, tx, pending, deadline, assignmentCheck)
	if err != nil {
		return requesterOutcome{}, ErrUnavailable
	}
	return requesterOutcome{pending: pending, delivery: delivery}, nil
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

// runEntryID is independent of which requester still authorises delivery.
// The first row identifies the run even after that person's right ends. Prefer
// an ID already sent by an older server so a Mac never runs the same work twice.
func runEntryID(ctx context.Context, tx pgx.Tx, device, script uuid.UUID, revision int64, expires time.Time) (uuid.UUID, error) {
	var id uuid.UUID
	err := tx.QueryRow(ctx, `SELECT q.id FROM managed_script_run_requests q
		WHERE q.device_id=$1 AND q.script_id=$2 AND q.script_revision=$3 AND q.expires_at=$4 AND q.origin='run-now'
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
// shared run proceeds once while at least one authorised requester survives.
// The caller holds the Mac's row, and share locks on the requests and scripts.
func standingWork(ctx context.Context, tx pgx.Tx, device uuid.UUID, open []openRequest) ([]Work, error) {
	type run struct {
		script   uuid.UUID
		revision uint64
		expires  time.Time
	}
	type closedRequest struct {
		id           uuid.UUID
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
			switch outcome.delivery.Result {
			case auth.Allow:
				given, err := handedOut(ctx, tx, device, request.work.EntryID)
				if err != nil {
					return nil, err
				}
				if !given {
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
			key := run{request.work.ScriptID, request.work.Revision, request.work.Expires.UTC()}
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
		outcomes[request.work.EntryID] = outcome
		key := run{request.work.ScriptID, request.work.Revision, request.work.Expires.UTC()}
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
					closedReason: scriptClosedReason(outcome.delivery.Reason),
					outcome:      outcome,
					requester:    true,
				})
			}
		}
		if len(authorised) != 0 {
			item := requests[0].work
			id, err := runEntryID(ctx, tx, device, key.script, int64(item.Revision), key.expires) // #nosec G115 -- read from a positive bigint.
			if err != nil {
				return nil, err
			}
			item.EntryID = id
			given, err := handedOut(ctx, tx, device, id)
			if err != nil {
				return nil, err
			}
			if !given {
				item.Handoff = authorised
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
		err := tx.QueryRow(ctx, `UPDATE managed_script_run_requests SET completed_at=clock_timestamp(),closed_reason=$2
 WHERE id=$1 AND completed_at IS NULL RETURNING completed_at`, item.id, item.closedReason).Scan(&at)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, ErrUnavailable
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
