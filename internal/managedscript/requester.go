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
	work      Work
	requester uuid.NullUUID
	agentUse  uuid.NullUUID // the credential use that asked, if an agent did
	approved  bool          // a live assignment approves the revision
	inScope   bool          // the Mac is in the requester's device groups
}

// requesterRights is what one requester may do now for this device.
type requesterRights struct{ runs, manages, unread bool }

// rightsOf reads a requester's rights and device scope without a lock. The
// Mac's row is locked here, and a person's own request locks their row before
// the Mac's, so a lock could deadlock. A change that commits after this read
// counts at the Mac's next fetch.
func rightsOf(ctx context.Context, tx pgx.Tx, device uuid.UUID, request openRequest) (requesterRights, error) {
	if !request.requester.Valid {
		return requesterRights{}, nil
	}
	if request.agentUse.Valid {
		if err := auth.RequireAgentUse(ctx, tx, request.agentUse.UUID, authz.ScriptsRun, false); errors.Is(err, auth.ErrSessionUnavailable) {
			return requesterRights{}, nil
		} else if err != nil {
			return requesterRights{}, ErrUnavailable
		}
	}
	principal, err := auth.ResolveActiveUserPrincipal(ctx, tx, request.requester.UUID, auth.LockNone)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return requesterRights{}, nil
	}
	if err != nil {
		return requesterRights{}, ErrUnavailable
	}
	actor := auth.Actor{Principal: principal, TokenUse: request.agentUse}
	target := devicescope.Target{Kind: devicescope.TargetEndpoint, ID: device}
	runDecision, err := auth.Decide(ctx, tx, actor, auth.CapabilityOperation("managedscript.run-now.deliver", authz.ScriptsRun), target)
	if err != nil {
		return requesterRights{}, ErrUnavailable
	}
	if runDecision.Result != auth.Permit {
		return requesterRights{}, nil
	}
	manageDecision, err := auth.Decide(ctx, tx, actor, auth.CapabilityOperation("managedscript.run-now.manage-deliver", authz.ScriptsRun, authz.ScriptsManage), target)
	if err != nil {
		return requesterRights{}, ErrUnavailable
	}
	return requesterRights{runs: true, manages: manageDecision.Result == auth.Permit}, nil
}

// A failed read aborts a Postgres transaction. Keep that failure inside a
// savepoint so unrelated requests and assignments can still reach the Mac.
func checkRequester(ctx context.Context, tx pgx.Tx, device uuid.UUID, request openRequest) (requesterRights, error) {
	check, err := tx.Begin(ctx)
	if err != nil {
		return requesterRights{}, ErrUnavailable
	}
	rights, err := rightsOf(ctx, check, device, request)
	if err != nil {
		if check.Rollback(ctx) != nil {
			return requesterRights{}, ErrUnavailable
		}
		obs.Logger(ctx).WarnContext(ctx, "queued script requester check failed, will retry")
		return requesterRights{unread: true}, nil
	}
	if check.Commit(ctx) != nil {
		return requesterRights{}, ErrUnavailable
	}
	return rights, nil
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

// standingWork returns the requests that may still run, and closes a Run now that
// nobody who asked for it could ask for today. The rule is RunNow's own. The caller
// holds the Mac's row, and share locks on the requests and their scripts.
func standingWork(ctx context.Context, tx pgx.Tx, device uuid.UUID, open []openRequest) ([]Work, error) {
	type who struct {
		user uuid.UUID
		use  uuid.NullUUID
	}
	type run struct {
		script  uuid.UUID
		expires time.Time
	}
	var work []Work
	var order []run
	known, asked, standing := map[who]requesterRights{}, map[run][]openRequest{}, map[uuid.UUID]bool{}
	unread := map[uuid.UUID]bool{}
	for _, request := range open {
		if request.work.Trigger == "retry" && !request.requester.Valid {
			// Assignment-backed standing retries use an explicit system actor;
			// personal requests must retain their original requester.
			decision, err := auth.Decide(ctx, tx, auth.SystemJobActor(auth.SystemPurposeScriptRetry),
				auth.Operation{Key: auth.OpKeyScriptRetry},
				devicescope.Target{Kind: devicescope.TargetEndpoint, ID: device})
			if err != nil {
				return nil, ErrUnavailable
			}
			if decision.Result == auth.Permit {
				work = append(work, request.work)
			}
			continue
		}
		if !request.requester.Valid {
			// A personal request without a requester fails closed.
			key := run{request.work.ScriptID, request.work.Expires.UTC()}
			if asked[key] == nil {
				order = append(order, key)
			}
			asked[key] = append(asked[key], request)
			continue
		}
		person := who{request.requester.UUID, request.agentUse}
		rights, found := known[person]
		if !found {
			var err error
			if rights, err = checkRequester(ctx, tx, device, request); err != nil {
				return nil, err
			}
			known[person] = rights
		}
		unread[request.work.EntryID] = rights.unread
		standing[request.work.EntryID] = rights.runs && (rights.manages || request.approved)
		key := run{request.work.ScriptID, request.work.Expires.UTC()}
		if asked[key] == nil {
			order = append(order, key)
		}
		asked[key] = append(asked[key], request)
	}
	var ended []uuid.UUID
	for _, key := range order {
		requests := asked[key]
		allowed, deferred := false, false
		for _, request := range requests {
			switch {
			case standing[request.work.EntryID]:
				allowed = true
			case unread[request.work.EntryID]:
				deferred = true
			default:
				ended = append(ended, request.work.EntryID)
			}
		}
		if allowed {
			item := requests[0].work
			id, err := runEntryID(ctx, tx, device, key.script, int64(item.Revision), key.expires) // #nosec G115 -- read from a positive bigint.
			if err != nil {
				return nil, err
			}
			item.EntryID = id
			work = append(work, item)
		} else if !deferred {
			obs.Logger(ctx).InfoContext(ctx, "a queued script run ended because whoever asked for it may no longer run it",
				"deviceId", device.String(), "scriptId", key.script.String())
		}
	}
	if len(ended) > 0 {
		rows, err := tx.Query(ctx, `UPDATE managed_script_run_requests SET completed_at=clock_timestamp(),closed_reason='requester-ended'
 WHERE id=ANY($1::uuid[]) AND completed_at IS NULL RETURNING id,completed_at`, ended)
		if err != nil {
			return nil, ErrUnavailable
		}
		entries, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (audit.Entry, error) {
			var id uuid.UUID
			var at time.Time
			if err := row.Scan(&id, &at); err != nil {
				return nil, err
			}
			return audit.NewOperationTargetTerminal(audit.Server(), id.String(), device.String(), audit.OperationTargetAuthorityRevoked, audit.OperationTerminalAuthorityRevoked, at.UTC())
		})
		if err != nil || audit.NewPostgresAppender().AppendSet(ctx, tx, entries) != nil {
			return nil, ErrUnavailable
		}
	}
	return work, nil
}

// handedOut reports whether a document signed for the Mac ever held the request.
func handedOut(ctx context.Context, tx pgx.Tx, device, request uuid.UUID) (bool, error) {
	var given bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM script_work_documents d JOIN script_work_entries e ON e.document_id=d.id WHERE d.device_id=$1 AND e.entry_id=$2)`, device, request).Scan(&given); err != nil {
		return false, ErrUnavailable
	}
	return given, nil
}
