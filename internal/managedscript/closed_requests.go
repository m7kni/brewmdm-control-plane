package managedscript

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ClosedRequest is a withdrawn Run now. The Mac may still report a run
// that began before the withdrawal.
type ClosedRequest struct {
	ID             string    `json:"id"`
	DeviceID       string    `json:"deviceId"`
	DeviceName     string    `json:"deviceName"`
	ScriptID       string    `json:"scriptId"`
	ScriptName     string    `json:"scriptName"`
	ScriptRevision int64     `json:"scriptRevision"`
	ClosedAt       time.Time `json:"closedAt"`
	ClosedReason   string    `json:"closedReason"`
}

// ClosedRequests returns the last withdrawal for each shared run, only
// when everyone who asked has lost it. A result belongs in run history.
func (s *Service) ClosedRequests(ctx context.Context, session auth.Session, filter RunFilter) ([]ClosedRequest, error) {
	if !s.ready(ctx) {
		return nil, ErrInvalid
	}
	script, device, err := filter.scope()
	if err != nil {
		return nil, err
	}
	if session.SelectedGrant != nil {
		return nil, ErrForbidden
	}
	var closed []ClosedRequest
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		scope, err := authorizeRead(ctx, tx, session, now, authz.ScriptsRun, "managedscript.closed-requests")
		if err != nil {
			return err
		}
		if err := checkReadFilters(ctx, tx, scope, script, device, false); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `WITH access_scope AS MATERIALIZED (
			SELECT fleet, group_id FROM public.access_rows($3::uuid, $4::uuid[], false, NULL::uuid[])
		), requests AS (
			SELECT q.*,row_number() OVER (PARTITION BY CASE WHEN q.starts_at IS NULL AND q.episode_id IS NULL THEN NULL::uuid ELSE q.id END,
				device_id,script_id,script_revision,expires_at
				ORDER BY completed_at DESC NULLS FIRST,id DESC) AS latest,
				bool_and(closed_reason IS NOT NULL AND closed_reason <> 'answered') OVER
					(PARTITION BY CASE WHEN q.starts_at IS NULL AND q.episode_id IS NULL THEN NULL::uuid ELSE q.id END,
						device_id,script_id,script_revision,expires_at) AS withdrawn
			FROM managed_script_run_requests q
			WHERE q.origin='run-now' AND ($1::uuid IS NULL OR script_id=$1) AND ($2::uuid IS NULL OR device_id=$2)
		)
		SELECT q.id::text,q.device_id::text,e.name,q.script_id::text,s.name,q.script_revision,q.completed_at,q.closed_reason
		FROM requests q JOIN managed_endpoints e ON e.id=q.device_id JOIN managed_scripts s ON s.id=q.script_id
		WHERE latest=1 AND withdrawn AND q.completed_at<q.expires_at
		  AND `+visibleHistoryScript+`
		  AND (EXISTS (SELECT 1 FROM access_scope WHERE fleet) OR EXISTS (
			SELECT 1 FROM access_scope sc
			JOIN device_groups g ON g.id = sc.group_id
			JOIN device_group_memberships m ON m.group_id = g.id AND m.revision = g.current_revision
			WHERE m.endpoint_id = e.id
		  ))
		ORDER BY q.completed_at DESC,q.id DESC LIMIT $5`, script, device, scope.actor.Principal.UserID, scope.qualified, limits.PageSize)
		if err != nil {
			return ErrUnavailable
		}
		closed, err = pgx.CollectRows(rows, pgx.RowToStructByPos[ClosedRequest])
		if err != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return closed, nil
}
