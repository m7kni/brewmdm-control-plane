package layercompose

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layering"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
)

// Worker expands authoring and membership changes before evaluating dirty
// enrolments. Its paused state is a brake on decisions, not on existing unit
// delivery pipelines. The process singleton is enforced at runtime startup.
type Worker struct {
	pool     *pgxpool.Pool
	profiles *profiles.PostgresStore
	registry *layering.Registry
	metrics  *obs.MDMLayerMetrics
	logger   *slog.Logger
}

func NewWorker(pool *pgxpool.Pool, profiles *profiles.PostgresStore, registry *layering.Registry) *Worker {
	return NewWorkerWithLogger(pool, profiles, registry, nil)
}

func NewWorkerWithLogger(pool *pgxpool.Pool, profiles *profiles.PostgresStore, registry *layering.Registry, logger *slog.Logger) *Worker {
	return NewWorkerWithMeterProvider(pool, profiles, registry, logger, otel.GetMeterProvider())
}

// NewWorkerWithMeterProvider binds instruments and the database callback to the
// server's configured provider. Close unregisters the callback before shutdown.
func NewWorkerWithMeterProvider(pool *pgxpool.Pool, profiles *profiles.PostgresStore, registry *layering.Registry, logger *slog.Logger, provider metric.MeterProvider) *Worker {
	if pool == nil {
		return nil
	}
	w := &Worker{pool: pool, profiles: profiles, registry: registry, logger: logger}
	metrics, err := obs.NewMDMLayerMetrics(provider, w.snapshot)
	if err != nil {
		return nil
	}
	w.metrics = metrics
	return w
}

func (w *Worker) Close() error {
	if w == nil {
		return nil
	}
	return w.metrics.Close()
}

func (w *Worker) snapshot(ctx context.Context) (obs.MDMLayerSnapshot, error) {
	state := obs.MDMLayerSnapshot{}
	if err := w.pool.QueryRow(ctx, `SELECT count(*) FILTER(WHERE targeting='live'),count(*) FILTER(WHERE targeting='carried-forward'),count(*) FILTER(WHERE targeting='none') FROM mdm_layer_device_state`).Scan(&state.Live, &state.CarriedForward, &state.None); err != nil {
		return state, err
	}
	rows, err := w.pool.Query(ctx, `SELECT evaluation.withheld_changes FROM mdm_layer_device_state head JOIN mdm_layer_evaluations evaluation ON evaluation.id=head.latest_evaluation_id WHERE jsonb_array_length(evaluation.withheld_changes)>0`)
	if err != nil {
		return state, err
	}
	defer rows.Close()
	now := time.Now().UTC()
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return state, err
		}
		var changes []WithheldChange
		if err := json.Unmarshal(raw, &changes); err != nil {
			return state, err
		}
		for _, item := range changes {
			if item.Kind != "revocation" && item.Kind != "membership-unverified" {
				continue
			}
			age := now.Sub(item.WithheldSince).Seconds()
			if age > state.OldestWithheldRevocationSeconds {
				state.OldestWithheldRevocationSeconds = age
			}
		}
	}
	return state, rows.Err()
}

func (w *Worker) paused(ctx context.Context) (bool, error) {
	var paused bool
	err := w.pool.QueryRow(ctx, `SELECT composer_paused FROM mdm_layer_control WHERE singleton=true`).Scan(&paused)
	return paused, err
}

// Tick preserves dirty heads on transient lock failures and evaluates at most
// 32 enrolments. The existing profile routing/observer workers are independent
// and continue even while this composer is paused.
func (w *Worker) Tick(ctx context.Context) error {
	_, err := w.TickEvaluations(ctx)
	return err
}

// TickEvaluations is Tick reporting how many dirty enrolments it selected for
// evaluation, so a caller can tell a tick that did work from an idle one. The
// count is the only addition: every query, error and return is Tick's.
func (w *Worker) TickEvaluations(ctx context.Context) (int, error) {
	if w == nil || w.pool == nil {
		return 0, errors.New("layer worker unavailable")
	}
	paused, err := w.paused(ctx)
	if err != nil || paused {
		return 0, err
	}
	if err := w.Expand(ctx); err != nil {
		return 0, err
	}
	// A retired enrolment keeps its head, and evaluateTx refuses it, so selecting
	// one would only fail again at every retry.
	rows, err := w.pool.Query(ctx, `SELECT head.enrolment_id FROM mdm_layer_device_state head WHERE (head.dirty_seq>head.evaluated_seq OR head.retry_after<=clock_timestamp()) AND (head.retry_after IS NULL OR head.retry_after<=clock_timestamp()) AND NOT EXISTS(SELECT 1 FROM mdm_enrolments enrolment JOIN mdm_retired_device_channels retired ON retired.device_channel_id=enrolment.device_channel_id WHERE enrolment.id=head.enrolment_id) ORDER BY head.updated_at,head.enrolment_id LIMIT 32`)
	if err != nil {
		return 0, err
	}
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return 0, err
	}
	for _, id := range ids {
		if err := w.EvaluateEnrolment(ctx, id); err != nil {
			if ctx.Err() != nil {
				return len(ids), nil
			}
			var pgErr *pgconn.PgError
			backoff := "30 seconds"
			if errors.As(err, &pgErr) && pgErr.Code == "55P03" {
				backoff = "5 seconds"
			}
			if w.logger != nil {
				w.logger.WarnContext(ctx, "MDM layer evaluation deferred", "error.class", "unavailable", "retry.after", backoff)
			}
			_, saveErr := w.pool.Exec(ctx, `UPDATE mdm_layer_device_state SET retry_after=clock_timestamp()+$2::interval,updated_at=clock_timestamp() WHERE enrolment_id=$1`, id, backoff)
			if saveErr != nil {
				return len(ids), saveErr
			}
		}
	}
	return len(ids), nil
}

// Expand locks and consumes at most 256 triggers. A transaction failure keeps
// both the trigger and its unexpanded membership revision for a future tick.
func (w *Worker) Expand(ctx context.Context) error {
	if w == nil || w.pool == nil {
		return errors.New("layer worker storage unavailable")
	}
	paused, err := w.paused(ctx)
	if err != nil || paused {
		return err
	}
	return store.WithTx(ctx, w.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var paused bool
		if err := tx.QueryRow(ctx, `SELECT composer_paused FROM mdm_layer_control WHERE singleton=true`).Scan(&paused); err != nil {
			return err
		}
		if paused {
			return nil
		}
		// Newly enrolled device channels require an initial composition even if
		// no assignment has emitted a trigger yet.
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_device_state(enrolment_id) SELECT id FROM mdm_enrolments enrolment WHERE enrolment.enabled AND enrolment.user_channel_id IS NULL AND NOT EXISTS(SELECT 1 FROM mdm_layer_device_state head WHERE head.enrolment_id=enrolment.id) ORDER BY id LIMIT 256 ON CONFLICT DO NOTHING`); err != nil {
			return err
		}
		affected := map[uuid.UUID]struct{}{}
		rows, err := tx.Query(ctx, `DELETE FROM mdm_layer_triggers WHERE id IN (SELECT id FROM mdm_layer_triggers WHERE kind<>'standing_profile' ORDER BY id LIMIT 256) RETURNING id,kind,enrolment_id,group_id,assignment_id`)
		if err != nil {
			return err
		}
		type trigger struct {
			id                           int64
			kind                         string
			enrolment, group, assignment *uuid.UUID
		}
		var triggers []trigger
		for rows.Next() {
			var item trigger
			if err := rows.Scan(&item.id, &item.kind, &item.enrolment, &item.group, &item.assignment); err != nil {
				rows.Close()
				return err
			}
			triggers = append(triggers, item)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		for _, item := range triggers {
			if item.enrolment != nil {
				affected[*item.enrolment] = struct{}{}
			}
			if item.group != nil {
				if err := w.expandGroup(ctx, tx, *item.group, affected); err != nil {
					return err
				}
			}
			if item.assignment != nil {
				if err := w.expandCited(ctx, tx, "assignment", *item.assignment, affected); err != nil {
					return err
				}
			}
		}
		if err := expandStandingProfile(ctx, tx, affected); err != nil {
			return err
		}
		// Canonical order: Expand takes priority rows and then heads; the
		// composer takes the head and then priority rows. The two never wait on
		// each other at the priority row because Expand writes only the
		// non-key last_expanded_revision and so locks FOR NO KEY UPDATE, while
		// the composer's claim fence locks FOR KEY SHARE (claim_fence.go).
		// SetGroupPriority's explicit FOR UPDATE still excludes both.
		groups, err := tx.Query(ctx, `SELECT priority.group_id,groups.current_revision FROM mdm_layer_group_priorities priority JOIN device_groups groups ON groups.id=priority.group_id WHERE groups.current_revision<>priority.last_expanded_revision ORDER BY priority.group_id FOR NO KEY UPDATE OF priority SKIP LOCKED LIMIT 256`)
		if err != nil {
			return err
		}
		type changedGroup struct {
			id       uuid.UUID
			revision int64
		}
		var changed []changedGroup
		for groups.Next() {
			var g changedGroup
			if err := groups.Scan(&g.id, &g.revision); err != nil {
				groups.Close()
				return err
			}
			changed = append(changed, g)
		}
		err = groups.Err()
		groups.Close()
		if err != nil {
			return err
		}
		for _, g := range changed {
			if err := w.expandGroup(ctx, tx, g.id, affected); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE mdm_layer_group_priorities SET last_expanded_revision=$2 WHERE group_id=$1`, g.id, g.revision); err != nil {
				return err
			}
		}
		changedHeads, err := tx.Query(ctx, `SELECT head.enrolment_id FROM mdm_layer_device_state head JOIN mdm_enrolments enrolment ON enrolment.id=head.enrolment_id JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id LEFT JOIN mdm_agent_device_correlations corr ON corr.device_channel_id=enrolment.device_channel_id WHERE head.dirty_seq=head.evaluated_seq AND (head.correlation_agent_device_id IS DISTINCT FROM corr.agent_device_id OR head.correlation_status IS DISTINCT FROM corr.status OR head.adapter_version IS DISTINCT FROM $1 OR enrolment.updated_at>head.updated_at OR device.updated_at>head.updated_at) ORDER BY head.enrolment_id LIMIT 256`, w.adapterVersion())
		if err != nil {
			return err
		}
		for changedHeads.Next() {
			var id uuid.UUID
			if err := changedHeads.Scan(&id); err != nil {
				changedHeads.Close()
				return err
			}
			affected[id] = struct{}{}
		}
		err = changedHeads.Err()
		changedHeads.Close()
		if err != nil {
			return err
		}
		ids := make([]uuid.UUID, 0, len(affected))
		for id := range affected {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i].String() < ids[j].String() })
		for _, id := range ids {
			if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_device_state(enrolment_id) SELECT id FROM mdm_enrolments WHERE id=$1 ON CONFLICT (enrolment_id) DO UPDATE SET dirty_seq=mdm_layer_device_state.dirty_seq+1,updated_at=clock_timestamp()`, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// Expand one page per tick. Walk existing heads, not the current eligible
// audience: a target that stopped matching can still hold an old citation or
// owned effect. Fresh heads independently evaluate the current selector set.
func expandStandingProfile(ctx context.Context, tx pgx.Tx, affected map[uuid.UUID]struct{}) error {
	var assignment uuid.UUID
	var after *uuid.UUID
	// Claim the page with DELETE, as for ordinary triggers. The returned row
	// belongs only to the deleting transaction; no UPDATE grant is needed.
	err := tx.QueryRow(ctx, `DELETE FROM mdm_layer_triggers WHERE id=(SELECT id FROM mdm_layer_triggers
WHERE kind='standing_profile' ORDER BY id LIMIT 1)
RETURNING assignment_id,after_enrolment_id`).Scan(&assignment, &after)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	const page = 256
	rows, err := tx.Query(ctx, `SELECT enrolment_id FROM mdm_layer_device_state
WHERE enrolment_id>COALESCE($1::uuid,'00000000-0000-0000-0000-000000000000'::uuid)
ORDER BY enrolment_id LIMIT $2`, after, page+1)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return err
	}
	if len(ids) > page {
		ids = ids[:page]
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_triggers(kind,assignment_id,after_enrolment_id)
VALUES('standing_profile',$1,$2)`, assignment, ids[page-1]); err != nil {
			return err
		}
	}
	for _, id := range ids {
		affected[id] = struct{}{}
	}
	return nil
}

func (w *Worker) adapterVersion() string {
	// Revisit existing heads as well as new triggers: previous evaluations
	// could select endpoint groups from a suggested link.
	const adapters = "+filevault.v1+group-members.v2"
	if w.registry == nil {
		return "v1" + adapters
	}
	return w.registry.Version + adapters
}

func (w *Worker) expandCited(ctx context.Context, tx pgx.Tx, kind string, id uuid.UUID, affected map[uuid.UUID]struct{}) error {
	rows, err := tx.Query(ctx, `SELECT enrolment_id FROM mdm_layer_enrolment_citations WHERE cited_kind=$1 AND cited_id=$2`, kind, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var e uuid.UUID
		if err := rows.Scan(&e); err != nil {
			return err
		}
		affected[e] = struct{}{}
	}
	return rows.Err()
}

// Include suggestions when scheduling a refresh of carried claims. Only a
// verified link can select a new claim in the composer.
func (w *Worker) expandGroup(ctx context.Context, tx pgx.Tx, group uuid.UUID, affected map[uuid.UUID]struct{}) error {
	if err := w.expandCited(ctx, tx, "group", group, affected); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT enrolment.id FROM device_groups g
JOIN device_group_memberships membership ON membership.group_id=g.id AND membership.revision=g.current_revision
JOIN mdm_agent_device_correlations corr ON corr.agent_device_id=membership.endpoint_id AND corr.status IN ('verified','high')
JOIN mdm_enrolments enrolment ON enrolment.device_channel_id=corr.device_channel_id WHERE g.id=$1
UNION ALL
SELECT membership.enrolment_id FROM device_groups g
JOIN device_group_enrolment_memberships membership ON membership.group_id=g.id AND membership.revision=g.current_revision
WHERE g.id=$1`, group)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var e uuid.UUID
		if err := rows.Scan(&e); err != nil {
			return err
		}
		affected[e] = struct{}{}
	}
	return rows.Err()
}
