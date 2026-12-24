package nodes

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The maintenance lease picks the one node that runs the scheduled work. The
// holder renews every LeaseRenewInterval, the database frees the lease
// LeaseLength after the last renewal, and the holder stops its own work
// LeaseLocalDeadline after it sent that renewal. The local deadline is inside
// the lease, so a holder that cannot reach the database stops before another
// node can take over. These are internal schedules, not protocol bounds.
const (
	LeaseRenewInterval = HeartbeatInterval
	LeaseLength        = 30 * time.Second
	LeaseLocalDeadline = 25 * time.Second

	leaseStepTimeout   = 5 * time.Second
	staleNodeSweepTick = time.Minute
)

// leaseStore is the database side of the lease. Every comparison it makes is
// on the database clock.
type leaseStore interface {
	// acquire takes the lease when it is free or expired, and returns its new
	// generation. A node built for another schema is never given it.
	acquire(ctx context.Context) (generation int64, held bool, err error)
	// renew extends the lease this node took at generation; held is false when
	// another node has taken it since.
	renew(ctx context.Context, generation int64) (held bool, err error)
	// release frees the lease this node took at generation.
	release(ctx context.Context, generation int64) error
	// removeStaleNodes deletes the rows nothing has refreshed for 24 hours, and
	// sooner those a replacement has made good.
	removeStaleNodes(ctx context.Context) error
}

// Lease is one node's claim on the maintenance lease.
type Lease struct {
	registry *Registry
	store    leaseStore
	logger   *slog.Logger
}

// NewLease returns the maintenance lease as registry's node sees it.
func NewLease(registry *Registry) (*Lease, error) {
	if registry == nil || registry.pool == nil || registry.logger == nil {
		return nil, errors.New("maintenance lease dependencies are unavailable")
	}
	return &Lease{
		registry: registry,
		store:    postgresLeaseStore{pool: registry.pool, nodeID: registry.identity.NodeID, schemaDigest: registry.identity.SchemaDigest},
		logger:   registry.logger,
	}, nil
}

// Run tries for the lease every LeaseRenewInterval and runs work while this
// node holds it. The context given to work ends when the lease is lost, when
// the local deadline passes without a renewal, when the node starts to drain,
// when a newer release has migrated the database and when ctx ends; the lease
// is then released once work has returned, and Run tries for it again unless
// the node is draining or on another release's schema. Run returns nil when ctx
// ends. If work returns while it still holds the lease, the lease is released
// and Run returns work's error, so a failed set of work never keeps the lease.
func (lease *Lease) Run(ctx context.Context, work func(context.Context) error) error {
	if lease == nil || lease.registry == nil || lease.store == nil || lease.logger == nil || ctx == nil || work == nil {
		return errors.New("maintenance lease dependencies are unavailable")
	}
	for {
		if ctx.Err() != nil {
			return nil
		}
		if lease.registry.mayRunScheduledWork() {
			sent := time.Now()
			generation, held, err := lease.acquire(ctx)
			switch {
			case err != nil:
				if ctx.Err() == nil {
					lease.logger.WarnContext(ctx, "maintenance lease could not be requested", "error.type", "unavailable")
				}
			case held:
				if stopped, err := lease.hold(ctx, generation, sent, work); stopped {
					return err
				}
			}
		}
		wait := time.NewTimer(LeaseRenewInterval)
		select {
		case <-ctx.Done():
			wait.Stop()
			return nil
		case <-wait.C:
		}
	}
}

func (lease *Lease) acquire(ctx context.Context) (int64, bool, error) {
	step, cancel := context.WithTimeout(ctx, leaseStepTimeout)
	defer cancel()
	return lease.store.acquire(step)
}

// hold runs work under the lease taken at generation, which the database
// granted in answer to a request sent at renewed. stopped reports that Run
// should return err; otherwise the lease is gone and Run tries again.
func (lease *Lease) hold(ctx context.Context, generation int64, renewed time.Time, work func(context.Context) error) (stopped bool, err error) {
	workCtx, stopWork := context.WithCancel(ctx)
	defer stopWork()
	// The deadline is counted on this node's monotonic clock from the moment the
	// last answered request was sent, so it ends before the lease that answer
	// granted. It fires on its own timer: a renewal that never returns cannot
	// hold it back.
	deadline := time.AfterFunc(time.Until(renewed.Add(LeaseLocalDeadline)), stopWork)
	defer deadline.Stop()
	lease.registry.leaseHeld.Store(1)
	defer lease.registry.leaseHeld.Store(0)
	lease.logger.InfoContext(ctx, "maintenance lease acquired; this node runs the scheduled work")

	// workErr is safe to read once done is closed.
	var workErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		workErr = work(workCtx)
	}()
	lease.removeStaleNodes(ctx)
	renewals := time.NewTicker(LeaseRenewInterval)
	defer renewals.Stop()
	sweeps := time.NewTicker(staleNodeSweepTick)
	defer sweeps.Stop()
	superseded := lease.registry.supersededSignal()
	for {
		select {
		case <-done:
			lease.release(ctx, generation)
			switch {
			case ctx.Err() != nil:
				return true, nil
			case workCtx.Err() == nil:
				// The work ended on its own while this node held the lease.
				if workErr == nil {
					workErr = errors.New("scheduled work stopped unexpectedly")
				}
				return true, workErr
			}
			lease.logger.WarnContext(ctx, "maintenance lease was not renewed in time; this node stopped the scheduled work")
			return false, nil
		case <-ctx.Done():
			stopWork()
			<-done
			lease.release(ctx, generation)
			return true, nil
		case <-lease.registry.Draining():
			stopWork()
			<-done
			lease.release(ctx, generation)
			lease.logger.InfoContext(ctx, "maintenance lease released; this node is stopping")
			return false, nil
		case <-superseded:
			stopWork()
			<-done
			lease.release(ctx, generation)
			lease.logger.InfoContext(ctx, "maintenance lease released; a newer release migrated the database")
			return false, nil
		case <-sweeps.C:
			lease.removeStaleNodes(ctx)
		case <-renewals.C:
			sent := time.Now()
			step, cancel := context.WithTimeout(ctx, leaseStepTimeout)
			held, renewErr := lease.store.renew(step, generation)
			cancel()
			if renewErr != nil {
				if ctx.Err() == nil {
					lease.logger.WarnContext(ctx, "maintenance lease renewal failed", "error.type", "unavailable")
				}
				continue
			}
			if !held {
				stopWork()
				<-done
				lease.logger.WarnContext(ctx, "maintenance lease was taken by another node; this node stopped the scheduled work")
				return ctx.Err() != nil, nil
			}
			deadline.Reset(time.Until(sent.Add(LeaseLocalDeadline)))
		}
	}
}

// release frees the lease after the work has returned. It runs when ctx may
// already have ended, so it takes its own bounded context.
func (lease *Lease) release(ctx context.Context, generation int64) {
	step, cancel := context.WithTimeout(context.WithoutCancel(ctx), leaseStepTimeout)
	defer cancel()
	if err := lease.store.release(step, generation); err != nil {
		lease.logger.WarnContext(ctx, "maintenance lease could not be released; it frees itself when it expires", "error.type", "unavailable")
	}
}

func (lease *Lease) removeStaleNodes(ctx context.Context) {
	step, cancel := context.WithTimeout(ctx, leaseStepTimeout)
	defer cancel()
	if err := lease.store.removeStaleNodes(step); err != nil && ctx.Err() == nil {
		lease.logger.WarnContext(ctx, "stale control plane nodes could not be removed", "error.type", "unavailable")
	}
}

type postgresLeaseStore struct {
	pool         *pgxpool.Pool
	nodeID       uuid.UUID
	schemaDigest string
}

func (store postgresLeaseStore) acquire(ctx context.Context) (int64, bool, error) {
	var generation int64
	err := store.pool.QueryRow(ctx, `UPDATE control_plane_leases
   SET holder_node_id = $1, generation = generation + 1, acquired_at = now(),
       expires_at = now() + make_interval(secs => $3)
 WHERE name = 'maintenance' AND (holder_node_id IS NULL OR expires_at <= now())
   AND (SELECT digest FROM brewmdm_schema_state WHERE singleton) = $2
RETURNING generation`, store.nodeID, store.schemaDigest, LeaseLength.Seconds()).Scan(&generation)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("acquire maintenance lease: %w", err)
	}
	return generation, true, nil
}

func (store postgresLeaseStore) renew(ctx context.Context, generation int64) (bool, error) {
	tag, err := store.pool.Exec(ctx, `UPDATE control_plane_leases SET expires_at = now() + make_interval(secs => $3)
 WHERE name = 'maintenance' AND holder_node_id = $1 AND generation = $2`, store.nodeID, generation, LeaseLength.Seconds())
	if err != nil {
		return false, fmt.Errorf("renew maintenance lease: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// release leaves the expiry at the moment of release, which is when the lease
// became free.
func (store postgresLeaseStore) release(ctx context.Context, generation int64) error {
	if _, err := store.pool.Exec(ctx, `UPDATE control_plane_leases SET holder_node_id = NULL, expires_at = now()
 WHERE name = 'maintenance' AND holder_node_id = $1 AND generation = $2`, store.nodeID, generation); err != nil {
		return fmt.Errorf("release maintenance lease: %w", err)
	}
	return nil
}

func (store postgresLeaseStore) removeStaleNodes(ctx context.Context) error {
	// A row that stops being live without a clean stop is a fault. It stays for
	// 24 hours, or until a node started after it was last seen has served for 15
	// minutes: that one replaced it. A node that was already running beside it
	// replaces nothing.
	//
	// The sweeping node keeps its own row: after a long silence it can take the
	// lease before its heartbeat catches up, and deleting the row frees it.
	if _, err := store.pool.Exec(ctx, `DELETE FROM control_plane_nodes AS node
 WHERE node.node_id <> $1
   AND (node.last_seen_at < now() - interval '24 hours'
        OR EXISTS (SELECT 1 FROM control_plane_nodes AS replacement
             WHERE replacement.state = 'serving'
               AND replacement.started_at > node.last_seen_at
               AND replacement.started_at <= now() - interval '15 minutes'
               AND replacement.last_seen_at > now() - interval '30 seconds'))`, store.nodeID); err != nil {
		return fmt.Errorf("remove stale control plane nodes: %w", err)
	}
	return nil
}
