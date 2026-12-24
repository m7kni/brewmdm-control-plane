// Package nodes is the control plane node registry (#4336): one row for each
// running brewmdmd process, kept current by a heartbeat on the database clock.
// A node is one process. An instance stays the deployment: one database, one
// identity row.
package nodes

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// HeartbeatInterval is how often a node writes its last-seen time. A node is
// live while that time is within 30 seconds of the database clock, and the
// holder of the maintenance lease removes a row nothing has refreshed for 24
// hours. These are internal schedules, like the push dispatcher's lease, not
// protocol bounds.
const HeartbeatInterval = 10 * time.Second

// State is where a node is in its life.
type State string

const (
	StateStarting State = "starting"
	StateServing  State = "serving"
	StateDraining State = "draining"
)

// DrainReason says why a node stopped taking new work.
type DrainReason string

const (
	DrainShutdown   DrainReason = "shutdown"
	DrainSuperseded DrainReason = "superseded"
)

var (
	// ErrNotServing is readiness for a node that is starting or draining.
	ErrNotServing = errors.New("control plane node is not serving")
	// ErrReadOnly is readiness for a node attached to a read-only database
	// session, as after its primary was demoted.
	ErrReadOnly = errors.New("database session is read-only")
	// ErrUnavailable means the registry could not be read or written.
	ErrUnavailable = errors.New("control plane node registry is unavailable")
	// ErrForbidden means the caller may not read the registry.
	ErrForbidden = errors.New("control plane node registry authority is unavailable")
)

var schemaDigestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Identity is what a node records about itself. Nothing in it is secret: the
// fingerprint is a hash of start-up settings that are not secret, and key
// versions already appear in the instance key checks.
type Identity struct {
	// NodeID is the per-process id telemetry already carries as
	// service.instance.id, so a registry row and a trace share one id.
	NodeID            uuid.UUID
	HostLabel         string
	ReleaseVersion    string
	SchemaDigest      string
	ConfigFingerprint [sha256.Size]byte
	// DEKKeyVersions are the wrapping-key versions the node started with,
	// current first.
	DEKKeyVersions []uint32
}

// HostLabel reduces a host name to what the registry stores and the console
// renders: printable ASCII, at most 255 bytes. The name comes from whatever
// started the process, so nothing else is kept.
func HostLabel(hostname string) string {
	var label strings.Builder
	for index := 0; index < len(hostname) && label.Len() < 255; index++ {
		if character := hostname[index]; character >= ' ' && character <= '~' {
			label.WriteByte(character)
		}
	}
	if strings.TrimSpace(label.String()) == "" {
		return "unknown"
	}
	return label.String()
}

// Observation is what one heartbeat read back from the database.
type Observation struct {
	// CommittedSchemaDigest is the digest in the schema ledger.
	CommittedSchemaDigest string
	// LiveNodes counts every live node, this one included.
	LiveNodes int64
	// OtherLiveServing counts the other nodes that are live and serving.
	OtherLiveServing int64
	// SuccessorsServing counts the other live, serving nodes that were built
	// for the committed schema.
	SuccessorsServing int64
	clockOffset       time.Duration
}

// Registry is one node's own row. It is safe for concurrent use.
type Registry struct {
	pool     *pgxpool.Pool
	identity Identity
	versions []int32
	logger   *slog.Logger
	health   *LocalHealth

	mu         sync.Mutex
	state      State
	reason     DrainReason
	startedAt  time.Time
	registered bool
	draining   chan struct{}
	// superseded is closed while the committed schema is another release's, and
	// replaced if the schema becomes this node's again. successor is closed once
	// and for all when a node built for that other schema is seen serving.
	superseded       chan struct{}
	schemaMoved      bool
	successor        chan struct{}
	successorServing bool

	liveNodes         atomic.Int64
	leaseHeld         atomic.Int64
	schemaCurrent     atomic.Int64
	supersededWaiting atomic.Int64
	handovers         metric.Int64Counter
}

// NewRegistry validates the identity against the registry's stored checks, so
// a bad value is refused at composition and not by the first insert.
func NewRegistry(pool *pgxpool.Pool, identity Identity, logger *slog.Logger) (*Registry, error) {
	if pool == nil || logger == nil || identity.NodeID == uuid.Nil ||
		identity.HostLabel != HostLabel(identity.HostLabel) ||
		identity.ReleaseVersion == "" || utf8.RuneCountInString(identity.ReleaseVersion) > 128 ||
		!schemaDigestPattern.MatchString(identity.SchemaDigest) ||
		len(identity.DEKKeyVersions) < 1 || len(identity.DEKKeyVersions) > 2 {
		return nil, errors.New("control plane node identity is invalid")
	}
	versions := make([]int32, len(identity.DEKKeyVersions))
	for index, version := range identity.DEKKeyVersions {
		if version == 0 || version > math.MaxInt32 {
			return nil, errors.New("control plane node identity is invalid")
		}
		versions[index] = int32(version) // #nosec G115 -- bounded immediately above.
	}
	identity.DEKKeyVersions = append([]uint32(nil), identity.DEKKeyVersions...)
	return &Registry{
		pool: pool, identity: identity, versions: versions, logger: logger, state: StateStarting,
		draining: make(chan struct{}), superseded: make(chan struct{}), successor: make(chan struct{}),
	}, nil
}

// NodeID is this node's id.
func (registry *Registry) NodeID() uuid.UUID { return registry.identity.NodeID }

// State is the state this process holds for itself. Readiness reads it, so a
// node that could not tell the database it is draining still fails readiness.
func (registry *Registry) State() State {
	registry.mu.Lock()
	defer registry.mu.Unlock()
	return registry.state
}

// Draining is closed once this node has been told to stop taking work. A node
// never leaves that state.
func (registry *Registry) Draining() <-chan struct{} { return registry.draining }

// SuccessorServing is closed once a heartbeat has found that a newer release
// migrated the database and one of its nodes is live and serving. This node
// must then hand over: it was not built for the committed schema. A schema that
// moved with nothing serving it does not close the channel, so a newer node
// that migrated and died cannot strand the deployment.
func (registry *Registry) SuccessorServing() <-chan struct{} { return registry.successor }

// supersededSignal is closed while the committed schema is another release's.
func (registry *Registry) supersededSignal() <-chan struct{} {
	registry.mu.Lock()
	defer registry.mu.Unlock()
	return registry.superseded
}

// mayRunScheduledWork reports whether this node should ask for the maintenance
// lease: not while it is stopping, and not on another release's schema.
func (registry *Registry) mayRunScheduledWork() bool {
	registry.mu.Lock()
	defer registry.mu.Unlock()
	return registry.state != StateDraining && !registry.schemaMoved
}

func (registry *Registry) setState(state State, reason DrainReason) {
	registry.mu.Lock()
	if state == StateDraining && registry.state != StateDraining && registry.draining != nil {
		close(registry.draining)
	}
	registry.state, registry.reason = state, reason
	registry.mu.Unlock()
}

// Register inserts this node as starting, after the start-up checks passed. It
// refuses with ErrWrappingKeyMissing when the instance envelope has moved to a
// wrapping key this node does not hold.
func (registry *Registry) Register(ctx context.Context) error {
	var startedAt time.Time
	if err := pgx.BeginFunc(ctx, registry.pool, func(tx pgx.Tx) error {
		if err := registry.requireEnvelopeKey(ctx, tx); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `INSERT INTO control_plane_nodes
    (node_id, host_label, release_version, schema_digest, config_fingerprint, dek_key_versions, state, started_at, last_seen_at)
VALUES ($1, $2, $3, $4, $5, $6, 'starting', now(), now())
RETURNING started_at`, registry.identity.NodeID, registry.identity.HostLabel, registry.identity.ReleaseVersion,
			registry.identity.SchemaDigest, registry.identity.ConfigFingerprint[:], registry.versions).Scan(&startedAt)
	}); err != nil {
		return fmt.Errorf("register control plane node: %w", err)
	}
	registry.mu.Lock()
	registry.state, registry.reason, registry.startedAt, registry.registered = StateStarting, "", startedAt, true
	registry.mu.Unlock()
	registry.liveNodes.Store(1)
	registry.schemaCurrent.Store(1)
	return nil
}

// MarkServing records that the HTTP server is listening. A node already told
// to drain stays draining.
func (registry *Registry) MarkServing(ctx context.Context) error {
	if registry.State() == StateDraining {
		return nil
	}
	tag, err := registry.pool.Exec(ctx, `UPDATE control_plane_nodes SET state = 'serving', drain_reason = NULL, last_seen_at = now()
 WHERE node_id = $1 AND state = 'starting'`, registry.identity.NodeID)
	if err != nil {
		return fmt.Errorf("mark control plane node serving: %w", err)
	}
	if tag.RowsAffected() != 1 {
		// The node may have been told to drain since the check above.
		if registry.State() == StateDraining {
			return nil
		}
		return ErrUnavailable
	}
	registry.mu.Lock()
	if registry.state == StateStarting {
		registry.state = StateServing
	}
	registry.mu.Unlock()
	return nil
}

// Heartbeat refreshes this node's last-seen time and reads back, in the same
// round trip, the committed schema digest and how many other nodes are live.
// The digest decides whether this node may still run scheduled work and
// whether it must hand over to a newer release. Every comparison is on the database clock. A node whose row was removed
// while it could not heartbeat registers again in the state it holds.
// After a clock rollback, a future heartbeat cannot prove that a peer
// still serves. Wait for that peer to write another heartbeat.
func (registry *Registry) Heartbeat(ctx context.Context) (Observation, error) {
	registry.mu.Lock()
	state, reason, startedAt, registered := registry.state, registry.reason, registry.startedAt, registry.registered
	registry.mu.Unlock()
	if !registered {
		return Observation{}, ErrUnavailable
	}
	var beats, otherLive, otherServing, successorsServing int64
	var databaseNow time.Time
	var digest *string
	if err := registry.pool.QueryRow(ctx, `WITH beat AS (
    UPDATE control_plane_nodes SET last_seen_at = now() WHERE node_id = $1 RETURNING node_id
)
SELECT now(), (SELECT count(*) FROM beat),
       (SELECT digest FROM brewmdm_schema_state WHERE singleton),
       (SELECT count(*) FROM control_plane_nodes WHERE node_id <> $1 AND last_seen_at > now() - interval '30 seconds' AND last_seen_at <= now()),
       (SELECT count(*) FROM control_plane_nodes WHERE node_id <> $1 AND state = 'serving' AND last_seen_at > now() - interval '30 seconds' AND last_seen_at <= now()),
       (SELECT count(*) FROM control_plane_nodes WHERE node_id <> $1 AND state = 'serving' AND last_seen_at > now() - interval '30 seconds' AND last_seen_at <= now()
           AND schema_digest = (SELECT digest FROM brewmdm_schema_state WHERE singleton))`,
		registry.identity.NodeID).Scan(&databaseNow, &beats, &digest, &otherLive, &otherServing, &successorsServing); err != nil {
		return Observation{}, fmt.Errorf("heartbeat control plane node: %w", err)
	}
	if beats == 0 {
		var drain any
		if reason != "" {
			drain = string(reason)
		}
		if err := pgx.BeginFunc(ctx, registry.pool, func(tx pgx.Tx) error {
			if err := registry.requireEnvelopeKey(ctx, tx); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO control_plane_nodes
    (node_id, host_label, release_version, schema_digest, config_fingerprint, dek_key_versions, state, drain_reason, started_at, last_seen_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now())
ON CONFLICT (node_id) DO NOTHING`, registry.identity.NodeID, registry.identity.HostLabel, registry.identity.ReleaseVersion,
				registry.identity.SchemaDigest, registry.identity.ConfigFingerprint[:], registry.versions, string(state), drain, startedAt)
			return err
		}); err != nil {
			return Observation{}, fmt.Errorf("register control plane node again: %w", err)
		}
	}
	observation := Observation{clockOffset: time.Since(databaseNow), LiveNodes: otherLive + 1, OtherLiveServing: otherServing, SuccessorsServing: successorsServing}
	if digest != nil {
		observation.CommittedSchemaDigest = *digest
	}
	registry.liveNodes.Store(observation.LiveNodes)
	if observation.CommittedSchemaDigest == registry.identity.SchemaDigest {
		registry.schemaCurrent.Store(1)
	} else {
		registry.schemaCurrent.Store(0)
	}
	registry.observeSchema(ctx, observation)
	return observation, nil
}

// observeSchema applies the schema fence to one heartbeat's reading. A node
// serves only while the committed digest is its own, except when nothing else
// serves the newer schema: then it keeps answering requests, without the
// scheduled work, and reports that it is waiting.
func (registry *Registry) observeSchema(ctx context.Context, observation Observation) {
	moved := observation.CommittedSchemaDigest != "" && observation.CommittedSchemaDigest != registry.identity.SchemaDigest
	registry.mu.Lock()
	switch {
	case moved && !registry.schemaMoved:
		close(registry.superseded)
	case !moved && registry.schemaMoved:
		registry.superseded = make(chan struct{})
	}
	registry.schemaMoved = moved
	handOver := moved && observation.SuccessorsServing > 0
	if handOver && !registry.successorServing {
		registry.successorServing = true
		close(registry.successor)
	}
	waiting := moved && !handOver && registry.state == StateServing
	registry.mu.Unlock()
	if !waiting {
		registry.supersededWaiting.Store(0)
		return
	}
	if registry.supersededWaiting.Swap(1) == 0 {
		registry.logger.WarnContext(ctx, "a newer release migrated the database and none of its nodes is serving; this node keeps serving without the scheduled work")
	}
}

// WatchClock attaches this node's administrator warnings before registration.
func (registry *Registry) WatchClock(health *LocalHealth) { registry.health = health }

// A heartbeat times out well inside the registry's liveness window.
const clockTolerance = 30 * time.Second

// Both a local jump and a disagreement with PostgreSQL describe one incident.
func (registry *Registry) checkClock(ctx context.Context, delta time.Duration) {
	skew := delta.Abs() >= clockTolerance
	if registry.health == nil || registry.health.ClockStep.Swap(skew) == skew {
		return
	}
	if skew {
		registry.logger.WarnContext(ctx, "Clock change detected. Check time synchronisation on the server and PostgreSQL hosts.")
	} else {
		registry.logger.InfoContext(ctx, "Server and PostgreSQL clocks agree again.")
	}
}

// checkElapsed compares elapsed time with wall time. This also detects a
// simultaneous step on both hosts and works during a database outage.
func (registry *Registry) checkElapsed(ctx context.Context, prev, now time.Time, elapsed time.Duration) bool {
	delta := now.UTC().Sub(prev.UTC()) - elapsed
	if delta.Abs() < clockTolerance {
		return false
	}
	registry.checkClock(ctx, delta)
	return true
}

// Run heartbeats until ctx ends. A failed heartbeat is logged and tried again
// at the next interval: a node that cannot reach the database is already not
// ready, and its row stops being live on its own.
func (registry *Registry) Run(ctx context.Context) error {
	if ctx == nil {
		return errors.New("heartbeat context is unavailable")
	}
	previous := time.Now()
	var readOnly bool
	ticker := time.NewTicker(HeartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			now := time.Now()
			stepped := registry.checkElapsed(ctx, previous, now, now.Sub(previous))
			previous = now
			beat, cancel := context.WithTimeout(ctx, HeartbeatInterval)
			observation, err := registry.Heartbeat(beat)
			cancel()
			// A step on both hosts can leave them aligned. Wait for a stable
			// interval and a successful heartbeat before clearing the warning.
			if err == nil && !stepped {
				registry.checkClock(ctx, observation.clockOffset)
			}
			var pg *pgconn.PgError
			switch {
			case ctx.Err() != nil:
				return nil
			case errors.As(err, &pg) && pg.Code == "25006":
				if !readOnly {
					registry.logger.WarnContext(ctx, "PostgreSQL is read-only. Check the primary and restore write access for the server.")
				}
				readOnly = true
			case err == nil && readOnly:
				registry.logger.InfoContext(ctx, "PostgreSQL accepted a heartbeat write again.")
				readOnly = false
			case err != nil:
				registry.logger.WarnContext(ctx, "control plane node heartbeat failed", "error.type", "unavailable")
			}
		}
	}
}

// OtherLiveServing reports whether another node is live and serving, which is
// what decides whether a stopping node waits for the load balancer.
func (registry *Registry) OtherLiveServing(ctx context.Context) (bool, error) {
	var other bool
	if err := registry.pool.QueryRow(ctx, `SELECT EXISTS (
    SELECT 1 FROM control_plane_nodes
     WHERE node_id <> $1 AND state = 'serving' AND last_seen_at > now() - interval '30 seconds' AND last_seen_at <= now())`,
		registry.identity.NodeID).Scan(&other); err != nil {
		return false, fmt.Errorf("read other control plane nodes: %w", err)
	}
	return other, nil
}

// BeginDrain stops this node reporting ready. The process state changes
// first, so readiness fails even when the database cannot be told.
func (registry *Registry) BeginDrain(ctx context.Context, reason DrainReason) error {
	if reason != DrainShutdown && reason != DrainSuperseded {
		return errors.New("control plane node drain reason is invalid")
	}
	registry.setState(StateDraining, reason)
	if _, err := registry.pool.Exec(ctx, `UPDATE control_plane_nodes SET state = 'draining', drain_reason = $2, last_seen_at = now()
 WHERE node_id = $1`, registry.identity.NodeID, string(reason)); err != nil {
		return fmt.Errorf("mark control plane node draining: %w", err)
	}
	return nil
}

// RecordHandover counts this node handing its work to another live node.
func (registry *Registry) RecordHandover(ctx context.Context, reason DrainReason) {
	if registry.handovers != nil {
		registry.handovers.Add(ctx, 1, metric.WithAttributes(attribute.String("reason", string(reason))))
	}
}

// Deregister deletes this node's row on a clean stop. The node has released
// the maintenance lease by then; one it could not release is left free by the
// registry's own foreign key.
func (registry *Registry) Deregister(ctx context.Context) error {
	if _, err := registry.pool.Exec(ctx, `DELETE FROM control_plane_nodes WHERE node_id = $1`, registry.identity.NodeID); err != nil {
		return fmt.Errorf("deregister control plane node: %w", err)
	}
	registry.mu.Lock()
	registry.registered = false
	registry.mu.Unlock()
	return nil
}

// Ready is the node's part of readiness: it is serving, the database answers
// and the session can write. A session on a demoted primary is read-only, so
// that node drops out of the load balancer.
func (registry *Registry) Ready(ctx context.Context) error {
	if registry.State() != StateServing {
		return ErrNotServing
	}
	return DatabaseReady(ctx, registry.pool)
}

// DatabaseReady checks that a serving connection can take writes. A
// successful SELECT alone can also come from a demoted primary.
func DatabaseReady(ctx context.Context, pool *pgxpool.Pool) error {
	var readOnly string
	if err := pool.QueryRow(ctx, `SELECT current_setting('transaction_read_only')`).Scan(&readOnly); err != nil {
		return fmt.Errorf("read database session mode: %w", err)
	}
	if readOnly != "off" {
		return ErrReadOnly
	}
	return nil
}

// RegisterTelemetry publishes how many nodes this node sees live, whether it
// holds the maintenance lease, whether the committed schema is the one it was
// built for, whether it is serving a schema that is not, and handovers by
// reason. Each gauge is this node's own reading as
// of its last heartbeat.
func (registry *Registry) RegisterTelemetry() (metric.Registration, error) {
	meter := otel.Meter("github.com/m7kni/brewmdm-control-plane/internal/nodes")
	live, err := meter.Int64ObservableGauge("brewmdm.nodes.live", metric.WithUnit("{node}"))
	if err != nil {
		return nil, err
	}
	held, err := meter.Int64ObservableGauge("brewmdm.nodes.maintenance.lease.held", metric.WithUnit("{lease}"))
	if err != nil {
		return nil, err
	}
	current, err := meter.Int64ObservableGauge("brewmdm.nodes.schema.current", metric.WithUnit("{node}"))
	if err != nil {
		return nil, err
	}
	waiting, err := meter.Int64ObservableGauge("brewmdm.nodes.superseded.waiting", metric.WithUnit("{node}"))
	if err != nil {
		return nil, err
	}
	handovers, err := meter.Int64Counter("brewmdm.nodes.handovers", metric.WithUnit("{handover}"))
	if err != nil {
		return nil, err
	}
	registry.handovers = handovers
	return meter.RegisterCallback(func(_ context.Context, observer metric.Observer) error {
		observer.ObserveInt64(live, registry.liveNodes.Load())
		observer.ObserveInt64(held, registry.leaseHeld.Load())
		observer.ObserveInt64(current, registry.schemaCurrent.Load())
		observer.ObserveInt64(waiting, registry.supersededWaiting.Load())
		return nil
	}, live, held, current, waiting)
}
