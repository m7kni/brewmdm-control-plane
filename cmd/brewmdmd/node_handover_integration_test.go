package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/nodes"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// nextRelease is source with one more migration on its chain: the schema a
// newer image carries.
func nextRelease(source appschema.Source) appschema.Source {
	const change = "CREATE TABLE node_handover_probe (value integer NOT NULL);\n"
	next := appschema.Source{SQL: append(bytes.Clone(source.SQL), change...)}
	next.Digest = sha256.Sum256(next.SQL)
	step := appschema.Step{ID: fmt.Sprintf("%03d", len(source.Steps)+1), FromDigest: source.HexDigest(), ToDigest: next.HexDigest(), SQL: []byte(change)}
	step.Digest = sha256.Sum256([]byte(fmt.Sprintf("-- brewmdm-migration: %s\n-- from-digest: %s\n-- to-digest: %s\n%s", step.ID, step.FromDigest, step.ToDigest, change)))
	next.Steps = append(slices.Clone(source.Steps), step)
	return next
}

// handoverNode is one release's process as runServer composes it: the
// registry, the maintenance lease, the drain and the supervised HTTP server.
type handoverNode struct {
	registry  *nodes.Registry
	lease     *nodes.Lease
	pool      *pgxpool.Pool
	scheduled atomic.Int64 // copies of the scheduled work running now
	stop      context.CancelFunc
	address   string
	result    chan error
}

func registerHandoverNode(ctx context.Context, t *testing.T, pool *pgxpool.Pool, source appschema.Source, host, release string) *handoverNode {
	t.Helper()
	process := nodeFingerprintConfig()
	registry, err := nodes.NewRegistry(pool, nodes.Identity{
		NodeID: uuid.New(), HostLabel: host, ReleaseVersion: release, SchemaDigest: source.HexDigest(),
		ConfigFingerprint: nodeConfigFingerprint(process), DEKKeyVersions: nodeKeyVersions(process),
	}, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(ctx); err != nil {
		t.Fatal(err)
	}
	lease, err := nodes.NewLease(registry)
	if err != nil {
		t.Fatal(err)
	}
	return &handoverNode{registry: registry, lease: lease, pool: pool, result: make(chan error, 1)}
}

func (node *handoverNode) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	var err error
	if request.URL.Path == "/readyz" {
		err = node.registry.Ready(request.Context())
	} else {
		var devices int64
		err = node.pool.QueryRow(request.Context(), `SELECT count(*) FROM mdm_devices`).Scan(&devices)
	}
	if err != nil {
		response.WriteHeader(http.StatusServiceUnavailable)
	}
}

func (node *handoverNode) serve(t *testing.T, window time.Duration) {
	t.Helper()
	process, stop := context.WithCancel(context.Background())
	node.stop = stop
	serving, release := drainBeforeStop(process, node.registry, func(context.Context) time.Duration { return window }, discardLogger())
	listening := make(chan string, 1)
	server := &http.Server{Addr: "127.0.0.1:0", ReadHeaderTimeout: 10 * time.Second, Handler: node, BaseContext: func(listener net.Listener) context.Context {
		listening <- listener.Addr().String()
		return context.Background()
	}}
	idle := serviceRunnerFunc(func(ctx context.Context) error { <-ctx.Done(); return nil })
	maintenance := serviceRunnerFunc(func(ctx context.Context) error {
		leased := make(chan error, 1)
		go func() {
			leased <- node.lease.Run(ctx, func(ctx context.Context) error {
				node.scheduled.Add(1)
				defer node.scheduled.Add(-1)
				<-ctx.Done()
				return nil
			})
		}()
		return errors.Join(node.registry.Run(ctx), <-leased)
	})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		defer release()
		node.result <- superviseServicesWithTimeout(serving, listeningNodeServer{server: server, node: node.registry}, maintenance, idle, idle, 10*time.Second)
	}()
	t.Cleanup(func() {
		stop()
		release()
		<-finished
	})
	select {
	case node.address = <-listening:
	case <-time.After(30 * time.Second):
		t.Fatal("the node did not start serving")
	}
}

// roundRobinFront polls the way a load balancer's client does: each request
// starts at the next backend and moves on when one refuses.
type roundRobinFront struct {
	client   http.Client
	mu       sync.Mutex
	backends []string
	answers  map[string]int
	polls    int
	outages  []string
}

func (front *roundRobinFront) add(address string) {
	front.mu.Lock()
	defer front.mu.Unlock()
	front.backends = append(front.backends, address)
}

func (front *roundRobinFront) answered(address string) int {
	front.mu.Lock()
	defer front.mu.Unlock()
	return front.answers[address]
}

func (front *roundRobinFront) accepts(ctx context.Context, address, path string) bool {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address+path, nil)
	if err != nil {
		return false
	}
	response, err := front.client.Do(request)
	if err != nil {
		return false
	}
	_ = response.Body.Close()
	return response.StatusCode == http.StatusOK
}

func (front *roundRobinFront) run(ctx context.Context) {
	for ctx.Err() == nil {
		front.mu.Lock()
		backends, turn := slices.Clone(front.backends), front.polls
		front.polls++
		front.mu.Unlock()
		served := ""
		for offset := range backends {
			address := backends[(turn+offset)%len(backends)]
			if front.accepts(ctx, address, "/readyz") && front.accepts(ctx, address, "/devices") {
				served = address
				break
			}
		}
		if ctx.Err() != nil {
			return
		}
		front.mu.Lock()
		if served == "" {
			front.outages = append(front.outages, time.Now().Format(time.RFC3339Nano))
		} else {
			front.answers[served]++
		}
		front.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
}

func eventually(t *testing.T, within time.Duration, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatalf("%s did not happen within %s", what, within)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func handoversByReason(ctx context.Context, t *testing.T, reader *sdkmetric.ManualReader) map[string]int64 {
	t.Helper()
	var collected metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &collected); err != nil {
		t.Fatalf("collect metrics: %v", err)
	}
	counts := map[string]int64{}
	for _, scope := range collected.ScopeMetrics {
		for _, instrument := range scope.Metrics {
			sum, ok := instrument.Data.(metricdata.Sum[int64])
			if !ok || instrument.Name != "brewmdm.nodes.handovers" {
				continue
			}
			for _, point := range sum.DataPoints {
				reason, _ := point.Attributes.Value(attribute.Key("reason"))
				counts[reason.AsString()] += point.Value
			}
		}
	}
	return counts
}

// One release hands over to the next against a real database: the newer
// process migrates and serves, and only then does the older one drain and
// exit, while a client behind a round-robin front is always answered.
func TestANewReleaseTakesOverWithoutAnInterruption(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	previous := otel.GetMeterProvider()
	otel.SetMeterProvider(provider)
	t.Cleanup(func() {
		otel.SetMeterProvider(previous)
		_ = provider.Shutdown(context.Background())
	})
	ctx := context.Background()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	pool := harness.ApplicationPool()
	const window = 2 * time.Second

	older := registerHandoverNode(ctx, t, pool, source, "node-old", "1.2.3")
	telemetry, err := older.registry.RegisterTelemetry()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = telemetry.Unregister() }()
	older.serve(t, window)
	eventually(t, 30*time.Second, "the older node taking the scheduled work", func() bool { return older.scheduled.Load() == 1 })

	front := &roundRobinFront{client: http.Client{Timeout: 10 * time.Second}, answers: map[string]int{}}
	front.add(older.address)
	polling, stopPolling := context.WithCancel(ctx)
	polled := make(chan struct{})
	go func() {
		defer close(polled)
		front.run(polling)
	}()
	defer func() {
		stopPolling()
		<-polled
	}()

	// The newer release migrates and registers, and does not serve yet.
	next := nextRelease(source)
	if err := appschema.Apply(ctx, harness.MigrationPool(), next); err != nil {
		t.Fatalf("apply the newer release's migration: %v", err)
	}
	newer := registerHandoverNode(ctx, t, pool, next, "node-new", "1.2.4")
	if _, err := older.registry.Heartbeat(ctx); err != nil {
		t.Fatal(err)
	}
	eventually(t, 5*time.Second, "the older node giving up the scheduled work", func() bool { return older.scheduled.Load() == 0 })
	if err := older.registry.Ready(ctx); err != nil {
		t.Fatalf("the older node's Ready() = %v before the newer one serves", err)
	}
	select {
	case err := <-older.result:
		t.Fatalf("the older node left before the newer one was serving: %v", err)
	default:
	}

	newer.serve(t, window)
	front.add(newer.address)
	if _, err := older.registry.Heartbeat(ctx); err != nil {
		t.Fatal(err)
	}
	if !front.accepts(ctx, newer.address, "/readyz") || !front.accepts(ctx, older.address, "/readyz") {
		t.Fatal("the two servers did not overlap at the first proxy poll")
	}
	eventually(t, 2*nodes.HeartbeatInterval, "the older node draining", func() bool { return older.registry.State() == nodes.StateDraining })
	draining := time.Now()
	if err := older.registry.Ready(ctx); !errors.Is(err, nodes.ErrNotServing) {
		t.Fatalf("the draining node's Ready() = %v, want ErrNotServing", err)
	}
	if !front.accepts(ctx, older.address, "/devices") {
		t.Fatal("the draining node refused a request inside the drain window")
	}
	eventually(t, 10*time.Second, "the drain reaching the registry", func() bool {
		var state, reason string
		err := pool.QueryRow(ctx, `SELECT state, coalesce(drain_reason, '') FROM control_plane_nodes WHERE node_id = $1`, older.registry.NodeID()).Scan(&state, &reason)
		return err == nil && state == "draining" && reason == "superseded"
	})
	select {
	case err = <-older.result:
	case <-time.After(30 * time.Second):
		t.Fatal("the superseded node did not stop after its drain window")
	}
	// main exits with status 1 for any error run returns.
	if err == nil || err.Error() != "a newer release is serving this deployment; this node has stopped" {
		t.Fatalf("the superseded node stopped with %v, want the fixed failure", err)
	}
	if step, cause := startupClosedCause(err); step != obs.StepSupervision || cause != "supervision.superseded" {
		t.Fatalf("recorded cause = %s %s, want supervision.superseded", step, cause)
	}
	// The poll above can see the drain up to one tick after it began.
	if waited := time.Since(draining); waited < window-250*time.Millisecond {
		t.Fatalf("the superseded node stopped after %s, before its %s drain window", waited, window)
	}
	if counts := handoversByReason(ctx, t, reader); counts["superseded"] != 1 || counts["shutdown"] != 0 {
		t.Fatalf("handovers by reason = %v, want one superseded", counts)
	}
	deregisterNode(older.registry, discardLogger())

	// The newer node carries on alone, with the scheduled work.
	eventually(t, 2*nodes.LeaseRenewInterval, "the newer node taking the scheduled work", func() bool { return newer.scheduled.Load() == 1 })
	before := front.answered(newer.address)
	eventually(t, 10*time.Second, "the front reaching the newer node after the handover", func() bool { return front.answered(newer.address) > before })
	stopPolling()
	<-polled
	if len(front.outages) != 0 {
		t.Fatalf("every backend refused %d of %d polls, first at %s", len(front.outages), front.polls, front.outages[0])
	}
	if front.answered(older.address) == 0 {
		t.Fatal("the front never reached the older node, so the polls prove nothing about the handover")
	}

	// The older image cannot come back once the database has moved.
	if err := appschema.Apply(ctx, harness.MigrationPool(), source); !errors.Is(err, appschema.ErrSchemaMismatch) {
		t.Fatalf("starting the older release again = %v, want ErrSchemaMismatch", err)
	}
	select {
	case err := <-newer.result:
		t.Fatalf("the newer node stopped: %v", err)
	default:
	}
}
