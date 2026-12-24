package nodes_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/nodes"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// commitSchemaDigest records another release's schema as the committed one,
// which is all an older node can see of a newer node's migration.
func commitSchemaDigest(ctx context.Context, t *testing.T, pool *pgxpool.Pool, digest string) {
	t.Helper()
	tag, err := pool.Exec(ctx, `UPDATE brewmdm_schema_state SET digest = $1 WHERE singleton`, digest)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("commit schema digest: rows = %d, error = %v", tag.RowsAffected(), err)
	}
}

func meterReader(t *testing.T) *sdkmetric.ManualReader {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	previous := otel.GetMeterProvider()
	otel.SetMeterProvider(provider)
	t.Cleanup(func() {
		otel.SetMeterProvider(previous)
		_ = provider.Shutdown(context.Background())
	})
	return reader
}

// gaugeValue is the one value the named gauge reports, or 0 when the node does
// not publish it. A step that wants 1 is what proves it is published.
func gaugeValue(ctx context.Context, t *testing.T, reader *sdkmetric.ManualReader, name string) int64 {
	t.Helper()
	var collected metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &collected); err != nil {
		t.Fatalf("collect metrics: %v", err)
	}
	for _, scope := range collected.ScopeMetrics {
		for _, instrument := range scope.Metrics {
			if gauge, ok := instrument.Data.(metricdata.Gauge[int64]); ok && instrument.Name == name && len(gauge.DataPoints) == 1 {
				return gauge.DataPoints[0].Value
			}
		}
	}
	return 0
}

// A newer node that migrated and has not started serving, or that died, must
// not strand the deployment: the older node keeps answering, says so, and
// leaves the scheduled work alone.
func TestASupersededNodeReleasesTheLeaseAndKeepsServingUntilASuccessorServes(t *testing.T) {
	background := context.Background()
	reader := meterReader(t)
	harness, digest := registryHarness(t)
	pool, migration := harness.ApplicationPool(), harness.MigrationPool()
	owner := seedOwner(background, t, pool)
	node := serveNode(background, t, pool, nodeIdentity(digest))
	telemetry, err := node.RegisterTelemetry()
	if err != nil {
		t.Fatalf("RegisterTelemetry() error = %v", err)
	}
	defer func() { _ = telemetry.Unregister() }()

	ctx, cancel := context.WithCancel(background)
	work, lease := newMarker(), leaseFor(t, node)
	finished := make(chan error, 1)
	go func() { finished <- lease.Run(ctx, work.run) }()
	defer func() {
		cancel()
		select {
		case err := <-finished:
			if err != nil {
				t.Errorf("Run() = %v", err)
			}
		case <-time.After(30 * time.Second):
			t.Error("Run() did not return after its context ended")
		}
	}()
	waitFor(t, 30*time.Second, "the first run of the scheduled work", work.started)

	// observe heartbeats once and checks everything an operator can see.
	observe := func(step string, waiting bool) {
		t.Helper()
		if _, err := node.Heartbeat(background); err != nil {
			t.Fatalf("%s: Heartbeat() error = %v", step, err)
		}
		view, err := nodes.NewReader(pool).Read(background, owner)
		if err != nil {
			t.Fatalf("%s: Read() error = %v", step, err)
		}
		if got := slices.Contains(view.Warnings, nodes.WarningSupersededWaiting); got != waiting {
			t.Fatalf("%s: warnings = %v, want %s present = %v", step, view.Warnings, nodes.WarningSupersededWaiting, waiting)
		}
		want := int64(0)
		if waiting {
			want = 1
		}
		if got := gaugeValue(background, t, reader, "brewmdm.nodes.superseded.waiting"); got != want {
			t.Fatalf("%s: brewmdm.nodes.superseded.waiting = %d, want %d", step, got, want)
		}
		if err := node.Ready(background); err != nil {
			t.Fatalf("%s: Ready() = %v, want the node to keep serving", step, err)
		}
	}
	observe("current schema", false)
	if stored := readLease(background, t, pool); !stored.heldBy(node.NodeID()) {
		t.Fatalf("lease on the current schema = %#v, want this node to hold it", stored)
	}

	newer := strings.Repeat("a", 64)
	commitSchemaDigest(background, t, migration, newer)
	observe("a newer release migrated and nothing serves it", true)
	deadline := time.Now().Add(nodes.LeaseRenewInterval / 2)
	for readLease(background, t, pool).holder != nil || work.running.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("a superseded node still holds the maintenance lease (%d copies of the scheduled work running)", work.running.Load())
		}
		time.Sleep(20 * time.Millisecond)
	}
	released := readLease(background, t, pool)

	successor := startNode(background, t, pool, nodeIdentity(newer, func(identity *nodes.Identity) { identity.HostLabel = "node-new" }))
	observe("the successor is starting", true)
	serveNode(background, t, pool, nodeIdentity(strings.Repeat("b", 64), func(identity *nodes.Identity) { identity.HostLabel = "node-other" }))
	observe("only a node on a third schema serves", true)
	if err := successor.MarkServing(background); err != nil {
		t.Fatalf("MarkServing() error = %v", err)
	}
	lastSeen(background, t, pool, successor.NodeID(), "31 seconds")
	observe("the successor served and died", true)

	// The database went back to this node's schema: it is current again.
	commitSchemaDigest(background, t, migration, digest)
	observe("the committed schema is this node's again", false)
	commitSchemaDigest(background, t, migration, newer)
	observe("superseded a second time", true)

	// It has had more than one retry interval to ask for the lease by now, or
	// is given it here: a superseded node is never granted the lease.
	time.Sleep(nodes.LeaseRenewInterval + time.Second)
	if stored := readLease(background, t, pool); stored.holder != nil {
		t.Fatalf("lease = %#v after %#v, want a superseded node to leave it free", stored, released)
	}
	if generation, held, err := nodes.AcquireLeaseForTest(background, lease); err != nil || held {
		t.Fatalf("acquire on another schema = generation %d, held %v, error %v; want it refused", generation, held, err)
	}

	// A live successor takes over: nothing is waiting any more.
	lastSeen(background, t, pool, successor.NodeID(), "0 seconds")
	observe("the successor serves", false)
}

// A backwards step of the database clock can leave a crashed successor's
// heartbeat in the future. Only a fresh beat can prove it still serves.
func TestClockRollbackCannotHandOverToADeadSuccessor(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h, digest := registryHarness(t)
	pool := h.ApplicationPool()
	owner := seedOwner(ctx, t, pool)
	current := serveNode(ctx, t, pool, nodeIdentity(digest))
	newer := strings.Repeat("a", 64)
	commitSchemaDigest(ctx, t, h.MigrationPool(), newer)
	successor := serveNode(ctx, t, pool, nodeIdentity(newer, func(i *nodes.Identity) { i.HostLabel = "node-new" }))
	lastSeen(ctx, t, pool, successor.NodeID(), "-1 hour")
	check := func(want bool) {
		t.Helper()
		observed, err := current.Heartbeat(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if (observed.SuccessorsServing > 0) != want || (observed.OtherLiveServing > 0) != want || (observed.LiveNodes > 1) != want {
			t.Errorf("heartbeat saw %+v, want a live peer = %v", observed, want)
		}
		if other, err := current.OtherLiveServing(ctx); err != nil || other != want {
			t.Errorf("other serving = %t, %v, want %t", other, err, want)
		}
		view, err := nodes.NewReader(pool).Read(ctx, owner)
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(view.Warnings, nodes.WarningSupersededWaiting) == want {
			t.Errorf("warnings = %v, want superseded waiting = %v", view.Warnings, !want)
		}
		select {
		case <-current.SuccessorServing():
			if !want {
				t.Fatal("old node handed over to a successor seen only before the clock rollback")
			}
		default:
			if want {
				t.Fatal("the successor's fresh heartbeat did not start handover")
			}
		}
	}
	check(false)
	if _, err := successor.Heartbeat(ctx); err != nil {
		t.Fatal(err)
	}
	check(true)
}
