package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/nodes"
)

// wrappingKeyConfig is a node's start-up configuration holding synthetic
// wrapping keys for versions, current first.
func wrappingKeyConfig(t *testing.T, versions ...uint32) config.Config {
	t.Helper()
	values := servingEnvironment("https://issuer.example.test")
	for index, version := range versions {
		setting := "BREWMDM_DEK_WRAPPING_KEY"
		if index == 1 {
			setting = "BREWMDM_DEK_PREVIOUS_WRAPPING_KEY"
		}
		number := strconv.FormatUint(uint64(version), 10)
		material := sha256.Sum256([]byte("synthetic wrapping key " + number))
		values[setting] = base64.RawURLEncoding.EncodeToString(material[:])
		values[setting+"_VERSION"] = number
	}
	process, err := config.LoadOperational(environmentLookup(values))
	if err != nil {
		t.Fatalf("load synthetic wrapping configuration: %v", err)
	}
	return process
}

// serveKeyedNode records a node that is serving with process's wrapping keys.
func serveKeyedNode(ctx context.Context, t *testing.T, pool *pgxpool.Pool, host string, process config.Config) *nodes.Registry {
	t.Helper()
	registry, err := nodes.NewRegistry(pool, nodes.Identity{
		NodeID: uuid.New(), HostLabel: host, ReleaseVersion: "1.2.3", SchemaDigest: strings.Repeat("a", 64),
		ConfigFingerprint: nodeConfigFingerprint(process), DEKKeyVersions: nodeKeyVersions(process),
	}, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(ctx); err != nil {
		t.Fatalf("Register(%s) error = %v", host, err)
	}
	if err := registry.MarkServing(ctx); err != nil {
		t.Fatalf("MarkServing(%s) error = %v", host, err)
	}
	return registry
}

func startKeyedCustody(ctx context.Context, t *testing.T, pool *pgxpool.Pool, process config.Config) *brewcrypto.InstanceDEKManager {
	t.Helper()
	custody, err := mdmImportEnvelope(ctx, process, pool)
	if err != nil {
		t.Fatalf("prepare instance custody at version %d: %v", process.DEKWrappingKeyVersion, err)
	}
	return custody
}

func storedWrappingKeyVersion(ctx context.Context, t *testing.T, pool *pgxpool.Pool) uint32 {
	t.Helper()
	stored, err := brewcrypto.NewEnvelopeStore(pool).Read(ctx)
	if err != nil {
		t.Fatalf("read the instance envelope: %v", err)
	}
	return stored.Envelope.WrappingKeyVersion
}

// The first process started with a new wrapping key must not move the envelope
// away from a live node that holds only the old one: that node reads the
// envelope on every request.
func TestANewWrappingKeyWaitsForALiveNodeOnTheOldKey(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := startLedgerSchemaHarness(t).ApplicationPool()
	oldKey, bothKeys := wrappingKeyConfig(t, 1), wrappingKeyConfig(t, 2, 1)
	serving := startKeyedCustody(ctx, t, pool, oldKey)
	node := serveKeyedNode(ctx, t, pool, "node-old", oldKey)

	starting := startKeyedCustody(ctx, t, pool, bothKeys)
	if version := storedWrappingKeyVersion(ctx, t, pool); version != 1 {
		t.Fatalf("the envelope moved to version %d while a live node holds only version 1", version)
	}
	for name, custody := range map[string]*brewcrypto.InstanceDEKManager{"the node on the old key": serving, "the node with both keys": starting} {
		if err := custody.Ready(ctx); err != nil {
			t.Fatalf("%s cannot open the envelope: %v", name, err)
		}
	}

	// A node that has not been seen for 30 seconds is not live and holds
	// nothing back, so a node started alone moves the envelope at start.
	if _, err := pool.Exec(ctx, `UPDATE control_plane_nodes SET last_seen_at = now() - interval '31 seconds' WHERE node_id = $1`, node.NodeID()); err != nil {
		t.Fatal(err)
	}
	startKeyedCustody(ctx, t, pool, bothKeys)
	if version := storedWrappingKeyVersion(ctx, t, pool); version != 2 {
		t.Fatalf("a node started alone left the envelope at version %d, want 2", version)
	}
}

// A rotation rolls across two nodes one at a time. Every live node seals and
// opens at every step, and the lease holder moves the envelope once the last
// node without the new key has gone.
func TestAWrappingKeyRotationRollsAcrossTwoNodes(t *testing.T) {
	ctx := t.Context()
	pool := startLedgerSchemaHarness(t).ApplicationPool()
	oldKey, bothKeys := wrappingKeyConfig(t, 1), wrappingKeyConfig(t, 2, 1)

	type sealedRecord struct {
		id    string
		value brewcrypto.SealedEmailIdentity
	}
	var records []sealedRecord
	everyNodeSealsAndOpens := func(step string, wantVersion uint32, live ...*brewcrypto.InstanceDEKManager) {
		t.Helper()
		for _, node := range live {
			id := uuid.NewString()
			value, err := node.SealEmailIdentity(ctx, id, []byte("owner@example.test"))
			if err != nil {
				t.Fatalf("%s: SealEmailIdentity() error = %v", step, err)
			}
			records = append(records, sealedRecord{id, value})
		}
		for index, node := range live {
			for _, record := range records {
				opened, err := node.OpenEmailIdentity(ctx, record.id, record.value)
				if err != nil || string(opened) != "owner@example.test" {
					t.Fatalf("%s: node %d OpenEmailIdentity() = %q, %v", step, index, opened, err)
				}
			}
		}
		if version := storedWrappingKeyVersion(ctx, t, pool); version != wantVersion {
			t.Fatalf("%s: the envelope is at version %d, want %d", step, version, wantVersion)
		}
	}

	first, second := startKeyedCustody(ctx, t, pool, oldKey), startKeyedCustody(ctx, t, pool, oldKey)
	firstNode := serveKeyedNode(ctx, t, pool, "node-a", oldKey)
	secondNode := serveKeyedNode(ctx, t, pool, "node-b", oldKey)
	everyNodeSealsAndOpens("both nodes on the old key", 1, first, second)

	if err := secondNode.Deregister(ctx); err != nil {
		t.Fatal(err)
	}
	second = startKeyedCustody(ctx, t, pool, bothKeys)
	secondNode = serveKeyedNode(ctx, t, pool, "node-b", bothKeys)
	everyNodeSealsAndOpens("the second node restarted with both keys", 1, first, second)

	// The second node holds the lease and keeps trying.
	const interval = 200 * time.Millisecond
	asked := make(chan bool, 1024)
	runner := wrappingKeyRewrapRunner{envelope: second, interval: interval, logger: discardLogger(), gate: func(ctx context.Context, tx pgx.Tx, stored, target uint32) (bool, error) {
		allowed, err := nodes.EveryLiveNodeHoldsKey(ctx, tx, stored, target)
		asked <- allowed
		return allowed, err
	}}
	leased, stopLease := context.WithCancel(ctx)
	finished := make(chan error, 1)
	go func() { finished <- runner.Run(leased) }()
	defer func() {
		stopLease()
		if err := <-finished; err != nil {
			t.Errorf("Run() = %v", err)
		}
	}()
	for range wrappingKeyAgreements + 2 {
		select {
		case allowed := <-asked:
			if allowed {
				t.Fatal("the lease holder may move the envelope while the first node is live on the old key")
			}
		case <-time.After(30 * time.Second):
			t.Fatal("the lease holder stopped asking about the rotation")
		}
	}
	for _, node := range []*nodes.Registry{firstNode, secondNode} {
		if _, err := node.Heartbeat(ctx); err != nil {
			t.Fatal(err)
		}
	}
	everyNodeSealsAndOpens("the lease holder is waiting", 1, first, second)

	// The first node stops: every live node now holds the new key.
	if err := firstNode.Deregister(ctx); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for storedWrappingKeyVersion(ctx, t, pool) != 2 {
		if time.Now().After(deadline) {
			t.Fatal("the lease holder did not move the envelope after the last node on the old key stopped")
		}
		time.Sleep(interval / 4)
	}
	first = startKeyedCustody(ctx, t, pool, bothKeys)
	serveKeyedNode(ctx, t, pool, "node-a", bothKeys)
	everyNodeSealsAndOpens("both nodes restarted with both keys", 2, first, second)

	// The previous key can go once the envelope is at the new version, and a
	// node that still has only the old key is refused at start.
	last := startKeyedCustody(ctx, t, pool, wrappingKeyConfig(t, 2))
	everyNodeSealsAndOpens("a node without the previous key", 2, first, second, last)
	assertRecoveryWrongKey(t, preflightInstanceKeys(ctx, pool, oldKey, config.MailQuotaKey{}, false), "BREWMDM_DEK_WRAPPING_KEY")
}

// scriptedRewrapper asks the gate as the envelope does and records each move.
type scriptedRewrapper struct {
	failures int
	calls    int
	movedAt  time.Time
}

func (envelope *scriptedRewrapper) RewrapWhen(ctx context.Context, gate brewcrypto.RewrapGate) (bool, error) {
	envelope.calls++
	if envelope.failures > 0 {
		envelope.failures--
		return false, errors.New("database unavailable")
	}
	allowed, err := gate(ctx, nil, 1, 2)
	if err == nil && allowed {
		envelope.movedAt = time.Now()
	}
	return allowed, err
}

func TestTheRewrapNeedsSeveralAgreeingHeartbeatsInARowThenStopsTrying(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		began := time.Now()
		envelope := &scriptedRewrapper{failures: 1}
		// After the outage nobody else counts as live yet; then the node on the
		// old key is seen again, and later it leaves.
		oldNodeSeen := func(at time.Duration) bool { return at >= 30*time.Second && at < 60*time.Second }
		runner := wrappingKeyRewrapRunner{envelope: envelope, interval: nodes.HeartbeatInterval, logger: discardLogger(), gate: func(context.Context, pgx.Tx, uint32, uint32) (bool, error) {
			return !oldNodeSeen(time.Since(began)), nil
		}}
		ctx, cancel := context.WithCancel(t.Context())
		finished := make(chan error, 1)
		go func() { finished <- runner.Run(ctx) }()
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		if want := began.Add(60*time.Second + wrappingKeyAgreements*nodes.HeartbeatInterval); !envelope.movedAt.Equal(want) {
			t.Fatalf("the envelope moved %s after the start, want %s", envelope.movedAt.Sub(began), want.Sub(began))
		}
		if envelope.calls != 10 {
			t.Fatalf("the runner tried %d times, want 10 and none after the move", envelope.calls)
		}
		select {
		case err := <-finished:
			t.Fatalf("Run() = %v while the node still holds the lease", err)
		default:
		}
		cancel()
		if err := <-finished; err != nil {
			t.Fatalf("Run() = %v", err)
		}
	})
}
