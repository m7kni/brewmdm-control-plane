package nodes_test

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/nodes"
)

// storeEnvelope records an instance envelope wrapped under version. Its bytes
// are synthetic: the registry reads the version alone.
func storeEnvelope(ctx context.Context, t *testing.T, pool *pgxpool.Pool, version int) {
	t.Helper()
	if _, err := pool.Exec(ctx, `INSERT INTO instance_dek_envelopes (instance_id, dek_generation, envelope_revision, wrapping_key_version, aad_version, nonce, ciphertext, tag)
SELECT instance_id, 1, 1, $1, 1, decode(repeat('11', 12), 'hex'), decode(repeat('22', 32), 'hex'), decode(repeat('33', 16), 'hex')
  FROM brewmdm_instance_identity WHERE singleton`, version); err != nil {
		t.Fatalf("store the instance envelope: %v", err)
	}
}

// A node on the old key can pass its key check just before the envelope moves.
// Registering waits for that move and then refuses, so the node never serves
// with a key that opens nothing.
func TestANodeCannotRegisterWithoutTheKeyTheEnvelopeMovedTo(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness, digest := registryHarness(t)
	pool := harness.ApplicationPool()
	storeEnvelope(ctx, t, pool, 1)
	withKeys := func(versions ...uint32) *nodes.Registry {
		t.Helper()
		registry, err := nodes.NewRegistry(pool, nodeIdentity(digest, func(identity *nodes.Identity) { identity.DEKKeyVersions = versions }), slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatal(err)
		}
		return registry
	}

	rewrap, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rewrap.Rollback(ctx) }()
	if _, err := rewrap.Exec(ctx, `UPDATE instance_dek_envelopes SET wrapping_key_version = 2, envelope_revision = 2 WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	late := withKeys(1)
	registered := make(chan error, 1)
	go func() { registered <- late.Register(ctx) }()
	select {
	case err := <-registered:
		t.Fatalf("Register() = %v while the envelope was moving, want it to wait", err)
	case <-time.After(500 * time.Millisecond):
	}
	if err := rewrap.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-registered:
		if err == nil {
			t.Fatal("a node without the envelope's wrapping key registered")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("Register() did not return after the envelope moved")
	}
	if readNode(ctx, t, pool, late.NodeID()).found {
		t.Fatal("a refused node left a row")
	}
	for _, versions := range [][]uint32{{2}, {2, 1}, {3, 2}} {
		if err := withKeys(versions...).Register(ctx); err != nil {
			t.Fatalf("Register() with key versions %v = %v", versions, err)
		}
	}
}
