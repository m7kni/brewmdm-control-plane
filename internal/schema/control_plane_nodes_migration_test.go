package schema_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

// #4336: the node registry, the one lease for scheduled work and the shared
// store markers arrive together. The application registers and removes its own
// node rows, may only read and update the seeded lease, and may never delete a
// shared store marker.
func TestControlPlaneNodesMigration283(t *testing.T) {
	const predecessor = "7f80ce413a98032f975986cca6d22a378d105e75cec00be0c6eceadfdf9bab2c"
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == "283" })
	if index < 1 || current.Steps[index-1].ID != "282" || current.Steps[index].FromDigest != predecessor {
		t.Fatal("missing control plane node registry transition from 282 to 283")
	}
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, fingerprinttest.SnapshotSource(t, current, index))
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	app := h.ApplicationPool()

	var leases, generation int64
	var free bool
	if err := app.QueryRow(ctx, `SELECT count(*), min(generation), bool_and(holder_node_id IS NULL AND acquired_at IS NULL AND expires_at IS NULL)
 FROM control_plane_leases WHERE name = 'maintenance'`).Scan(&leases, &generation, &free); err != nil || leases != 1 || generation != 0 || !free {
		t.Fatalf("seeded maintenance lease: rows=%d generation=%d free=%t (%v)", leases, generation, free, err)
	}

	const insertNode = `INSERT INTO control_plane_nodes (node_id, host_label, release_version, schema_digest, config_fingerprint, dek_key_versions, state, drain_reason, started_at, last_seen_at)
 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now(), now())`
	digest := strings.Repeat("a", 64)
	fingerprint := make([]byte, 32)
	holder, draining := uuid.New(), uuid.New()
	type node struct {
		name        string
		id          uuid.UUID
		host        string
		release     string
		digest      string
		fingerprint []byte
		versions    []int32
		state       string
		reason      any
		code        string
	}
	for _, tc := range []node{
		{"starting node", holder, "fixture-host", "v0.0.0-fixture", digest, fingerprint, []int32{2, 1}, "starting", nil, ""},
		{"draining node", draining, "fixture host 2", "v0.0.0-fixture", digest, fingerprint, []int32{2}, "draining", "shutdown", ""},
		{"control character in host label", uuid.New(), "fixture\thost", "v0.0.0-fixture", digest, fingerprint, []int32{2}, "starting", nil, "23514"},
		{"empty host label", uuid.New(), "", "v0.0.0-fixture", digest, fingerprint, []int32{2}, "starting", nil, "23514"},
		{"overlong host label", uuid.New(), strings.Repeat("h", 256), "v0.0.0-fixture", digest, fingerprint, []int32{2}, "starting", nil, "23514"},
		{"empty release", uuid.New(), "fixture-host", "", digest, fingerprint, []int32{2}, "starting", nil, "23514"},
		{"upper-case digest", uuid.New(), "fixture-host", "v0.0.0-fixture", strings.Repeat("A", 64), fingerprint, []int32{2}, "starting", nil, "23514"},
		{"short fingerprint", uuid.New(), "fixture-host", "v0.0.0-fixture", digest, make([]byte, 31), []int32{2}, "starting", nil, "23514"},
		{"no key version", uuid.New(), "fixture-host", "v0.0.0-fixture", digest, fingerprint, []int32{}, "starting", nil, "23514"},
		{"three key versions", uuid.New(), "fixture-host", "v0.0.0-fixture", digest, fingerprint, []int32{3, 2, 1}, "starting", nil, "23514"},
		{"unknown state", uuid.New(), "fixture-host", "v0.0.0-fixture", digest, fingerprint, []int32{2}, "retired", nil, "23514"},
		{"draining without a reason", uuid.New(), "fixture-host", "v0.0.0-fixture", digest, fingerprint, []int32{2}, "draining", nil, "23514"},
		{"serving with a drain reason", uuid.New(), "fixture-host", "v0.0.0-fixture", digest, fingerprint, []int32{2}, "serving", "shutdown", "23514"},
		{"unknown drain reason", uuid.New(), "fixture-host", "v0.0.0-fixture", digest, fingerprint, []int32{2}, "draining", "restart", "23514"},
		{"duplicate node", holder, "fixture-host", "v0.0.0-fixture", digest, fingerprint, []int32{2}, "starting", nil, "23505"},
	} {
		_, err := app.Exec(ctx, insertNode, tc.id, tc.host, tc.release, tc.digest, tc.fingerprint, tc.versions, tc.state, tc.reason)
		wantCode(t, tc.name, err, tc.code)
	}
	_, err := app.Exec(ctx, `UPDATE control_plane_nodes SET state = 'serving', last_seen_at = now() WHERE node_id = $1`, holder)
	wantCode(t, "application marks its node serving", err, "")

	// The application takes, renews and frees the seeded lease and nothing else.
	_, err = app.Exec(ctx, `UPDATE control_plane_leases SET holder_node_id = $1, generation = generation + 1, acquired_at = now(), expires_at = now() + interval '30 seconds'
 WHERE name = 'maintenance' AND (holder_node_id IS NULL OR expires_at <= now())`, holder)
	wantCode(t, "application acquires the lease", err, "")
	_, err = app.Exec(ctx, `UPDATE control_plane_leases SET expires_at = NULL WHERE name = 'maintenance'`)
	wantCode(t, "held lease without an expiry", err, "23514")
	_, err = app.Exec(ctx, `UPDATE control_plane_leases SET generation = -1 WHERE name = 'maintenance'`)
	wantCode(t, "negative lease generation", err, "23514")
	_, err = app.Exec(ctx, `UPDATE control_plane_leases SET holder_node_id = $1 WHERE name = 'maintenance'`, uuid.New())
	wantCode(t, "lease held by an unregistered node", err, "23503")
	_, err = app.Exec(ctx, `INSERT INTO control_plane_leases (name) VALUES ('maintenance')`)
	wantCode(t, "application adds a lease", err, "42501")
	_, err = app.Exec(ctx, `DELETE FROM control_plane_leases WHERE name = 'maintenance'`)
	wantCode(t, "application deletes the lease", err, "42501")

	// A node that deregisters while holding the lease leaves it free.
	_, err = app.Exec(ctx, `DELETE FROM control_plane_nodes WHERE node_id = $1`, holder)
	wantCode(t, "application deregisters its node", err, "")
	if err := app.QueryRow(ctx, `SELECT holder_node_id IS NULL, generation FROM control_plane_leases WHERE name = 'maintenance'`).Scan(&free, &generation); err != nil || !free || generation != 1 {
		t.Fatalf("lease after its holder deregistered: free=%t generation=%d (%v)", free, generation, err)
	}

	marker := uuid.New()
	_, err = app.Exec(ctx, `INSERT INTO control_plane_shared_stores (store, store_id, created_at) VALUES ('package-catalogue', $1, now())`, marker)
	wantCode(t, "application records a store marker", err, "")
	_, err = app.Exec(ctx, `INSERT INTO control_plane_shared_stores (store, store_id, created_at) VALUES ('package-catalogue', $1, now())`, uuid.New())
	wantCode(t, "second marker for one store", err, "23505")
	_, err = app.Exec(ctx, `INSERT INTO control_plane_shared_stores (store, store_id, created_at) VALUES ('other-store', $1, now())`, uuid.New())
	wantCode(t, "unknown store", err, "23514")
	_, err = app.Exec(ctx, `UPDATE control_plane_shared_stores SET store_id = $1 WHERE store = 'package-catalogue'`, uuid.New())
	wantCode(t, "application replaces a store marker", err, "")
	_, err = app.Exec(ctx, `DELETE FROM control_plane_shared_stores WHERE store = 'package-catalogue'`)
	wantCode(t, "application deletes a store marker", err, "42501")
}
