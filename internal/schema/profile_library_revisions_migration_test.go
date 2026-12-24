package schema_test

import (
	"bytes"
	"crypto/sha256"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

// TestProfileLibraryRevisionsMigrationBackfillsRevisionOne walks the step that
// numbers library profile revisions (#2888). Each PayloadIdentifier that holds
// raw uploads and no editor row becomes one revision-1 library profile: the
// attributed import when there is one, otherwise the newest upload. Editor and
// compiled identifiers are never library profiles, and no row is rewritten.
func TestProfileLibraryRevisionsMigrationBackfillsRevisionOne(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool {
		return bytes.Contains(step.SQL, []byte("CREATE TABLE mdm_profile_library_revisions"))
	})
	if index < 1 {
		t.Fatal("missing profile library revisions migration after an immutable predecessor")
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	prior := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, prior)

	pool := h.MigrationPool()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	author := uuid.New()
	exec(`INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, author)
	base := time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)
	insert := func(identifier, source string, authored bool, age time.Duration) uuid.UUID {
		t.Helper()
		id := uuid.New()
		raw := []byte(identifier + "/" + source + "/" + id.String())
		digest := sha256.Sum256(raw)
		var by any
		if authored {
			by = author
		}
		exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source,author_user_id,created_at)
VALUES($1,$2,$3,'Fixture',$4,$5,ARRAY['com.apple.wifi.managed'],$6,$7,$8)`, id, identifier, uuid.New(), raw, digest[:], source, by, base.Add(age))
		return id
	}
	// An attributed import wins over a newer unattributed copy.
	attributed := insert("com.example.attributed", "raw_upload", true, 0)
	insert("com.example.attributed", "raw_upload", false, time.Hour)
	// Without an attribution the newest upload is the row the library shows.
	insert("com.example.unattributed", "raw_upload", false, 0)
	newest := insert("com.example.unattributed", "raw_upload", false, time.Hour)
	single := insert("com.example.single", "raw_upload", true, 2*time.Hour)
	// Editor-owned and compiled identifiers are not library profiles.
	insert("com.example.editor", "raw_upload", true, 0)
	insert("com.example.editor", "editor_pppc", false, time.Hour)
	insert("com.example.compiled", "layer_compiled", false, 0)

	snapshot := func() map[uuid.UUID]string {
		t.Helper()
		rows, err := pool.Query(ctx, `SELECT id, to_jsonb(p)::text FROM mdm_profiles p`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		got := map[uuid.UUID]string{}
		for rows.Next() {
			var id uuid.UUID
			var row string
			if err := rows.Scan(&id, &row); err != nil {
				t.Fatal(err)
			}
			got[id] = row
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return got
	}
	before := snapshot()

	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if upgraded := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(upgraded, fresh) {
		t.Fatal("upgraded catalog differs from a fresh install")
	}

	rows, err := pool.Query(ctx, `SELECT profile_identifier, profile_id, revision, reinstall, author_user_id, created_at FROM mdm_profile_library_revisions ORDER BY profile_identifier`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	type revision struct {
		identifier string
		id         uuid.UUID
		number     int
		reinstall  bool
		author     *uuid.UUID
		at         time.Time
	}
	var got []revision
	for rows.Next() {
		var row revision
		if err := rows.Scan(&row.identifier, &row.id, &row.number, &row.reinstall, &row.author, &row.at); err != nil {
			t.Fatal(err)
		}
		got = append(got, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := []struct {
		identifier string
		id         uuid.UUID
		authored   bool
		at         time.Time
	}{
		{"com.example.attributed", attributed, true, base},
		{"com.example.single", single, true, base.Add(2 * time.Hour)},
		{"com.example.unattributed", newest, false, base.Add(time.Hour)},
	}
	if len(got) != len(want) {
		t.Fatalf("backfilled %d library profiles, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		g := got[i]
		if g.identifier != w.identifier || g.id != w.id || g.number != 1 || !g.reinstall || !g.at.Equal(w.at) || (g.author != nil) != w.authored || (w.authored && *g.author != author) {
			t.Errorf("revision %d = %+v, want revision 1 of %s on %s (authored %t, at %s)", i, g, w.identifier, w.id, w.authored, w.at)
		}
	}
	after := snapshot()
	if len(after) != len(before) {
		t.Fatalf("migration changed the profile row count: %d to %d", len(before), len(after))
	}
	for id, row := range before {
		if after[id] != row {
			t.Errorf("migration rewrote profile %s", id)
		}
	}
}
