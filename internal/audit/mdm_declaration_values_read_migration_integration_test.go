package audit_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Migration 087 admits one new value-free event and nothing else: prior facts
// are preserved, the new event's shape is closed, and the prior constraints
// still refuse what they refused.
func TestDeclarationRevisionValuesReadMigration087AdmitsOnlyTheClosedEvent(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	h := testdb.StartEmpty(t)
	migration, err := os.ReadFile("../../db/migrations/087_mdm_declaration_revision_values_read_audit.sql")
	if err != nil {
		t.Fatal(err)
	}
	var from, to string
	for _, line := range strings.Split(string(migration), "\n") {
		if strings.HasPrefix(line, "-- from-digest: ") {
			from = strings.TrimPrefix(line, "-- from-digest: ")
		}
		if strings.HasPrefix(line, "-- to-digest: ") {
			to = strings.TrimPrefix(line, "-- to-digest: ")
		}
	}
	const predecessorDigest = "5209df13cef05d01b274f0b96bcade0060465606c6be057d1b2131927e4c1951"
	if from != predecessorDigest {
		t.Fatalf("migration 087 from-digest=%s, want immutable predecessor %s", from, predecessorDigest)
	}
	snapshot, err := os.ReadFile("../../db/migrations/snapshots/" + predecessorDigest + ".sql.gz")
	if err != nil {
		t.Fatal(err)
	}
	zipped, err := gzip.NewReader(bytes.NewReader(snapshot))
	if err != nil {
		t.Fatal(err)
	}
	priorSQL, err := io.ReadAll(zipped)
	if err != nil {
		t.Fatal(err)
	}
	if err := zipped.Close(); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(priorSQL)
	if hex.EncodeToString(digest[:]) != from {
		t.Fatal("prior snapshot digest mismatch")
	}
	steps := fstest.MapFS{}
	entries, err := os.ReadDir("../../db/migrations")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".sql") && entry.Name() < "087_" {
			raw, err := os.ReadFile("../../db/migrations/" + entry.Name())
			if err != nil {
				t.Fatal(err)
			}
			steps[entry.Name()] = &fstest.MapFile{Data: raw}
		}
	}
	prior, err := appschema.WithMigrations(appschema.Source{SQL: priorSQL, Digest: digest}, steps)
	if err != nil {
		t.Fatal(err)
	}
	if err := appschema.Apply(ctx, h.MigrationPool(), prior); err != nil {
		t.Fatal(err)
	}
	pool := h.ApplicationPool()
	var actor string
	if err := pool.QueryRow(ctx, `INSERT INTO users(role,state) VALUES('owner','active') RETURNING id::text`).Scan(&actor); err != nil {
		t.Fatal(err)
	}
	// The predecessor does not know the event.
	subject, first, second := uuid.NewString(), uuid.NewString(), uuid.NewString()
	valid := map[string]any{"schemaVersion": 1, "fromRevisionId": first, "toRevisionId": second}
	insert := func(data map[string]any, actorID, subjectID, deviceID string) error {
		t.Helper()
		raw, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		_, err = pool.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,actor_device_id,data,occurred_at) VALUES($1,NULLIF($2,'')::uuid,NULLIF($3,'')::uuid,NULLIF($4,'')::uuid,$5::jsonb,clock_timestamp())`, string(audit.MDMDeclarationRevisionValuesRead), actorID, subjectID, deviceID, raw)
		return err
	}
	if err := insert(valid, actor, subject, ""); err == nil {
		t.Fatal("predecessor schema admitted the new event")
	}
	if _, err := pool.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,data,occurred_at) VALUES('sensitive.value.read',$1,$1,'{"schemaVersion":1,"valueClass":"endpoint-secret","access":"detail","stepUp":"session"}'::jsonb,clock_timestamp())`, actor); err != nil {
		t.Fatal(err)
	}
	var before string
	if err := pool.QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(e) ORDER BY id)::text FROM audit_events e`).Scan(&before); err != nil {
		t.Fatal(err)
	}

	target, err := appschema.WithMigrations(rebuildTarget(t, priorSQL, to), withStep(steps, "087_mdm_declaration_revision_values_read_audit.sql", migration))
	if err != nil {
		t.Fatal(err)
	}
	if err := appschema.Apply(ctx, h.MigrationPool(), target); err != nil {
		t.Fatal(err)
	}
	var after string
	if err := pool.QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(e) ORDER BY id)::text FROM audit_events e`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatal("migration changed existing audit facts")
	}
	var persisted string
	if err := pool.QueryRow(ctx, `SELECT digest FROM brewmdm_schema_state WHERE singleton`).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	if persisted != to {
		t.Fatalf("stored digest=%s want %s", persisted, to)
	}

	if err := insert(valid, actor, subject, ""); err != nil {
		t.Fatalf("valid event refused: %v", err)
	}
	for _, key := range []string{"schemaVersion", "fromRevisionId", "toRevisionId"} {
		copyData := map[string]any{}
		for k, v := range valid {
			if k != key {
				copyData[k] = v
			}
		}
		if err := insert(copyData, actor, subject, ""); err == nil {
			t.Fatalf("missing %s admitted", key)
		}
	}
	for name, patch := range map[string]map[string]any{
		"extra value":        {"value": "PRIVATE_VALUE_CANARY"},
		"extra key path":     {"path": "Wifi.Password"},
		"extra token":        {"serverToken": "abc"},
		"future schema":      {"schemaVersion": 2},
		"string schema":      {"schemaVersion": "1"},
		"revision not uuid":  {"fromRevisionId": "free text"},
		"upper-case uuid":    {"toRevisionId": strings.ToUpper(second)},
		"revision not text":  {"toRevisionId": 7},
		"null revision":      {"fromRevisionId": nil},
		"padded revision id": {"fromRevisionId": first + " "},
	} {
		copyData := map[string]any{}
		for k, v := range valid {
			copyData[k] = v
		}
		for k, v := range patch {
			copyData[k] = v
		}
		if err := insert(copyData, actor, subject, ""); err == nil {
			t.Fatalf("%s admitted", name)
		}
	}
	for name, ids := range map[string][3]string{
		"no actor":      {"", subject, ""},
		"nil actor":     {"00000000-0000-0000-0000-000000000000", subject, ""},
		"no subject":    {actor, "", ""},
		"nil subject":   {actor, "00000000-0000-0000-0000-000000000000", ""},
		"device actor":  {actor, subject, uuid.NewString()},
		"device alone":  {"", subject, uuid.NewString()},
		"neither party": {"", "", ""},
	} {
		if err := insert(valid, ids[0], ids[1], ids[2]); err == nil {
			t.Fatalf("%s admitted", name)
		}
	}
	// What the predecessor refused stays refused.
	if _, err := pool.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,data,occurred_at) VALUES('sensitive.value.read',$1,$1,'{}'::jsonb,clock_timestamp())`, actor); err == nil {
		t.Fatal("forward migration allowed a new empty-data read")
	}
	if _, err := pool.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,data,occurred_at) VALUES('mdm.declaration.revision-values-read-typo',$1,'{}'::jsonb,clock_timestamp())`, actor); err == nil {
		t.Fatal("an unknown event type was admitted")
	}
}

func withStep(steps fstest.MapFS, name string, raw []byte) fstest.MapFS {
	result := fstest.MapFS{}
	for key, value := range steps {
		result[key] = value
	}
	result[name] = &fstest.MapFile{Data: raw}
	return result
}

// rebuildTarget reconstructs the schema this migration lands on: the immutable
// predecessor snapshot plus exactly this migration's own fragment, independent
// of fragments added after it.
func rebuildTarget(t *testing.T, priorSQL []byte, to string) appschema.Source {
	t.Helper()
	files := fstest.MapFS{}
	for _, fragment := range strings.Split(string(priorSQL), "-- brewmdm-schema-fragment: ")[1:] {
		name, raw, ok := strings.Cut(fragment, "\n")
		if !ok {
			t.Fatal("invalid snapshot fragment")
		}
		files[name] = &fstest.MapFile{Data: []byte(raw)}
	}
	const fragmentName = "000000001065_mdm_declaration_revision_values_read_audit.sql"
	raw, err := os.ReadFile("../../db/schema/" + fragmentName)
	if err != nil {
		t.Fatal(err)
	}
	files[fragmentName] = &fstest.MapFile{Data: raw}
	target, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	if target.HexDigest() != to {
		t.Fatalf("target digest=%s, migration to=%s", target.HexDigest(), to)
	}
	return target
}
