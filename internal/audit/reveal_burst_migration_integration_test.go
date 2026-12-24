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

	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/accesscontrol"
)

func TestRevealBurstMigration081PreservesImmutablePriorFacts(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := testdb.StartEmpty(t)
	migration, err := os.ReadFile("../../db/migrations/081_sensitive_reveal_burst.sql")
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
	const predecessorDigest = "87b728c35ed8b852a2cac9353e880954a1eeeb64ac28a760fbc0ab66b700a138"
	if from != predecessorDigest {
		t.Fatalf("migration 081 from-digest=%s, want immutable predecessor %s", from, predecessorDigest)
	}
	snapshot, err := os.ReadFile("../../db/migrations/snapshots/87b728c35ed8b852a2cac9353e880954a1eeeb64ac28a760fbc0ab66b700a138.sql.gz")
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
	prior := appschema.Source{SQL: priorSQL, Digest: digest}
	steps := fstest.MapFS{}
	entries, err := os.ReadDir("../../db/migrations")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".sql") && entry.Name() < "081_" {
			raw, err := os.ReadFile("../../db/migrations/" + entry.Name())
			if err != nil {
				t.Fatal(err)
			}
			steps[entry.Name()] = &fstest.MapFile{Data: raw}
		}
	}
	prior, err = appschema.WithMigrations(prior, steps)
	if err != nil {
		t.Fatal(err)
	}
	if err := appschema.Apply(ctx, h.MigrationPool(), prior); err != nil {
		t.Fatal(err)
	}
	var actor string
	if err := h.ApplicationPool().QueryRow(ctx, `INSERT INTO users(role,state) VALUES('owner','active') RETURNING id::text`).Scan(&actor); err != nil {
		t.Fatal(err)
	}
	// Existing metadata facts are preserved, never rewritten as reveals or alarms.
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,data,occurred_at) VALUES('sensitive.value.read',$1,$1,'{"schemaVersion":1,"valueClass":"endpoint-secret","access":"detail","stepUp":"session"}'::jsonb,clock_timestamp())`, actor); err != nil {
		t.Fatal(err)
	}
	state := func() string {
		var value string
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT jsonb_build_object('events',(SELECT jsonb_agg(to_jsonb(e) ORDER BY id) FROM audit_events e),'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY grantee,table_name,privilege_type) FROM information_schema.role_table_grants g WHERE table_schema='public' AND table_name IN ('audit_events','endpoint_secrets','endpoint_secret_revisions')))::text`).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	before := state()
	files := fstest.MapFS{}
	// Reconstruct the exact predecessor from the immutable snapshot, independent
	// of later fragments or ledger steps added after this migration lands.
	for _, fragment := range strings.Split(string(priorSQL), "-- brewmdm-schema-fragment: ")[1:] {
		name, raw, ok := strings.Cut(fragment, "\n")
		if !ok {
			t.Fatal("invalid snapshot fragment")
		}
		files[name] = &fstest.MapFile{Data: []byte(raw)}
	}
	const fragmentName = "000000001050_sensitive_reveal_burst.sql"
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
	steps["081_sensitive_reveal_burst.sql"] = &fstest.MapFile{Data: migration}
	target, err = appschema.WithMigrations(target, steps)
	if err != nil {
		t.Fatal(err)
	}
	if err := appschema.Apply(ctx, h.MigrationPool(), target); err != nil {
		t.Fatal(err)
	}
	if after := state(); after != before {
		t.Fatal("migration changed immutable audit facts or existing grants")
	}
	var persisted string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT digest FROM brewmdm_schema_state WHERE singleton`).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	if persisted != target.HexDigest() {
		t.Fatalf("stored digest=%s want %s", persisted, target.HexDigest())
	}
	at := time.Now().UTC().Truncate(time.Microsecond)
	window := time.Duration(accesscontrol.AccessControlV1SensitiveRevealBurstWindowSeconds) * time.Second
	baseData := map[string]any{"schemaVersion": 1, "reason": "reveal_burst", "windowStartedAt": at, "windowEndsAt": at.Add(window)}
	insert := func(data map[string]any, actorID, subjectID, deviceID string) error {
		t.Helper()
		raw, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		_, err = h.ApplicationPool().Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,actor_device_id,data,occurred_at) VALUES('sensitive.reveal.burst',NULLIF($1,'')::uuid,NULLIF($2,'')::uuid,NULLIF($3,'')::uuid,$4::jsonb,$5)`, actorID, subjectID, deviceID, raw, at)
		return err
	}
	if err := insert(baseData, actor, "", ""); err != nil {
		t.Fatalf("valid alarm refused: %v", err)
	}
	for _, key := range []string{"schemaVersion", "reason", "windowStartedAt", "windowEndsAt"} {
		copyData := map[string]any{}
		for k, v := range baseData {
			if k != key {
				copyData[k] = v
			}
		}
		if err := insert(copyData, actor, "", ""); err == nil {
			t.Fatalf("missing %s admitted", key)
		}
	}
	for _, patch := range []map[string]any{
		{"schemaVersion": 2}, {"schemaVersion": "1"}, {"reason": "free-text"}, {"reason": nil},
		{"value": "PRIVATE_BURST_VALUE_CANARY"}, {"name": "PRIVATE_BURST_NAME_CANARY"}, {"length": 12345}, {"digest": "private-burst-digest"},
		{"windowStartedAt": at.Add(time.Microsecond)}, {"windowEndsAt": at}, {"windowEndsAt": "invalid"}, {"windowEndsAt": nil}, {"windowEndsAt": at.Add(window).Format("2006-01-02T15:04:05-07:00")},
	} {
		copyData := map[string]any{}
		for k, v := range baseData {
			copyData[k] = v
		}
		for k, v := range patch {
			copyData[k] = v
		}
		if err := insert(copyData, actor, "", ""); err == nil {
			t.Fatal("invalid/open alarm data admitted")
		}
	}
	for _, ids := range [][3]string{{"", "", ""}, {"00000000-0000-0000-0000-000000000000", "", ""}, {actor, actor, ""}, {actor, "", actor}} {
		if err := insert(baseData, ids[0], ids[1], ids[2]); err == nil {
			t.Fatal("invalid alarm identity admitted")
		}
	}
	// A new legacy-shaped insert is refused despite preserving historical rows.
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,data,occurred_at) VALUES('sensitive.value.read',$1,$1,'{}'::jsonb,clock_timestamp())`, actor); err == nil {
		t.Fatal("forward migration allowed a new empty-data read")
	}
}
