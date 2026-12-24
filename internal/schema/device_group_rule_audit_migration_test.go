package schema_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

// The device group rule audit step (#1730) is located by content, so a
// compose-time renumbering keeps this proof. Its exact predecessor refuses
// device-group.rule.changed; the successor admits only its closed shape, keeps
// every historical row, and equals a fresh install.
func TestDeviceGroupRuleAuditMigrationAdmitsOnlyTheClosedFact(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	const marker = "audit_events_device_group_rule_check"
	index := -1
	for i := range current.Steps {
		if i == 0 {
			continue
		}
		before, after := fingerprinttest.SnapshotSource(t, current, i), current
		if i+1 < len(current.Steps) {
			after = fingerprinttest.SnapshotSource(t, current, i+1)
		}
		if !bytes.Contains(before.SQL, []byte(marker)) && bytes.Contains(after.SQL, []byte(marker)) {
			index = i
			break
		}
	}
	if index < 1 {
		t.Fatal("no immutable step introduces the device group rule audit")
	}
	prior := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	if current.Steps[index-1].ToDigest != prior.HexDigest() || current.Steps[index].FromDigest != prior.HexDigest() || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("device group rule audit step does not chain from its exact predecessor")
	}
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, prior)

	actor, group, credential := uuid.New(), uuid.New(), uuid.New()
	app, admin := h.ApplicationPool(), h.MigrationPool()
	if _, err = admin.Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor); err != nil {
		t.Fatal(err)
	}
	insert := func(eventType string, user, device, subject any, data string) error {
		_, err := app.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,actor_device_id,subject_id,occurred_at,data) VALUES($1,$2,$3,$4,clock_timestamp(),$5::jsonb)`, eventType, user, device, subject, data)
		return err
	}
	refused := func(stage string, err error, constraint string) {
		t.Helper()
		var violation *pgconn.PgError
		if !errors.As(err, &violation) || violation.Code != "23514" || constraint != "" && violation.ConstraintName != constraint {
			t.Fatalf("%s: err=%v, want check violation %s", stage, err, constraint)
		}
	}
	const changed = "device-group.rule.changed"
	digest := strings.Repeat("ab", 32)
	fact := `{"schemaVersion":1,"change":"set","ruleDigest":"` + digest + `"}`
	refused("predecessor rule change", insert(changed, actor, nil, group, fact), "")
	if err = insert("session.elevation.ended", actor, nil, group, `{"schemaVersion":1}`); err != nil {
		t.Fatalf("predecessor refused its own event: %v", err)
	}
	history := func() (row string) {
		t.Helper()
		if err := admin.QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(event) ORDER BY id)::text FROM audit_events AS event WHERE event_type='session.elevation.ended'`).Scan(&row); err != nil {
			t.Fatal(err)
		}
		return row
	}
	before := history()

	fingerprinttest.Apply(ctx, t, h, target)
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("migrated device group rule audit catalog differs from a fresh install")
	}
	if after := history(); after != before {
		t.Fatalf("historical event changed: before %s, after %s", before, after)
	}

	for _, data := range []string{
		fact,
		strings.Replace(fact, `"set"`, `"replaced"`, 1),
		strings.Replace(fact, `"}`, `","agentCredentialId":"`+credential.String()+`"}`, 1),
	} {
		if err = insert(changed, actor, nil, group, data); err != nil {
			t.Fatalf("successor refused %s: %v", data, err)
		}
	}
	const check = "audit_events_device_group_rule_check"
	refused("without an actor", insert(changed, nil, nil, group, fact), check)
	refused("without a group", insert(changed, actor, nil, nil, fact), check)
	// Older unnamed checks may refuse a device actor first.
	refused("by a device", insert(changed, nil, actor, group, fact), "")
	refused("with a device beside the user", insert(changed, actor, uuid.New(), group, fact), "")
	for _, data := range []string{
		`{}`, `[]`, `null`, `1`,
		strings.Replace(fact, `:1,`, `:2,`, 1),
		strings.Replace(fact, `:1,`, `:"1",`, 1),
		strings.Replace(fact, `"set"`, `"removed"`, 1),
		strings.Replace(fact, `"set"`, `null`, 1),
		strings.Replace(fact, digest, digest[1:], 1),
		strings.Replace(fact, digest, strings.ToUpper(digest), 1),
		strings.Replace(fact, `"}`, `","rule":{}}`, 1),
		strings.Replace(fact, `"}`, `","agentCredentialId":null}`, 1),
		strings.Replace(fact, `"}`, `","agentCredentialId":"token"}`, 1),
	} {
		refused("data "+data, insert(changed, actor, nil, group, data), check)
	}
	// Every other event keeps its exact admission.
	refused("unlisted sibling", insert("device-group.rule.removed", actor, nil, group, fact), "")
	if err = insert("session.elevation.ended", actor, nil, group, `{"schemaVersion":1}`); err != nil {
		t.Fatalf("predecessor event refused: %v", err)
	}
	refused("predecessor shape", insert("user.authenticated", actor, nil, actor, `{"schemaVersion":1}`), "")
}
