package schema_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

// The signed package delivery step (#1131) is immutable migration 139, applied
// to the exact schema migration 138 produced.
const (
	applicationDeliveryMigrationID       = "139"
	applicationDeliveryPredecessorDigest = "597b6de50b530bb823c0f291f02fa911fe86a8a3c0a8c68f13517551bf4fdcbc"
	applicationDeliveryMigrationMarker   = "ADD CONSTRAINT audit_events_mdm_application_delivery_check"
	// The one clause the step adds to each restated audit check: one line of
	// PostgreSQL's printed definition.
	applicationDeliveryAuditClause = "WHEN (event_type = 'mdm.application.delivery-requested'::text) THEN true"
)

// The step restates three shared audit_events checks. A fresh install and an
// upgrade both run the same restatement, so the catalog fingerprint alone
// cannot see a clause the restatement dropped; this test compares each check
// with the predecessor's and allows exactly the one new clause.
func TestMDMApplicationDeliveryMigrationCarriesEveryAuditClause(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool {
		return step.ID == applicationDeliveryMigrationID
	})
	if index < 0 {
		t.Fatalf("migration %s is missing", applicationDeliveryMigrationID)
	}
	if step := current.Steps[index]; step.FromDigest != applicationDeliveryPredecessorDigest {
		t.Fatalf("migration %s starts from %s, want %s", step.ID, step.FromDigest, applicationDeliveryPredecessorDigest)
	}
	for i, step := range current.Steps {
		if carries := bytes.Contains(step.SQL, []byte(applicationDeliveryMigrationMarker)); carries != (i == index) {
			t.Fatalf("migration %s: carries the application delivery audit check = %t, want %t", step.ID, carries, i == index)
		}
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	predecessor := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, predecessor)
	migration, app := h.MigrationPool(), h.ApplicationPool()

	restated := []string{"audit_events_event_type_check", "audit_events_actor_subject_check", "audit_events_check"}
	definitions := func() map[string]string {
		t.Helper()
		out := make(map[string]string, len(restated))
		for _, name := range restated {
			var definition string
			if err := migration.QueryRow(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = 'public.audit_events'::regclass AND conname = $1`, name).Scan(&definition); err != nil {
				t.Fatalf("read %s: %v", name, err)
			}
			out[name] = definition
		}
		return out
	}
	before := definitions()

	actor, subject := uuid.New(), uuid.New()
	if _, err := migration.Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor); err != nil {
		t.Fatal(err)
	}
	insertAudit := func(data string) error {
		_, err := app.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('mdm.application.delivery-requested',$1,$2,clock_timestamp(),$3::jsonb)`, actor, subject, data)
		return err
	}
	wantCode := func(err error, code string) {
		t.Helper()
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != code {
			t.Fatalf("expected SQLSTATE %s, got %v", code, err)
		}
	}
	const commandDelivery = `{"schemaVersion":1,"deliveryId":"6f0f2c43-8f55-4a7e-9e0d-3b3c1c9f9a10","purpose":"application","route":"command","commandUuid":"0b0f3c1e-1d55-4c2a-8a0e-6f7f0d2c9b11","bundleIdentifier":"com.example.tool","expectedVersion":"1.2.3","packageSha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","sessionId":"5b8c7a20-31d4-4f0b-9b62-0a1c2d3e4f50"}`
	// The predecessor does not know the event.
	wantCode(insertAudit(commandDelivery), "23514")

	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalog differs from a fresh schema")
	}
	after := definitions()
	for _, name := range restated {
		lines := strings.Split(after[name], "\n")
		kept := slices.DeleteFunc(slices.Clone(lines), func(line string) bool {
			return strings.TrimSpace(line) == applicationDeliveryAuditClause
		})
		if removed := len(lines) - len(kept); removed != 1 {
			t.Fatalf("%s carries the application delivery clause on %d lines, want 1: %.300s", name, removed, after[name])
		}
		if carried := strings.Join(kept, "\n"); carried != before[name] {
			t.Fatalf("%s does not carry every predecessor clause unchanged:\nbefore: %.400s\nafter:  %.400s", name, before[name], carried)
		}
	}

	// Insert as the application role, bypassing the typed writer. Both routes
	// and both requester kinds have positive controls before the negatives.
	withField := func(data, key, value string) string {
		t.Helper()
		var fields map[string]json.RawMessage
		if err := json.Unmarshal([]byte(data), &fields); err != nil {
			t.Fatal(err)
		}
		if value == "" {
			delete(fields, key)
		} else {
			fields[key] = json.RawMessage(value)
		}
		body, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	const fixtureID = `"5b8c7a20-31d4-4f0b-9b62-0a1c2d3e4f51"`
	const zeroUUID = `"00000000-0000-0000-0000-000000000000"`
	const uppercaseUUID = `"5B8C7A20-31D4-4F0B-9B62-0A1C2D3E4F51"`
	declaration := withField(commandDelivery, "purpose", `"agent"`)
	declaration = withField(withField(declaration, "route", `"declaration"`), "commandUuid", "")
	declaration = withField(withField(declaration, "sessionId", ""), "agentCredentialId", fixtureID)
	maxBytes := strconv.Quote(strings.Repeat("é", 127) + "1")
	tooManyBytes := strconv.Quote(strings.Repeat("é", 128))
	bounded := withField(withField(commandDelivery, "bundleIdentifier", maxBytes), "expectedVersion", maxBytes)
	for _, data := range []string{commandDelivery, declaration, bounded} {
		if err := insertAudit(data); err != nil {
			t.Fatalf("valid delivery audit refused: %v", err)
		}
	}

	for _, test := range []struct{ name, data string }{
		{"null fact", `null`},
		{"array fact", `["schemaVersion","deliveryId","purpose","route","bundleIdentifier","expectedVersion","packageSha256"]`},
		{"scalar fact", `"command"`},
		{"unknown key", withField(commandDelivery, "packageUrl", `"https://example.test/p.pkg"`)},
		{"string schema version", withField(commandDelivery, "schemaVersion", `"1"`)},
		{"null delivery", withField(commandDelivery, "deliveryId", `null`)},
		{"object delivery", withField(commandDelivery, "deliveryId", `{}`)},
		{"noncanonical delivery", withField(commandDelivery, "deliveryId", uppercaseUUID)},
		{"zero delivery", withField(commandDelivery, "deliveryId", zeroUUID)},
		{"unknown purpose", withField(commandDelivery, "purpose", `"profile"`)},
		{"non-agent declaration", withField(declaration, "purpose", `"application"`)},
		{"command route missing command", withField(commandDelivery, "commandUuid", "")},
		{"declaration with command", withField(declaration, "commandUuid", fixtureID)},
		{"malformed command", withField(commandDelivery, "commandUuid", `"not-a-uuid"`)},
		{"zero command", withField(commandDelivery, "commandUuid", zeroUUID)},
		{"object bundle", withField(commandDelivery, "bundleIdentifier", `{}`)},
		{"empty bundle", withField(commandDelivery, "bundleIdentifier", `""`)},
		{"bundle exceeds byte limit", withField(commandDelivery, "bundleIdentifier", tooManyBytes)},
		{"null version", withField(commandDelivery, "expectedVersion", `null`)},
		{"empty version", withField(commandDelivery, "expectedVersion", `""`)},
		{"version exceeds byte limit", withField(commandDelivery, "expectedVersion", tooManyBytes)},
		{"object digest", withField(commandDelivery, "packageSha256", `{}`)},
		{"malformed digest", withField(commandDelivery, "packageSha256", strconv.Quote(strings.Repeat("A", 64)))},
		{"zero digest", withField(commandDelivery, "packageSha256", strconv.Quote(strings.Repeat("0", 64)))},
		{"neither requester", withField(commandDelivery, "sessionId", "")},
		{"both requesters", withField(commandDelivery, "agentCredentialId", fixtureID)},
		{"null session", withField(commandDelivery, "sessionId", `null`)},
		{"noncanonical session", withField(commandDelivery, "sessionId", uppercaseUUID)},
		{"object credential", withField(declaration, "agentCredentialId", `{}`)},
		{"zero credential", withField(declaration, "agentCredentialId", zeroUUID)},
	} {
		t.Run(test.name, func(t *testing.T) {
			var pgErr *pgconn.PgError
			if err := insertAudit(test.data); !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "audit_events_mdm_application_delivery_check" {
				t.Errorf("insert = %v; want the named delivery audit CHECK violation", err)
			}
		})
	}
}
