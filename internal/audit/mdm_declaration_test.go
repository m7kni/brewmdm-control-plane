package audit_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// requireEarlierAuditVocabulary fails when an event name that operators could
// already see and filter by is lost, repeated or out of order. The pinned file
// holds the catalogue of 22 December 2026. A new name needs no change here:
// TestAuditEventVocabularyMatchesTheDatabase in internal/schema covers additions.
func requireEarlierAuditVocabulary(t *testing.T) {
	t.Helper()
	pinned, err := os.ReadFile("testdata/earlier_event_names.txt")
	if err != nil {
		t.Fatal(err)
	}
	names := audit.KnownFoundationEventNames()
	if !slices.IsSorted(names) || len(slices.Compact(slices.Clone(names))) != len(names) {
		t.Error("known event names are not sorted and distinct")
	}
	for name := range strings.FieldsSeq(string(pinned)) {
		if !slices.Contains(names, name) {
			t.Errorf("known event names no longer include %q", name)
		}
	}
}

func TestMDMDeclarationAuditAdmissionPreservesExistingVocabulary(t *testing.T) {
	t.Parallel()
	harness := startAuditSchema(t)
	ctx := context.Background()
	var actor string
	if err := harness.ApplicationPool().QueryRow(ctx, `INSERT INTO users (role, state) VALUES ('owner', 'active') RETURNING id`).Scan(&actor); err != nil {
		t.Fatal(err)
	}
	const enrolment = "22222222-2222-4222-8222-222222222222"
	const declaration = "33333333-3333-4333-8333-333333333333"
	const revision = "44444444-4444-4444-8444-444444444444"
	const command = "55555555-5555-4555-8555-555555555555"
	const token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	occurredAt := time.Date(2026, time.September, 14, 12, 34, 56, 0, time.UTC)
	tests := []struct {
		name string
		want string
		data string
		make func() (audit.Entry, error)
	}{
		{name: "saved", want: "mdm.declaration.saved", data: `{"schemaVersion":1,"declarationId":"33333333-3333-4333-8333-333333333333","revisionId":"44444444-4444-4444-8444-444444444444","serverToken":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}`, make: func() (audit.Entry, error) {
			return audit.NewMDMDeclarationSaved(actor, enrolment, declaration, revision, token, occurredAt)
		}},
		{name: "assigned", want: "mdm.declaration.assigned", data: `{"schemaVersion":1,"declarationId":"33333333-3333-4333-8333-333333333333"}`, make: func() (audit.Entry, error) {
			return audit.NewMDMDeclarationAssigned(actor, enrolment, declaration, occurredAt)
		}},
		{name: "unassigned", want: "mdm.declaration.unassigned", data: `{"schemaVersion":1,"declarationId":"33333333-3333-4333-8333-333333333333"}`, make: func() (audit.Entry, error) {
			return audit.NewMDMDeclarationUnassigned(actor, enrolment, declaration, occurredAt)
		}},
		{name: "enablement", want: "mdm.declarative.enablement-requested", data: `{"schemaVersion":1,"commandUuid":"55555555-5555-4555-8555-555555555555","declarationsToken":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","newlyEnabled":true,"irreversible":true}`, make: func() (audit.Entry, error) {
			return audit.NewMDMDeclarativeEnablementRequested(actor, enrolment, command, token, true, occurredAt)
		}},
	}
	appender := audit.NewPostgresAppender()
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			entry, err := test.make()
			if err != nil {
				t.Fatal(err)
			}
			if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
				return appender.Append(ctx, tx, entry)
			}); err != nil {
				t.Fatal(err)
			}
			var eventType, actorID, subjectID, data string
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT event_type, actor_user_id::text, subject_id::text, data::text FROM audit_events WHERE event_type=$1 ORDER BY occurred_at DESC LIMIT 1`, test.want).Scan(&eventType, &actorID, &subjectID, &data); err != nil {
				t.Fatal(err)
			}
			var gotData, wantData any
			if err := json.Unmarshal([]byte(data), &gotData); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(test.data), &wantData); err != nil {
				t.Fatal(err)
			}
			if eventType != test.want || actorID != actor || subjectID != enrolment || !reflect.DeepEqual(gotData, wantData) {
				t.Fatalf("event=%q actor=%q subject=%q data=%s", eventType, actorID, subjectID, data)
			}
			var outbox int
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM outbox_events WHERE topic='audit.event-recorded' AND payload->>'auditEventId' IN (SELECT id::text FROM audit_events WHERE event_type=$1)`, test.want).Scan(&outbox); err != nil {
				t.Fatal(err)
			}
			if outbox != 1 {
				t.Fatalf("outbox rows=%d, want one", outbox)
			}
			for _, malformed := range []struct{ name, expression string }{
				{"empty", `'{}'::jsonb`},
				{"missing", `$4::jsonb - 'schemaVersion'`},
				{"null", `$4::jsonb || '{"schemaVersion":null}'::jsonb`},
				{"extra", `$4::jsonb || '{"unexpected":true}'::jsonb`},
			} {
				// Expressions are closed test constants; values stay bound parameters.
				query := `INSERT INTO audit_events (event_type, actor_user_id, subject_id, data, occurred_at) SELECT $1, $2, $3, ` + malformed.expression + `, clock_timestamp() WHERE $4::jsonb IS NOT NULL`
				_, err := harness.ApplicationPool().Exec(ctx, query, test.want, actor, enrolment, test.data)
				var constraint *pgconn.PgError
				if !errors.As(err, &constraint) || constraint.Code != "23514" || constraint.ConstraintName != "audit_events_check" {
					t.Fatalf("%s payload refusal=%v, want data CHECK failure", malformed.name, err)
				}
			}
			_, err = harness.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, actor_device_id, subject_id, data, occurred_at) VALUES ($1, $2, $3, $3, $4::jsonb, clock_timestamp())`, test.want, actor, enrolment, test.data)
			var actorConstraint *pgconn.PgError
			if !errors.As(err, &actorConstraint) || actorConstraint.Code != "23514" || actorConstraint.ConstraintName != "audit_events_actor_subject_check" {
				t.Fatalf("device actor refusal=%v, want actor CHECK failure", err)
			}
		})
	}

	requireEarlierAuditVocabulary(t)
	for _, invalid := range []struct {
		name string
		data string
	}{
		{name: "mdm.declaration.saved", data: `{}`},
		{name: "mdm.declaration.assigned", data: `{"schemaVersion":1,"declarationId":"33333333-3333-4333-8333-333333333333","extra":true}`},
		{name: "mdm.declarative.enablement-requested", data: `{"schemaVersion":1,"commandUuid":"55555555-5555-4555-8555-555555555555","declarationsToken":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","newlyEnabled":true,"irreversible":false}`},
	} {
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, subject_id, data, occurred_at) VALUES ($1, $2, $3, $4::jsonb, clock_timestamp())`, invalid.name, actor, enrolment, invalid.data); err == nil {
			t.Fatalf("database accepted invalid %s audit data", invalid.name)
		}
	}
	t.Run("new audit kinds reject malformed facts", func(t *testing.T) {
		// The lean declaration fixture predates these event kinds.
		source, err := dbschema.Source()
		if err != nil {
			t.Fatal(err)
		}
		pool := testdb.StartWithSchema(t, source).ApplicationPool()
		var currentActor string
		if err := pool.QueryRow(ctx, `WITH person AS (INSERT INTO users(state) VALUES ('active') RETURNING id)
			INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person RETURNING user_id`).Scan(&currentActor); err != nil {
			t.Fatal(err)
		}
		for _, event := range []struct {
			kind, data, extra, actorCheck, dataCheck string
			actorRequired                            bool
		}{
			{"mdm.enrolment-link.created", `{"schemaVersion":1}`, `{"schemaVersion":1,"extra":true}`, "audit_events_mdm_enrolment_link_check", "audit_events_mdm_enrolment_link_check", true},
			{"mdm.enrolment-link.used", `{"schemaVersion":1}`, `{"schemaVersion":1,"extra":true}`, "audit_events_mdm_enrolment_link_check", "audit_events_mdm_enrolment_link_check", false},
			{"mdm.enrolment-link.revoked", `{"schemaVersion":1}`, `{"schemaVersion":1,"extra":true}`, "audit_events_mdm_enrolment_link_check", "audit_events_mdm_enrolment_link_check", true},
			{"device-group.deleted", `{}`, `{"extra":true}`, "audit_events_library_check", "audit_events_library_check", true},
			{"mdm.declaration.archived", `{}`, `{"extra":true}`, "audit_events_library_check", "audit_events_library_check", true},
			{"mdm.profile.archived", `{}`, `{"extra":true}`, "audit_events_library_check", "audit_events_library_check", true},
		} {
			t.Run(event.kind, func(t *testing.T) {
				refuse := func(label string, actor, subject any, data, want string) {
					t.Helper()
					_, err := pool.Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, subject_id, data, occurred_at) VALUES ($1, $2, $3, $4::jsonb, clock_timestamp())`, event.kind, actor, subject, data)
					var failure *pgconn.PgError
					if !errors.As(err, &failure) || failure.Code != "23514" || failure.ConstraintName != want {
						t.Fatalf("%s refusal=%v, want %s", label, err, want)
					}
				}
				refuse("additional payload", currentActor, enrolment, event.extra, event.dataCheck)
				refuse("missing subject", currentActor, nil, event.data, event.actorCheck)
				if event.actorRequired {
					refuse("missing actor", nil, enrolment, event.data, event.actorCheck)
				}
			})
		}
	})
	type legacyAuditFixture struct {
		name, actor, subject, data string
	}
	nullableUUID := func(value string) any {
		if value == "" {
			return nil
		}
		return value
	}
	anomalyData := fmt.Sprintf(`{"schemaVersion":1,"anomalyClass":"session-challenge-unbound","ceremony":"device-session","expected":"challenge-bound-to-device-key","observed":"challenge-not-bound-to-device-key","disposition":"refused","deviceId":"%s","keyId":"%s","challengeId":"%s","operationId":null}`, enrolment, revision, command)
	inventoryData := fmt.Sprintf(`{"schemaVersion":1,"receiptId":"%s","collectedAt":"2026-09-14T12:00:00Z","acceptedAt":"2026-09-14T12:34:56Z","projectionOutcome":"baseline"}`, declaration)
	containmentData := fmt.Sprintf(`{"executionId":"%s","outcome":"executed-contained"}`, declaration)
	violationData := fmt.Sprintf(`{"executionId":"%s","outcome":"containment-breach"}`, declaration)
	retentionData := fmt.Sprintf(`{"schemaVersion":1,"runId":"%s","class":"audit-events","cutoffAt":"2026-09-14T11:00:00Z","affectedCount":0,"completedAt":"2026-09-14T12:34:56Z"}`, declaration)
	legacyFixtures := []legacyAuditFixture{
		{name: "credential.disabled", actor: actor, subject: revision},
		{name: "development.authentication.used", subject: enrolment, data: `{"outcome":"accepted"}`},
		{name: "device.authentication.anomaly", subject: enrolment, data: anomalyData},
		{name: "device.authority.revoked", actor: actor, subject: enrolment},
		{name: "device.enrollment.approved", actor: actor, subject: enrolment},
		{name: "device.enrollment.completed", subject: enrolment},
		{name: "device.enrollment.rejected", actor: actor, subject: enrolment},
		{name: "device.key.rotated", subject: enrolment},
		{name: "device.retirement.completed", actor: actor, data: `{"retiredCount":1}`},
		{name: "device.stopped-reporting", subject: enrolment},
		{name: "device.update-ring.assigned", actor: actor, subject: enrolment, data: `{"ring":"early"}`},
		{name: "diagnostics.levels.changed", actor: actor, data: `{"scope":"fleet","mutation":"set"}`},
		{name: "export.downloaded", actor: actor, subject: enrolment},
		{name: "export.materialized", actor: actor, subject: enrolment},
		{name: "foundation.started"},
		{name: "homebrew-inventory-observation-accepted", subject: enrolment, data: inventoryData},
		{name: "homebrew.containment-recorded", subject: enrolment, data: containmentData},
		{name: "homebrew.containment-violation", subject: enrolment, data: violationData},
		{name: "homebrew.mirror-assignment.published", actor: actor, subject: enrolment},
		{name: "invitation.accepted", subject: enrolment, data: fmt.Sprintf(`{"invitationId":"%s","role":"admin"}`, declaration)},
		{name: "invitation.created", actor: actor, subject: enrolment, data: `{"role":"admin"}`},
		{name: "mdm.bootstrap-token.missing", subject: enrolment, data: `{"missingSince":"2026-09-14T12:00:00Z"}`},
		{name: "mdm.enrolment.inactive", subject: enrolment, data: `{"inactivityStartedAt":"2026-09-14T12:00:00Z"}`},
		{name: "mdm.profile-removal.requested", actor: actor, subject: enrolment, data: fmt.Sprintf(`{"payloadIdentifier":"com.example.profile","commandUuid":"%s"}`, command)},
		{name: "mdm.push-certificate.expiring", data: `{"expiresAt":"2026-10-01T00:00:00Z","cause":"renewal-window"}`},
		{name: "mdm.push-certificate.rejected", data: `{"expiresAt":"2026-10-01T00:00:00Z","cause":"provider-rejected"}`},
		{name: "mdm.push.routing-failure", subject: enrolment, data: `{"topic":"com.example.mdm","tokenUpdateTally":1}`},
		{name: "mdm.push.token-dead", subject: enrolment},
		{name: "onboarding.dismissed", actor: actor, subject: actor},
		{name: "operation.cancelled", actor: actor, subject: enrolment},
		{name: "operation.created", actor: actor, subject: enrolment},
		{name: "operation.schedule.cancelled", actor: actor, subject: enrolment},
		{name: "operation.schedule.created", actor: actor, subject: enrolment},
		{name: "operation.schedule.expired", subject: enrolment, data: `{"reason":"window-expired"}`},
		{name: "operation.schedule.failed", subject: enrolment, data: `{"reason":"creator-authority-unavailable"}`},
		{name: "operation.schedule.materialized", subject: enrolment, data: fmt.Sprintf(`{"operationId":"%s"}`, declaration)},
		{name: "operation.target.dead-lettered", subject: enrolment, data: fmt.Sprintf(`{"operationId":"%s","deliveryAttemptId":"%s","terminalDisposition":"attempts-exhausted"}`, declaration, revision)},
		{name: "operation.target.terminal", subject: enrolment, data: fmt.Sprintf(`{"operationId":"%s","targetState":"failed","terminalDisposition":"policy-changed"}`, declaration)},
		{name: "policy.activated", actor: actor, subject: enrolment},
		{name: "recovery.address.changed", actor: actor, subject: actor},
		{name: "recovery.address.registered", actor: actor, subject: actor},
		{name: "recovery.request.unknown"},
		{name: "recovery.session.created", actor: actor, subject: revision},
		{name: "recovery.token.consumed", subject: actor},
		{name: "recovery.token.failed", subject: actor},
		{name: "recovery.token.issued", subject: actor},
		{name: "retention.maintenance.completed", data: retentionData},
		{name: "retention.policy.changed", actor: actor, data: `{"revision":1}`},
		{name: "sensitive.value.read", actor: actor, subject: enrolment},
		{name: "user.authenticated", actor: actor, subject: actor},
		{name: "user.bootstrapped", subject: enrolment},
		{name: "user.disabled", actor: actor, subject: enrolment},
		{name: "user.reinstated", actor: actor, subject: enrolment},
		{name: "user.removed", actor: actor, subject: enrolment},
		{name: "user.role.changed", actor: actor, subject: enrolment},
	}
	fixtureNames := make([]string, 0, len(legacyFixtures))
	for _, fixture := range legacyFixtures {
		fixtureNames = append(fixtureNames, fixture.name)
		data := fixture.data
		if data == "" {
			data = `{}`
		}
		if _, err := harness.ApplicationPool().Exec(ctx, `
			INSERT INTO audit_events (event_type, actor_user_id, subject_id, data, occurred_at)
			VALUES ($1, $2::uuid, $3::uuid, $4::jsonb, $5)`,
			fixture.name, nullableUUID(fixture.actor), nullableUUID(fixture.subject), data, occurredAt); err != nil {
			t.Fatalf("database rejected existing %s vocabulary: %v", fixture.name, err)
		}
		var accepted int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type = $1`, fixture.name).Scan(&accepted); err != nil {
			t.Fatalf("count accepted %s vocabulary: %v", fixture.name, err)
		}
		if accepted != 1 {
			t.Fatalf("accepted %s rows=%d, want one", fixture.name, accepted)
		}
	}
	sort.Strings(fixtureNames)
	// The SHA-256 of the names that existed before declarations, one per line, so
	// that no fixture can be dropped. That set is closed: new events do not join it.
	if digest := fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(fixtureNames, "\n")+"\n"))); digest != "0d250d3ef73f87a0d7913e39a3920d65b9e698def70a255e745fdd301db4a5d2" {
		t.Fatalf("legacy fixtures changed: count=%d digest=%s names=%v", len(fixtureNames), digest, fixtureNames)
	}
	if _, err := audit.NewMDMDeclarationSaved(actor, enrolment, declaration, revision, "not-a-token", occurredAt); err == nil {
		t.Fatal("constructor accepted malformed server token")
	}
	if _, err := audit.NewMDMDeclarationAssigned(actor, enrolment, declaration, time.Now()); err == nil {
		t.Fatal("constructor accepted non-UTC occurrence time")
	}
}
