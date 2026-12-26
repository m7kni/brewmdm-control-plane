package audit_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestPreauthorizedEnrollmentAuditAdmissionPreservesExistingVocabulary(t *testing.T) {
	t.Parallel()
	harness := startPreauthorizedAuditSchema(t)
	ctx := context.Background()
	actor, authorization, batch := "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333"
	declarationIDString, revisionIDString, commandIDString := "44444444-4444-4444-8444-444444444444", "55555555-5555-4555-8555-555555555555", "66666666-6666-4666-8666-666666666666"
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, actor); err != nil {
		t.Fatalf("seed actor: %v", err)
	}
	now := time.Date(2026, time.September, 14, 12, 34, 56, 0, time.UTC)
	tests := []struct {
		name, eventType, wantData string
		make                      func() (audit.Entry, error)
		actor, subject            string
	}{
		{name: "minted", eventType: "device.enrollment.preauthorization.minted", wantData: `{"schemaVersion":1,"batchId":"33333333-3333-4333-8333-333333333333"}`, make: func() (audit.Entry, error) {
			return audit.NewPreauthorizedEnrollmentMinted(actor, authorization, batch, now)
		}, actor: actor, subject: authorization},
		{name: "listed", eventType: "device.enrollment.preauthorization.listed", wantData: `{"schemaVersion":1,"resultCount":2}`, make: func() (audit.Entry, error) {
			return audit.NewPreauthorizedEnrollmentListed(actor, 2, now)
		}, actor: actor},
		{name: "revoked", eventType: "device.enrollment.preauthorization.revoked", wantData: `{"schemaVersion":1,"priorState":"active"}`, make: func() (audit.Entry, error) {
			return audit.NewPreauthorizedEnrollmentRevoked(actor, authorization, audit.PreauthorizedEnrollmentPriorStateActive, now)
		}, actor: actor, subject: authorization},
		{name: "mint refused", eventType: "device.enrollment.preauthorization.mint-refused", wantData: `{"schemaVersion":1,"reason":"expiry-refused"}`, make: func() (audit.Entry, error) {
			return audit.NewPreauthorizedEnrollmentMintRefused(actor, audit.PreauthorizedEnrollmentMintRefusalExpiryRefused, now)
		}, actor: actor},
		{name: "list refused", eventType: "device.enrollment.preauthorization.list-refused", wantData: `{"schemaVersion":1,"reason":"authority-refused"}`, make: func() (audit.Entry, error) {
			return audit.NewPreauthorizedEnrollmentListRefused(actor, audit.PreauthorizedEnrollmentListRefusalAuthorityRefused, now)
		}, actor: actor},
		{name: "revoke refused", eventType: "device.enrollment.preauthorization.revoke-refused", wantData: `{"schemaVersion":1,"reason":"terminal-state"}`, make: func() (audit.Entry, error) {
			return audit.NewPreauthorizedEnrollmentRevokeRefused(actor, authorization, audit.PreauthorizedEnrollmentRevokeRefusalTerminalState, now)
		}, actor: actor, subject: authorization},
	}
	appender := audit.NewPostgresAppender()
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			entry, err := testCase.make()
			if err != nil {
				t.Fatal(err)
			}
			if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
				return appender.Append(ctx, tx, entry)
			}); err != nil {
				t.Fatalf("append %s: %v", testCase.eventType, err)
			}
			var gotType, gotActor, gotSubject, gotData string
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT event_type, COALESCE(actor_user_id::text, ''), COALESCE(subject_id::text, ''), data::text FROM audit_events WHERE event_type = $1 ORDER BY occurred_at DESC LIMIT 1`, testCase.eventType).Scan(&gotType, &gotActor, &gotSubject, &gotData); err != nil {
				t.Fatalf("read %s: %v", testCase.eventType, err)
			}
			var got, want any
			if err := json.Unmarshal([]byte(gotData), &got); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(testCase.wantData), &want); err != nil {
				t.Fatal(err)
			}
			if gotType != testCase.eventType || gotActor != testCase.actor || gotSubject != testCase.subject || !reflect.DeepEqual(got, want) {
				t.Fatalf("event type=%q actor=%q subject=%q data=%s", gotType, gotActor, gotSubject, gotData)
			}
		})
	}

	var admitted int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type LIKE 'device.enrollment.preauthorization.%'`).Scan(&admitted); err != nil {
		t.Fatal(err)
	}
	if admitted != 6 {
		t.Fatalf("new event admission count = %d, want 6", admitted)
	}
	requireEarlierAuditVocabulary(t)
	legacyFixtures := preauthorizedLegacyAuditFixtures(actor, authorization, declarationIDString, revisionIDString, commandIDString)
	if len(legacyFixtures) != 59 {
		t.Fatalf("legacy audit fixture count=%d, want 59", len(legacyFixtures))
	}
	for _, fixture := range legacyFixtures {
		data := fixture.data
		if data == "" {
			data = `{}`
		}
		if _, err := harness.ApplicationPool().Exec(ctx, `
			INSERT INTO audit_events (event_type, actor_user_id, subject_id, data, occurred_at)
			VALUES ($1, $2::uuid, $3::uuid, $4::jsonb, $5)`, fixture.name, nullableString(fixture.actor), nullableString(fixture.subject), data, now); err != nil {
			t.Fatalf("database rejected existing %s vocabulary: %v", fixture.name, err)
		}
	}
	var total int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&total); err != nil {
		t.Fatal(err)
	}
	if total != 65 {
		t.Fatalf("total admitted vocabulary rows=%d, want 65", total)
	}

	for _, testCase := range tests {
		t.Run(testCase.name+" malformed data", func(t *testing.T) {
			for _, data := range []string{`{}`, `{"schemaVersion":2}`, `{"schemaVersion":1,"unexpected":true}`} {
				query := `INSERT INTO audit_events (event_type, actor_user_id, subject_id, data, occurred_at) VALUES ($1, $2, $3, $4::jsonb, clock_timestamp())`
				_, err := harness.ApplicationPool().Exec(ctx, query, testCase.eventType, nullableString(testCase.actor), nullableString(testCase.subject), data)
				var constraint *pgconn.PgError
				if !errors.As(err, &constraint) || constraint.Code != "23514" || constraint.ConstraintName != "audit_events_preauthorized_enrolment_check" {
					t.Fatalf("data=%s error=%v, want audit_events_preauthorized_enrolment_check", data, err)
				}
			}
		})
	}

	for _, testCase := range tests {
		t.Run(testCase.name+" actor subject", func(t *testing.T) {
			validSubject := nullableString(testCase.subject)
			variants := []struct {
				name          string
				actor, device any
				subject       any
			}{
				{name: "null actor", actor: nil, device: nil, subject: validSubject},
				{name: "device actor", actor: actor, device: authorization, subject: validSubject},
				{name: "wrong subject", actor: actor, device: nil, subject: func() any {
					if testCase.subject == "" {
						return authorization
					}
					return nil
				}()},
				{name: "zero actor", actor: "00000000-0000-0000-0000-000000000000", device: nil, subject: validSubject},
			}
			for _, variant := range variants {
				query := `INSERT INTO audit_events (event_type, actor_user_id, actor_device_id, subject_id, data, occurred_at) VALUES ($1, $2, $3, $4, $5::jsonb, clock_timestamp())`
				_, err := harness.ApplicationPool().Exec(ctx, query, testCase.eventType, variant.actor, variant.device, variant.subject, testCase.wantData)
				var constraint *pgconn.PgError
				if !errors.As(err, &constraint) || constraint.Code != "23514" {
					t.Fatalf("%s error=%v, want audit CHECK failure", variant.name, err)
				}
			}
		})
	}
}

// startPreauthorizedAuditSchema returns a harness holding db/schema.Source(),
// the current schema with its migration ledger, on its own clone of the
// binary's template.
func startPreauthorizedAuditSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatalf("load schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}

func nullableString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

type preauthorizedLegacyAuditFixture struct {
	name, actor, subject, data string
}

func preauthorizedLegacyAuditFixtures(actor, enrolment, declaration, revision, command string) []preauthorizedLegacyAuditFixture {
	const token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	anomalyData := fmt.Sprintf(`{"schemaVersion":1,"anomalyClass":"session-challenge-unbound","ceremony":"device-session","expected":"challenge-bound-to-device-key","observed":"challenge-not-bound-to-device-key","disposition":"refused","deviceId":"%s","keyId":"%s","challengeId":"%s","operationId":null}`, enrolment, revision, command)
	inventoryData := fmt.Sprintf(`{"schemaVersion":1,"receiptId":"%s","collectedAt":"2026-09-14T12:00:00Z","acceptedAt":"2026-09-14T12:34:56Z","projectionOutcome":"baseline"}`, declaration)
	containmentData := fmt.Sprintf(`{"executionId":"%s","outcome":"executed-contained"}`, declaration)
	violationData := fmt.Sprintf(`{"executionId":"%s","outcome":"containment-breach"}`, declaration)
	retentionData := fmt.Sprintf(`{"schemaVersion":1,"runId":"%s","class":"audit-events","cutoffAt":"2026-09-14T11:00:00Z","affectedCount":0,"completedAt":"2026-09-14T12:34:56Z"}`, declaration)
	return []preauthorizedLegacyAuditFixture{
		{name: "mdm.declaration.saved", actor: actor, subject: enrolment, data: fmt.Sprintf(`{"schemaVersion":1,"declarationId":"%s","revisionId":"%s","serverToken":"%s"}`, declaration, revision, token)},
		{name: "mdm.declaration.assigned", actor: actor, subject: enrolment, data: fmt.Sprintf(`{"schemaVersion":1,"declarationId":"%s"}`, declaration)},
		{name: "mdm.declaration.unassigned", actor: actor, subject: enrolment, data: fmt.Sprintf(`{"schemaVersion":1,"declarationId":"%s"}`, declaration)},
		{name: "mdm.declarative.enablement-requested", actor: actor, subject: enrolment, data: fmt.Sprintf(`{"schemaVersion":1,"commandUuid":"%s","declarationsToken":"%s","newlyEnabled":true,"irreversible":true}`, command, token)},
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
		{name: "sensitive.value.read", actor: actor, subject: enrolment, data: `{"schemaVersion":1,"valueClass":"endpoint-secret","access":"detail","stepUp":"session"}`},
		{name: "user.authenticated", actor: actor, subject: actor},
		{name: "user.bootstrapped", subject: enrolment},
		{name: "user.disabled", actor: actor, subject: enrolment},
		{name: "user.reinstated", actor: actor, subject: enrolment},
		{name: "user.removed", actor: actor, subject: enrolment},
		{name: "user.role.changed", actor: actor, subject: enrolment},
	}
}
