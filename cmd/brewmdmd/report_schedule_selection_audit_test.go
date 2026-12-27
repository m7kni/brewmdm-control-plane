package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/report"
	reportlimits "github.com/m7kni/brewmdm-protocol/go/report"
)

func TestMountedReportScheduleSelectionAudit(t *testing.T) {
	ctx := t.Context()
	harness := startLedgerSchemaHarness(t)
	pool := harness.ApplicationPool()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	limits := report.Limits{
		MaximumWindowSeconds:          reportlimits.ReportV1MaximumWindowSeconds,
		DefaultWindowSeconds:          reportlimits.ReportV1DefaultWindowSeconds,
		MaximumRowsPerReport:          reportlimits.ReportV1MaximumRowsPerReport,
		MaximumExportBytes:            reportlimits.ReportV1MaximumExportBytes,
		ScheduleCadenceMinimumSeconds: reportlimits.ReportV1ScheduleCadenceMinimumSeconds,
		DefaultScheduleCadenceSeconds: reportlimits.ReportV1DefaultScheduleCadenceSeconds,
		MaximumRecipientsPerSchedule:  reportlimits.ReportV1MaximumRecipientsPerSchedule,
	}
	generator, err := report.NewPostgreSQLGenerator(pool, int(reportlimits.ReportV1MaximumRowsPerReport))
	must(err)
	schedules, err := report.NewScheduleService(pool, limits, reportEmailAvailability{enabled: true})
	must(err)
	idp := newFixtureIdentityProvider(t)
	process, err := startOIDCOnly(ctx, t, harness, oidcOnlyEnvironment(idp.server.URL), idp.server.Client(), func(routes *httpapi.RouterConfig, _ oidcOnlyDependencies) {
		sessions, err := httpapi.NewReportBrowserSessions(routes.BrowserSessions, pool)
		must(err)
		routes.Reports = &report.HTTPConfig{
			Sessions: sessions, Generator: generator, Limits: limits, GeneratedAt: databaseReportTime(pool),
			Schedules: schedules.WithChangeRecorder(reportScheduleAudit(audit.NewPostgresAppender())), ExpectedOrigin: firstOwnerOrigin,
		}
	})
	must(err)
	console := &firstOwnerConsole{t: t, idp: idp, handler: process.handler}

	// Preassign the Admin in the startup binding; the signed callback issues
	// the browser session and its paired cookies.
	const subject = "schedule-audit-fixture-admin"
	actor := uuid.New()
	_, err = pool.Exec(ctx, insertFixtureAssignment, actor, "admin")
	must(err)
	linked, err := pool.Exec(ctx, `INSERT INTO oidc_identities(connection_id,issuer,subject,user_id,state)
SELECT id,issuer,$1,$2,'active' FROM oidc_connections WHERE state='active' AND trust_digest IS NOT NULL`, subject, actor)
	must(err)
	if linked.RowsAffected() != 1 {
		t.Fatal("assign the fixture Admin in the startup binding")
	}
	signedIn := console.signIn(subject)

	// Use stored contacts eligible both before and after directory support. This
	// isolates the audit obligation from claim projection and mail delivery.
	ids := make([]string, 5)
	for i := range ids {
		ids[i] = uuid.NewString()
		_, err := pool.Exec(ctx, `
WITH person AS (
    INSERT INTO users(state) VALUES('active') RETURNING id
), account AS (
    INSERT INTO access_assignments(user_id,role,role_source,limited)
    SELECT id,'auditor','local',false FROM person RETURNING user_id AS id
), provider AS (
    INSERT INTO oidc_identities(connection_id,issuer,subject,user_id)
    SELECT c.id,c.issuer,'audit-fixture-' || a.id::text,a.id FROM oidc_connections c CROSS JOIN account a WHERE c.state='active'
    RETURNING id,user_id
)
INSERT INTO user_email_identities(id,user_id,blind_index_version,blind_index,nonce,ciphertext,tag,state,source,oidc_identity_id)
SELECT $1::uuid,user_id,1,sha256(($1::uuid)::text::bytea),$2,$3,$4,'verified','oidc',id FROM provider`,
			ids[i], make([]byte, 12), []byte("synthetic-ciphertext"), make([]byte, 16))
		must(err)
	}
	slices.Sort(ids)

	request := func(method, path, key string, body []byte, want int) []byte {
		t.Helper()
		r := httptest.NewRequestWithContext(ctx, method, firstOwnerOrigin+path, bytes.NewReader(body))
		r.AddCookie(signedIn.session)
		r.AddCookie(signedIn.csrf)
		r.Header.Set("X-CSRF-Token", signedIn.csrf.Value)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Mode", "cors")
		if method != http.MethodGet {
			r.Header.Set("Origin", firstOwnerOrigin)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Idempotency-Key", key)
		}
		w := console.record(r)
		if w.Code != want {
			t.Fatalf("%s schedule: status %d, want %d", method, w.Code, want)
		}
		return w.Body.Bytes()
	}

	const path = "/api/v1/report-schedules"
	input := report.ScheduleInput{
		Types: []report.Type{report.CompliancePosture}, WindowSeconds: limits.DefaultWindowSeconds,
		CadenceSeconds: limits.DefaultScheduleCadenceSeconds, RecipientEmailIdentityIDs: []string{ids[2], ids[1], ids[0]},
	}
	encode := func() []byte {
		t.Helper()
		body, err := json.Marshal(input)
		must(err)
		return body
	}
	var created report.ScheduleView
	must(json.Unmarshal(request(http.MethodPost, path, "report-audit-fixture-create", encode(), http.StatusOK), &created))
	if uuid.Validate(created.ID) != nil || created.UpdatedAt.IsZero() {
		t.Fatal("create did not return a schedule ID and version")
	}
	assertSelection := func(view report.ScheduleView, want []string) {
		t.Helper()
		var got []string
		for _, recipient := range view.Recipients {
			got = append(got, recipient.EmailIdentityID)
		}
		slices.Sort(got)
		if view.ID != created.ID || !slices.Equal(got, want) {
			t.Fatal("schedule does not contain the expected stored selection")
		}
	}
	type fact struct {
		action         string
		at             time.Time
		added, removed []any
	}
	assertAudit := func(want ...fact) map[string]string {
		t.Helper()
		rows, err := harness.MigrationPool().Query(ctx, `
SELECT id::text, actor_user_id::text, subject_id::text, occurred_at, data FROM audit_events
WHERE event_type='report.schedule.changed'`)
		must(err)
		defer rows.Close()
		seen := map[string]string{}
		for rows.Next() {
			var id string
			var user, subject *string
			var at time.Time
			var raw []byte
			must(rows.Scan(&id, &user, &subject, &at, &raw))
			var data map[string]any
			if json.Unmarshal(raw, &data) != nil {
				t.Fatal("schedule audit data is not a JSON object")
			}
			action, _ := data["action"].(string)
			i := slices.IndexFunc(want, func(f fact) bool { return action == f.action })
			if i < 0 || seen[action] != "" {
				t.Fatal("unexpected or duplicate schedule audit action")
			}
			if user == nil || *user != actor.String() || subject == nil || *subject != created.ID || !at.Equal(want[i].at) {
				t.Fatalf("%s audit actor, schedule or time differs from the committed edit", want[i].action)
			}
			expected := map[string]any{
				"action": want[i].action, "types": []any{"compliance-posture"},
				"addedRecipientIds": want[i].added, "removedRecipientIds": want[i].removed,
			}
			if !reflect.DeepEqual(data, expected) {
				t.Fatalf("%s audit must contain only the expected action, types and sorted recipient ID deltas", want[i].action)
			}
			seen[action] = id
		}
		must(rows.Err())
		if len(seen) != len(want) {
			t.Fatalf("schedule audit facts = %d, want %d", len(seen), len(want))
		}
		return seen
	}
	assertSelection(created, ids[:3])
	createFact := fact{"create", created.UpdatedAt, []any{ids[0], ids[1], ids[2]}, []any{}}
	creation := assertAudit(createFact)

	input.ExpectedUpdatedAt = created.UpdatedAt.UTC().Format(time.RFC3339Nano)
	input.RecipientEmailIdentityIDs = []string{ids[4], ids[2], ids[3]}
	updateBody := encode()
	const updateKey = "report-audit-fixture-update"
	updatePath := path + "/" + created.ID
	response := request(http.MethodPut, updatePath, updateKey, updateBody, http.StatusOK)
	var updated report.ScheduleView
	must(json.Unmarshal(response, &updated))
	if updated.UpdatedAt.IsZero() {
		t.Fatal("update did not return a schedule version")
	}
	assertSelection(updated, ids[2:])
	updateFact := fact{"update", updated.UpdatedAt, []any{ids[3], ids[4]}, []any{ids[0], ids[1]}}
	edits := assertAudit(createFact, updateFact)
	if edits["create"] != creation["create"] {
		t.Fatal("update replaced the original grant audit event")
	}

	if replay := request(http.MethodPut, updatePath, updateKey, updateBody, http.StatusOK); !bytes.Equal(replay, response) {
		t.Fatal("exact update replay changed the saved response")
	}
	if !reflect.DeepEqual(assertAudit(createFact, updateFact), edits) {
		t.Fatal("exact update replay changed the committed audit events")
	}

	// A missing contact fails validation during the edit. Neither the replaced
	// membership nor a new audit event may survive the rejected transaction.
	input.ExpectedUpdatedAt = updated.UpdatedAt.UTC().Format(time.RFC3339Nano)
	input.RecipientEmailIdentityIDs = []string{ids[0], uuid.NewString()}
	request(http.MethodPut, updatePath, "report-audit-fixture-rejected", encode(), http.StatusBadRequest)
	var listed report.ScheduleList
	must(json.Unmarshal(request(http.MethodGet, path, "", nil, http.StatusOK), &listed))
	if len(listed.Items) != 1 || !listed.Items[0].UpdatedAt.Equal(updated.UpdatedAt) {
		t.Fatal("rejected edit changed the saved schedule or version")
	}
	assertSelection(listed.Items[0], ids[2:])
	if !reflect.DeepEqual(assertAudit(createFact, updateFact), edits) {
		t.Fatal("rejected update changed the committed audit events")
	}
}
