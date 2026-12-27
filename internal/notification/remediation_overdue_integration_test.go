package notification

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestRemediationOverdueEmailNamesCountsDeadlinesAndTheReport(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	pool := harness.ApplicationPool()
	now := time.Now().UTC()
	owner, device, refresh, event := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',$2) RETURNING id)
			INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, []any{owner, now}},
		{`INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, created_at, enrollment_approving_owner_user_id, platform, homebrew_prefix) VALUES ($1, 'overdue-linux', 'test', 'active', $2, $3, 'linux', '/home/linuxbrew/.linuxbrew')`, []any{device, now, owner}},
		{`INSERT INTO advisory_refreshes (id, provider, provider_state, inventory_as_of, provider_as_of, completed_at) VALUES ($1, 'osv', 'available', $2, $2, $2)`, []any{refresh, now.Add(-time.Minute)}},
		{`INSERT INTO advisory_finding_transitions (refresh_id, device_id, kind, tap_key, token, advisory_id, transition_kind, installed_versions, occurred_at, severity) VALUES ($1, $2, 'formula', 'homebrew/core', 'curl', 'OSV-A', 'detected', '["8.0"]', $3, 'critical'), ($1, $2, 'formula', 'homebrew/core', 'jq', 'OSV-B', 'detected', '["1.6"]', $4, 'high')`, []any{refresh, device, now.Add(-20 * 24 * time.Hour), now.Add(-2 * 24 * time.Hour)}},
		{`INSERT INTO advisory_notification_events (id, refresh_id, event_type, provider, created_at) VALUES ($1, $2, 'vulnerability.remediation-overdue', NULL, $3)`, []any{event, refresh, now}},
	} {
		if _, err := pool.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatalf("seed %q: %v", statement.sql, err)
		}
	}
	dispatcher := &Dispatcher{pool: pool, publicOrigin: "https://control.example.test"}
	details, err := dispatcher.notificationSourceDetails(ctx, VulnerabilityRemediationOverdue, event)
	if err != nil {
		t.Fatalf("notificationSourceDetails: %v", err)
	}
	facts := map[string]string{}
	for _, fact := range details.Facts {
		facts[fact.Label] = fact.Value
	}
	if facts["Overdue findings"] != "1" || facts["Devices with overdue findings"] != "1" || facts["Critical deadline"] != "15 days, 1 overdue" || facts["High deadline"] != "30 days, 0 overdue" {
		t.Fatalf("facts = %#v", facts)
	}
	if details.Link != "https://control.example.test/activity/reports?type=patch-compliance" {
		t.Fatalf("link = %q", details.Link)
	}
	for _, fact := range details.Facts {
		if strings.Contains(fact.Value, "overdue-linux") || strings.Contains(fact.Value, device.String()) {
			t.Fatalf("the notification names a device: %#v", fact)
		}
	}
	if _, err := dispatcher.notificationSourceDetails(ctx, VulnerabilityCriticalFound, event); err == nil {
		t.Fatal("an overdue record was read as a critical-finding record")
	}
}

// A delivery can run after another refresh, a settings change or a revoked
// Mac; it still describes the breach that raised the event.
func TestRemediationOverdueEmailDescribesTheBreachAtTheEvent(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	pool := harness.ApplicationPool()
	raised := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Microsecond)
	later := raised.Add(time.Hour)
	day := 24 * time.Hour
	owner, session, resolvedMac, revokedMac, event := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	detectedRefresh, raisedRefresh, laterRefresh := uuid.New(), uuid.New(), uuid.New()
	exec := func(statement string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, statement, args...); err != nil {
			t.Fatalf("seed %q: %v", statement, err)
		}
	}
	exec(`WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',$2) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, owner, raised.Add(-60*day))
	for _, device := range []uuid.UUID{resolvedMac, revokedMac} {
		exec(`INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, created_at, enrollment_approving_owner_user_id, platform, homebrew_prefix) VALUES ($1, $2, 'test', 'active', $3, $4, 'macos', '/opt/homebrew')`, device, "mac-"+device.String(), raised.Add(-60*day), owner)
	}
	for id, at := range map[uuid.UUID]time.Time{detectedRefresh: raised.Add(-20 * day), raisedRefresh: raised, laterRefresh: later} {
		exec(`INSERT INTO advisory_refreshes (id, provider, provider_state, inventory_as_of, provider_as_of, completed_at) VALUES ($1, 'osv', 'available', $2, $2, $2)`, id, at)
	}
	exec(`INSERT INTO runtime_settings (key, value, revision, updated_by_user_id, updated_by_session_id, updated_at) VALUES ('vulnerabilities.remediationDays.critical', '10', 1, $1, $2, $3)`, owner, session, raised.Add(-30*day))
	for _, device := range []uuid.UUID{resolvedMac, revokedMac} {
		exec(`INSERT INTO advisory_finding_transitions (refresh_id, device_id, kind, tap_key, token, advisory_id, transition_kind, installed_versions, occurred_at, severity) VALUES ($1, $2, 'formula', 'homebrew/core', 'curl', 'OSV-A', 'detected', '["8.0"]', $3, 'critical')`, detectedRefresh, device, raised.Add(-20*day))
	}
	exec(`INSERT INTO advisory_notification_events (id, refresh_id, event_type, provider, created_at) VALUES ($1, $2, 'vulnerability.remediation-overdue', NULL, $3)`, event, raisedRefresh, raised)
	dispatcher := &Dispatcher{pool: pool, publicOrigin: "https://control.example.test"}
	read := func() map[string]string {
		t.Helper()
		details, err := dispatcher.notificationSourceDetails(ctx, VulnerabilityRemediationOverdue, event)
		if err != nil {
			t.Fatalf("notificationSourceDetails: %v", err)
		}
		facts := map[string]string{}
		for _, fact := range details.Facts {
			facts[fact.Label] = fact.Value
		}
		return facts
	}
	prompt := read()
	if prompt["Overdue findings"] != "2" || prompt["Devices with overdue findings"] != "2" || prompt["Critical deadline"] != "10 days, 2 overdue" {
		t.Fatalf("facts at the event = %#v", prompt)
	}
	// Before delivery: one finding is fixed, the other Mac is revoked, a new
	// finding is detected, and the Owner changes the critical deadline twice
	// and saves a high deadline for the first time.
	exec(`INSERT INTO advisory_finding_transitions (refresh_id, device_id, kind, tap_key, token, advisory_id, transition_kind, resolution_reason, installed_versions, occurred_at) VALUES ($1, $2, 'formula', 'homebrew/core', 'curl', 'OSV-A', 'resolved', 'no_longer_reported', '["8.1"]', $3)`, laterRefresh, resolvedMac, later)
	exec(`INSERT INTO advisory_finding_transitions (refresh_id, device_id, kind, tap_key, token, advisory_id, transition_kind, installed_versions, occurred_at, severity) VALUES ($1, $2, 'formula', 'homebrew/core', 'jq', 'OSV-B', 'detected', '["1.6"]', $3, 'high')`, laterRefresh, resolvedMac, later)
	exec(`UPDATE managed_endpoints SET status = 'revoked', revoked_at = $2 WHERE id = $1`, revokedMac, later)
	change := func(key string, before, after, revision int64, at time.Time) {
		t.Helper()
		exec(`INSERT INTO runtime_settings (key, value, revision, updated_by_user_id, updated_by_session_id, updated_at) VALUES ($1, to_jsonb($2::bigint), $3, $4, $5, $6) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, revision = EXCLUDED.revision, updated_at = EXCLUDED.updated_at`, key, after, revision, owner, session, at)
		exec(`INSERT INTO audit_events(event_type,actor_user_id,occurred_at,data) VALUES('settings.runtime.changed',$1,$2,jsonb_build_object('schemaVersion',1,'sessionId',$3::text,'key',$4::text,'before',$5::bigint,'after',$6::bigint,'revision',$7::bigint))`, owner, at, session, key, before, after, revision)
	}
	change("vulnerabilities.remediationDays.critical", 10, 45, 2, later)
	change("vulnerabilities.remediationDays.critical", 45, 60, 3, later.Add(time.Minute))
	change("vulnerabilities.remediationDays.high", 30, 1, 1, later)
	if delayed := read(); !reflect.DeepEqual(delayed, prompt) {
		t.Fatalf("a delayed delivery describes the current state: %#v, want %#v", delayed, prompt)
	}
	// When the transitions themselves are swept the counts are unknown; the
	// email never announces a breach of nothing. Close the revoked Mac's
	// finding before sweeping because open detections are now retained.
	exec(`INSERT INTO advisory_finding_transitions (refresh_id, device_id, kind, tap_key, token, advisory_id, transition_kind, resolution_reason, installed_versions, occurred_at) VALUES ($1, $2, 'formula', 'homebrew/core', 'curl', 'OSV-A', 'resolved', 'uninstalled', '["8.0"]', $3)`, laterRefresh, revokedMac, later)
	if _, err := pool.Exec(ctx, `SELECT sweep_advisory_finding_transitions($1, 1000)`, raised); err != nil {
		t.Fatal(err)
	}
	if swept := read(); swept["Overdue findings"] != "No longer retained" || swept["Devices with overdue findings"] != "No longer retained" || swept["Critical deadline"] != "10 days" {
		t.Fatalf("facts without retained evidence = %#v", swept)
	}
}
