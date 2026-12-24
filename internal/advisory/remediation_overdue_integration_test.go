package advisory

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func seedOpenDetection(ctx context.Context, t *testing.T, harness *testdb.Harness, deviceID, advisoryID, severity string, detectedAt time.Time) {
	t.Helper()
	refreshID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO advisory_refreshes (id, provider, provider_state, inventory_as_of, provider_as_of, completed_at) VALUES ($1, 'osv', 'available', $2, $2, $2)`, refreshID, detectedAt); err != nil {
		t.Fatalf("seed refresh: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO advisory_finding_transitions (refresh_id, device_id, kind, tap_key, token, advisory_id, transition_kind, installed_versions, occurred_at, severity) VALUES ($1, $2, 'formula', 'homebrew/core', 'curl', $3, 'detected', '["8.10.1"]', $4, $5)`, refreshID, deviceID, advisoryID, detectedAt, severity); err != nil {
		t.Fatalf("seed detection: %v", err)
	}
}

func countOverdueEvents(ctx context.Context, t *testing.T, harness *testdb.Harness) int {
	t.Helper()
	var count int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM advisory_notification_events WHERE event_type = 'vulnerability.remediation-overdue' AND provider IS NULL`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func publishedOverdue(publisher *notificationPublisherStub) int {
	count := 0
	for _, event := range publisher.events {
		if event == notification.VulnerabilityRemediationOverdue {
			count++
		}
	}
	return count
}

func TestPersistAnnouncesARemediationBreachOnceAndRecordsDetectionSeverity(t *testing.T) {
	t.Parallel()
	harness := startAdvisoryReadSchema(t)
	ctx := context.Background()
	owner := seedAdvisoryReadSession(ctx, t, harness)
	deviceID, observationID := seedAdvisoryReadObservation(ctx, t, harness, owner.UserID, "overdue-device", "8.10.1")
	pkg := notificationTestPackage(deviceID, observationID)
	publisher := &notificationPublisherStub{}
	service := &Service{pool: harness.ApplicationPool()}
	if err := service.AttachPublisher(publisher); err != nil {
		t.Fatal(err)
	}
	// Detected 20 days ago: past the shipped 15-day critical deadline.
	seedOpenDetection(ctx, t, harness, deviceID, "OSV-CRITICAL", "critical", time.Now().UTC().Add(-20*24*time.Hour))
	findings := []Finding{
		{AdvisoryID: "OSV-CRITICAL", Severity: "CRITICAL", AffectedRange: "[]", Source: "osv.dev", Identity: pkg.mapping.Identity, MappingConfidence: ConfidenceCurated},
		{AdvisoryID: "OSV-NEW", Severity: "MODERATE", AffectedRange: "[]", Source: "osv.dev", Identity: pkg.mapping.Identity, MappingConfidence: ConfidenceCurated},
	}
	healthy := ProviderResult{State: ProviderAvailable, Findings: findings}
	if _, err := service.persist(ctx, []currentPackage{pkg}, pkg.acceptedAt, healthy); err != nil {
		t.Fatalf("persist: %v", err)
	}
	if countOverdueEvents(ctx, t, harness) != 1 || publishedOverdue(publisher) != 1 {
		t.Fatalf("overdue events = %d published %#v, want one", countOverdueEvents(ctx, t, harness), publisher.events)
	}
	var severity string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT severity FROM advisory_finding_transitions WHERE advisory_id = 'OSV-NEW' AND transition_kind = 'detected'`).Scan(&severity); err != nil || severity != "medium" {
		t.Fatalf("new detection severity = %q, %v; want the graded medium", severity, err)
	}

	// The same breach on the next refresh is not announced again.
	if _, err := service.persist(ctx, []currentPackage{pkg}, pkg.acceptedAt, healthy); err != nil {
		t.Fatalf("persist again: %v", err)
	}
	if countOverdueEvents(ctx, t, harness) != 1 || publishedOverdue(publisher) != 1 {
		t.Fatalf("a repeated breach was announced again: %d", countOverdueEvents(ctx, t, harness))
	}
	// An unavailable provider judges nothing.
	seedOpenDetection(ctx, t, harness, deviceID, "OSV-LATER", "critical", time.Now().UTC().Add(-16*24*time.Hour))
	if _, err := service.persist(ctx, []currentPackage{pkg}, pkg.acceptedAt, ProviderResult{State: ProviderUnavailable}); err != nil {
		t.Fatalf("persist unavailable: %v", err)
	}
	if countOverdueEvents(ctx, t, harness) != 1 {
		t.Fatal("an unavailable refresh raised an overdue notification")
	}
	// A finding whose deadline passed before the last announcement was already
	// overdue at that announcement; it is not a new breach.
	withLater := ProviderResult{State: ProviderAvailable, Findings: append(findings, Finding{AdvisoryID: "OSV-LATER", Severity: "CRITICAL", AffectedRange: "[]", Source: "osv.dev", Identity: pkg.mapping.Identity, MappingConfidence: ConfidenceCurated})}
	if _, err := service.persist(ctx, []currentPackage{pkg}, pkg.acceptedAt, withLater); err != nil {
		t.Fatalf("persist new breach: %v", err)
	}
	if countOverdueEvents(ctx, t, harness) != 1 {
		t.Fatal("a breach older than the last announcement was announced as new")
	}
}

func TestOverdueNotificationFollowsTheOwnerDeadlineAndNewBreaches(t *testing.T) {
	t.Parallel()
	harness := startAdvisoryReadSchema(t)
	ctx := context.Background()
	owner := seedAdvisoryReadSession(ctx, t, harness)
	deviceID, observationID := seedAdvisoryReadObservation(ctx, t, harness, owner.UserID, "owner-deadline-device", "8.10.1")
	pkg := notificationTestPackage(deviceID, observationID)
	publisher := &notificationPublisherStub{}
	service := &Service{pool: harness.ApplicationPool()}
	if err := service.AttachPublisher(publisher); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	seedOpenDetection(ctx, t, harness, deviceID, "OSV-A", "critical", now.Add(-20*24*time.Hour))
	finding := func(id string) Finding {
		return Finding{AdvisoryID: id, Severity: "CRITICAL", AffectedRange: "[]", Source: "osv.dev", Identity: pkg.mapping.Identity, MappingConfidence: ConfidenceCurated}
	}
	// An Owner deadline of 30 days: the 20-day-old finding is not overdue.
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO runtime_settings (key, value, revision, updated_by_user_id, updated_by_session_id, updated_at) VALUES ('vulnerabilities.remediationDays.critical', '30', 1, $1, $2, clock_timestamp())`, owner.UserID, owner.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.persist(ctx, []currentPackage{pkg}, pkg.acceptedAt, ProviderResult{State: ProviderAvailable, Findings: []Finding{finding("OSV-A")}}); err != nil {
		t.Fatal(err)
	}
	if countOverdueEvents(ctx, t, harness) != 0 {
		t.Fatal("the Owner's longer deadline was ignored")
	}
	// Shortened to 10 days, the same finding has crossed its deadline.
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE runtime_settings SET value = '10', revision = 2 WHERE key = 'vulnerabilities.remediationDays.critical'`); err != nil {
		t.Fatal(err)
	}
	if _, err := service.persist(ctx, []currentPackage{pkg}, pkg.acceptedAt, ProviderResult{State: ProviderAvailable, Findings: []Finding{finding("OSV-A")}}); err != nil {
		t.Fatal(err)
	}
	if countOverdueEvents(ctx, t, harness) != 1 || publishedOverdue(publisher) != 1 {
		t.Fatalf("overdue events = %d, want one", countOverdueEvents(ctx, t, harness))
	}
}

func TestOverdueNotificationAnnouncesABreachAfterThePreviousAnnouncement(t *testing.T) {
	t.Parallel()
	harness := startAdvisoryReadSchema(t)
	ctx := context.Background()
	owner := seedAdvisoryReadSession(ctx, t, harness)
	deviceID, observationID := seedAdvisoryReadObservation(ctx, t, harness, owner.UserID, "later-breach-device", "8.10.1")
	pkg := notificationTestPackage(deviceID, observationID)
	service := &Service{pool: harness.ApplicationPool()}
	now := time.Now().UTC()
	previousRefresh := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO advisory_refreshes (id, provider, provider_state, inventory_as_of, provider_as_of, completed_at) VALUES ($1, 'osv', 'available', $2, $2, $2)`, previousRefresh, now.Add(-10*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO advisory_notification_events (id, refresh_id, event_type, provider, created_at) VALUES ($1, $2, 'vulnerability.remediation-overdue', NULL, $3)`, uuid.New(), previousRefresh, now.Add(-10*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	// Deadline 15 days after a detection 20 days ago: 5 days ago, after the
	// announcement 10 days ago.
	seedOpenDetection(ctx, t, harness, deviceID, "OSV-A", "critical", now.Add(-20*24*time.Hour))
	finding := Finding{AdvisoryID: "OSV-A", Severity: "CRITICAL", AffectedRange: "[]", Source: "osv.dev", Identity: pkg.mapping.Identity, MappingConfidence: ConfidenceCurated}
	if _, err := service.persist(ctx, []currentPackage{pkg}, pkg.acceptedAt, ProviderResult{State: ProviderAvailable, Findings: []Finding{finding}}); err != nil {
		t.Fatal(err)
	}
	if countOverdueEvents(ctx, t, harness) != 2 {
		t.Fatalf("overdue events = %d, want the earlier one and this breach", countOverdueEvents(ctx, t, harness))
	}
	var duplicate error
	_, duplicate = harness.ApplicationPool().Exec(ctx, `INSERT INTO advisory_notification_events (id, refresh_id, event_type, provider, created_at) VALUES ($1, $2, 'vulnerability.remediation-overdue', NULL, clock_timestamp())`, uuid.New(), previousRefresh)
	if duplicate == nil {
		t.Fatal("a refresh accepted a second overdue notification")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO advisory_notification_events (id, refresh_id, event_type, provider, created_at) VALUES ($1, $2, 'vulnerability.remediation-overdue', 'osv', clock_timestamp())`, uuid.New(), uuid.New()); err == nil {
		t.Fatal("an overdue notification accepted a provider")
	}
}

// overdueFixture drives real refreshes of several advisories over one Mac's
// curl, and Owner deadline changes with the audit fact each change records.
type overdueFixture struct {
	t         *testing.T
	ctx       context.Context
	harness   *testdb.Harness
	owner     string
	session   string
	deviceID  string
	pkg       currentPackage
	service   *Service
	publisher *notificationPublisherStub
	revisions map[string]int64
}

func newOverdueFixture(t *testing.T, name string) *overdueFixture {
	t.Helper()
	harness := startAdvisoryReadSchema(t)
	ctx := context.Background()
	owner := seedAdvisoryReadSession(ctx, t, harness)
	deviceID, observationID := seedAdvisoryReadObservation(ctx, t, harness, owner.UserID, name, "8.10.1")
	fixture := &overdueFixture{t: t, ctx: ctx, harness: harness, owner: owner.UserID, session: owner.ID, deviceID: deviceID,
		pkg: notificationTestPackage(deviceID, observationID), service: &Service{pool: harness.ApplicationPool()},
		publisher: &notificationPublisherStub{}, revisions: map[string]int64{}}
	if err := fixture.service.AttachPublisher(fixture.publisher); err != nil {
		t.Fatal(err)
	}
	return fixture
}

// refresh persists one available refresh reporting each advisory at its
// severity, and prunes as production does.
func (fixture *overdueFixture) refresh(severities map[string]string) RefreshReceipt {
	fixture.t.Helper()
	var findings []Finding
	for advisoryID, severity := range severities {
		findings = append(findings, Finding{AdvisoryID: advisoryID, Severity: severity, AffectedRange: "[]", Source: "osv.dev", Identity: fixture.pkg.mapping.Identity, MappingConfidence: ConfidenceCurated})
	}
	receipt, err := fixture.service.persistAndPrune(fixture.ctx, []currentPackage{fixture.pkg}, fixture.pkg.acceptedAt, ProviderResult{State: ProviderAvailable, Findings: findings})
	if err != nil {
		fixture.t.Fatalf("refresh: %v", err)
	}
	return receipt
}

func (fixture *overdueFixture) setDeadline(severity string, before, after int64) {
	fixture.t.Helper()
	key := "vulnerabilities.remediationDays." + severity
	fixture.revisions[key]++
	tx, err := fixture.harness.ApplicationPool().Begin(fixture.ctx)
	if err != nil {
		fixture.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(fixture.ctx) }()
	var at time.Time
	if err := tx.QueryRow(fixture.ctx, `SELECT clock_timestamp()`).Scan(&at); err != nil {
		fixture.t.Fatal(err)
	}
	if _, err := tx.Exec(fixture.ctx, `INSERT INTO runtime_settings (key, value, revision, updated_by_user_id, updated_by_session_id, updated_at) VALUES ($1, to_jsonb($2::bigint), $3, $4, $5, $6) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, revision = EXCLUDED.revision, updated_at = EXCLUDED.updated_at`, key, after, fixture.revisions[key], fixture.owner, fixture.session, at); err != nil {
		fixture.t.Fatal(err)
	}
	if _, err := tx.Exec(fixture.ctx, `INSERT INTO audit_events(event_type,actor_user_id,occurred_at,data) VALUES('settings.runtime.changed',$1,$2,jsonb_build_object('schemaVersion',1,'sessionId',$3::text,'key',$4::text,'before',$5::bigint,'after',$6::bigint,'revision',$7::bigint))`, fixture.owner, at, fixture.session, key, before, after, fixture.revisions[key]); err != nil {
		fixture.t.Fatal(err)
	}
	if err := tx.Commit(fixture.ctx); err != nil {
		fixture.t.Fatal(err)
	}
}

func (fixture *overdueFixture) wantAnnouncements(want int, when string) {
	fixture.t.Helper()
	if stored, published := countOverdueEvents(fixture.ctx, fixture.t, fixture.harness), publishedOverdue(fixture.publisher); stored != want || published != want {
		fixture.t.Fatalf("%s: %d overdue events, %d published; want %d", when, stored, published, want)
	}
}

// A finding that becomes overdue because the Owner shortened its deadline is a
// new breach, although the shorter deadline passed before the last
// announcement. What an announcement covered is never announced again.
func TestOverdueNotificationAnnouncesAFindingMadeOverdueByAShorterDeadline(t *testing.T) {
	t.Parallel()
	fixture := newOverdueFixture(t, "shortened-deadline-device")
	day := 24 * time.Hour
	now := time.Now().UTC()
	seedOpenDetection(fixture.ctx, t, fixture.harness, fixture.deviceID, "OSV-OLD", "critical", now.Add(-20*day))
	seedOpenDetection(fixture.ctx, t, fixture.harness, fixture.deviceID, "OSV-HIGH", "high", now.Add(-10*day))
	reported := map[string]string{"OSV-OLD": "CRITICAL", "OSV-HIGH": "HIGH"}
	fixture.refresh(reported)
	fixture.wantAnnouncements(1, "one finding past the shipped critical deadline")
	fixture.setDeadline("high", 30, 5)
	fixture.refresh(reported)
	fixture.wantAnnouncements(2, "the high deadline shortened past an open finding")
	fixture.refresh(reported)
	fixture.wantAnnouncements(2, "the same breaches on the next refresh")
	fixture.setDeadline("high", 5, 30)
	fixture.refresh(reported)
	fixture.wantAnnouncements(2, "the deadline lengthened again")
	fixture.setDeadline("high", 30, 5)
	fixture.refresh(reported)
	fixture.wantAnnouncements(2, "the deadline shortened to what the last announcement covered")
	// Another finding's breach is announced without repeating these.
	seedOpenDetection(fixture.ctx, t, fixture.harness, fixture.deviceID, "OSV-MEDIUM", "medium", now.Add(-40*day))
	reported["OSV-MEDIUM"] = "MODERATE"
	fixture.refresh(reported)
	fixture.wantAnnouncements(2, "a medium finding inside its 90-day deadline")
	fixture.setDeadline("medium", 90, 30)
	fixture.refresh(reported)
	fixture.wantAnnouncements(3, "the medium deadline shortened past an open finding")
	fixture.refresh(reported)
	fixture.wantAnnouncements(3, "the three breaches on the next refresh")
}

func TestOverdueNotificationAnnouncesAFindingMadeOverdueByASeverityUpgrade(t *testing.T) {
	t.Parallel()
	fixture := newOverdueFixture(t, "upgraded-severity-device")
	day := 24 * time.Hour
	now := time.Now().UTC()
	seedOpenDetection(fixture.ctx, t, fixture.harness, fixture.deviceID, "OSV-OLD", "critical", now.Add(-20*day))
	seedOpenDetection(fixture.ctx, t, fixture.harness, fixture.deviceID, "OSV-RAISED", "medium", now.Add(-20*day))
	moderate := map[string]string{"OSV-OLD": "CRITICAL", "OSV-RAISED": "MODERATE"}
	critical := map[string]string{"OSV-OLD": "CRITICAL", "OSV-RAISED": "CRITICAL"}
	fixture.refresh(moderate)
	fixture.wantAnnouncements(1, "one finding past the shipped critical deadline")
	fixture.refresh(critical)
	fixture.wantAnnouncements(2, "the provider raised a finding to critical past the critical deadline")
	fixture.refresh(critical)
	fixture.wantAnnouncements(2, "the same breaches on the next refresh")
	fixture.refresh(moderate)
	fixture.refresh(critical)
	fixture.wantAnnouncements(2, "the grade raised again to what the last announcement covered")
}
