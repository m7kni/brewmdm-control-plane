package advisory

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	migrations "github.com/m7kni/brewmdm-control-plane/db/migrations"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type notificationPublisherStub struct {
	events            []notification.EventType
	ids               []uuid.UUID
	failuresRemaining int
	onPublish         func(uuid.UUID) error
}

func (stub *notificationPublisherStub) Publish(_ context.Context, event notification.EventType, recordID string) error {
	return stub.publish(event, recordID)
}

func (stub *notificationPublisherStub) PublishInTx(_ context.Context, _ pgx.Tx, event notification.EventType, recordID string) error {
	return stub.publish(event, recordID)
}

func (stub *notificationPublisherStub) publish(event notification.EventType, recordID string) error {
	record, err := uuid.Parse(recordID)
	if err != nil {
		return err
	}
	if stub.onPublish != nil {
		if err := stub.onPublish(record); err != nil {
			return err
		}
	}
	if stub.failuresRemaining > 0 {
		stub.failuresRemaining--
		return errors.New("transient notification publisher failure")
	}
	stub.events = append(stub.events, event)
	stub.ids = append(stub.ids, record)
	return nil
}

type nonTransactionalNotificationPublisher struct{}

func (nonTransactionalNotificationPublisher) Publish(context.Context, notification.EventType, string) error {
	return nil
}

func TestCaskRefreshPersistsLoopbackNVDFindingAndQueuesCriticalNotification(t *testing.T) {
	t.Parallel()
	const syntheticAdvisory = "CVE-2099-0001"
	ctx := t.Context()
	harness := startAdvisoryReadSchema(t)
	pool := harness.ApplicationPool()
	owner := seedAdvisoryReadSession(ctx, t, harness)
	deviceID, observationID := seedAdvisoryReadObservation(ctx, t, harness, owner.UserID, "cask-refresh-fixture", "8.10.1")
	if _, err := pool.Exec(ctx, `DELETE FROM device_homebrew_inventory_current_packages WHERE device_id=$1`, deviceID); err != nil {
		t.Fatalf("clear the observation helper's formula: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO device_homebrew_inventory_current_packages (device_id,kind,tap_key,token,observation_id,first_observed_at,facts) VALUES
		($1,'cask','homebrew/cask','firefox',$2,clock_timestamp(),'{"installedVersion":"130.0"}'),
		($1,'cask','homebrew/cask','unmapped-fixture',$2,clock_timestamp(),'{"installedVersion":"130.0"}')`, deviceID, observationID); err != nil {
		t.Fatalf("seed cask inventory: %v", err)
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body string
		switch r.URL.Path {
		case "/rest/json/cves/2.0":
			if got := r.URL.Query().Get("cpeName"); got == "cpe:2.3:a:mozilla:firefox:130.0:*:*:*:*:*:*:*" {
				body = `{"resultsPerPage":1,"startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"` + syntheticAdvisory + `","metrics":{"cvssMetricV31":[{"cvssData":{"baseSeverity":"CRITICAL"}}]}}}]}`
			}
		case "/epss":
			body = `{"data":[]}`
		case "/kev":
			body = `{"vulnerabilities":[]}`
		}
		if r.Method != http.MethodGet || body == "" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(upstream.Close)
	runtime, err := NewRuntime(ctx, pool, config.AdvisoryConfig{
		OSVBaseURL:  upstream.URL + "/unexpected-osv",
		NVDBaseURL:  upstream.URL,
		EPSSBaseURL: upstream.URL + "/epss",
		KEVBaseURL:  upstream.URL + "/kev",
	})
	if err != nil {
		t.Fatal(err)
	}
	seedRealNotificationSubscriptions(ctx, t, harness, owner.UserID, notification.VulnerabilityCriticalFound)
	publisher, err := notification.NewService(pool, advisoryNotificationCipher{})
	if err != nil {
		t.Fatal(err)
	}
	if err := runtime.Service.AttachPublisher(publisher); err != nil {
		t.Fatal(err)
	}

	receipt, err := runtime.Service.Refresh(ctx)
	if err != nil || receipt.ProviderState != ProviderAvailable || receipt.FindingCount != 1 || receipt.UnmappedCount != 1 {
		t.Fatalf("Refresh() = %#v, %v; want one NVD finding and one unmapped cask", receipt, err)
	}

	reader := NewReadService(pool, 10, CatalogueCoverageFromCatalogue(runtime.Catalogue))
	overview, err := reader.Overview(ctx, owner)
	if err != nil || overview.Coverage.CaskAssessedInstallations != 2 || overview.Coverage.CaskMappedInstallations != 1 || overview.Coverage.CaskUnmappedInstallations != 1 || overview.States != (AssessmentStates{Unmapped: 1, Findings: 1}) {
		t.Fatalf("Overview() = %#v, %v; want the unmapped cask counted separately from zero findings", overview, err)
	}
	findings, err := reader.PackageFindings(ctx, owner)
	if err != nil || findings.Truncated || len(findings.Items) != 1 {
		t.Fatalf("PackageFindings() = %#v, %v", findings, err)
	}
	if got := findings.Items[0]; got.Kind != "cask" || got.Identity != "homebrew/cask/firefox" || got.AdvisoryID != syntheticAdvisory || got.Source != "nvd.nist.gov" || got.Severity != "CRITICAL" || got.MappingConfidence != ConfidenceCurated || got.FixedVersion != nil || got.AffectedDevices != 1 {
		t.Fatalf("cask finding = %#v", got)
	}
	changes, err := reader.FindingTransitions(ctx, owner, FindingTransitionQuery{State: transitionDetected})
	if err != nil || changes.Truncated || len(changes.Items) != 1 {
		t.Fatalf("FindingTransitions() = %#v, %v", changes, err)
	}
	if got := changes.Items[0]; got.Kind != "cask" || got.Identity != "homebrew/cask/firefox" || got.AdvisoryID != syntheticAdvisory || got.Transition != transitionDetected || len(got.InstalledVersions) != 1 || got.InstalledVersions[0] != "130.0" {
		t.Fatalf("cask detection = %#v", got)
	}
	assertProviderNotificationRows(ctx, t, harness, []providerNotificationRow{{eventType: notification.VulnerabilityCriticalFound}})
	var queued int
	err = pool.QueryRow(ctx, `SELECT count(*) FROM advisory_notification_events event
		JOIN notification_deliveries delivery ON delivery.event_record_id=event.id
		JOIN outbox_events outbox ON outbox.id=delivery.outbox_event_id
		WHERE event.refresh_id=$1 AND event.event_type=$2 AND outbox.topic='notification.delivery-requested'`, receipt.ID, notification.VulnerabilityCriticalFound).Scan(&queued)
	if err != nil || queued != 2 {
		t.Fatalf("critical notification delivery intents = %d, %v; want one per subscription", queued, err)
	}
}

func TestAttachPublisherRejectsNonTransactionalPublisher(t *testing.T) {
	service := &Service{}
	if err := service.AttachPublisher(nonTransactionalNotificationPublisher{}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("AttachPublisher(non-transactional) error = %v, want %v", err, ErrUnavailable)
	}
}

func TestPersistPublishesProviderFailureOncePerEpisode(t *testing.T) {
	t.Parallel()
	harness := startAdvisoryReadSchema(t)
	ctx := context.Background()
	owner := seedAdvisoryReadSession(ctx, t, harness)
	deviceID, observationID := seedAdvisoryReadObservation(ctx, t, harness, owner.UserID, "notification-failure-device", "8.10.1")
	pkg := notificationTestPackage(deviceID, observationID)
	publisher := &notificationPublisherStub{}
	service := &Service{pool: harness.ApplicationPool()}
	if err := service.AttachPublisher(publisher); err != nil {
		t.Fatal(err)
	}
	healthy := notificationProviderStates(ProviderAvailable, ProviderAvailable, ProviderAvailable, ProviderAvailable)
	osvFailed := notificationProviderStates(ProviderUnavailable, ProviderAvailable, ProviderAvailable, ProviderAvailable)

	if _, err := service.persist(ctx, []currentPackage{pkg}, pkg.acceptedAt, ProviderResult{Provider: "multi", State: ProviderAvailable, ProviderStates: healthy}); err != nil {
		t.Fatalf("persist healthy baseline: %v", err)
	}
	if _, err := service.persist(ctx, []currentPackage{pkg}, pkg.acceptedAt, ProviderResult{Provider: "multi", State: ProviderUnavailable, ProviderStates: osvFailed}); err != nil {
		t.Fatalf("persist first OSV failure: %v", err)
	}
	assertProviderNotificationRows(ctx, t, harness, []providerNotificationRow{{eventType: notification.AdvisoryProviderFailed, provider: "osv"}})
	if len(publisher.events) != 1 || publisher.events[0] != notification.AdvisoryProviderFailed {
		t.Fatalf("published events = %#v, want one named provider failure", publisher.events)
	}

	if _, err := service.persist(ctx, []currentPackage{pkg}, pkg.acceptedAt, ProviderResult{Provider: "multi", State: ProviderUnavailable, ProviderStates: osvFailed}); err != nil {
		t.Fatalf("persist repeated OSV failure: %v", err)
	}
	assertProviderNotificationRows(ctx, t, harness, []providerNotificationRow{{eventType: notification.AdvisoryProviderFailed, provider: "osv"}})
	if len(publisher.events) != 1 {
		t.Fatalf("repeated failure published events = %#v, want none", publisher.events)
	}

	if _, err := service.persist(ctx, []currentPackage{pkg}, pkg.acceptedAt, ProviderResult{Provider: "multi", State: ProviderAvailable, ProviderStates: healthy}); err != nil {
		t.Fatalf("persist healthy recovery: %v", err)
	}
	if _, err := service.persist(ctx, []currentPackage{pkg}, pkg.acceptedAt, ProviderResult{Provider: "multi", State: ProviderUnavailable, ProviderStates: osvFailed}); err != nil {
		t.Fatalf("persist OSV failure after recovery: %v", err)
	}
	assertProviderNotificationRows(ctx, t, harness, []providerNotificationRow{
		{eventType: notification.AdvisoryProviderFailed, provider: "osv"},
		{eventType: notification.AdvisoryProviderFailed, provider: "osv"},
	})
	if len(publisher.events) != 2 {
		t.Fatalf("failure after recovery published events = %#v, want a second failure", publisher.events)
	}
	for _, id := range publisher.ids {
		var found bool
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM advisory_notification_events WHERE id=$1)`, id).Scan(&found); err != nil {
			t.Fatalf("published notification record %s: %v", id, err)
		}
		if !found {
			t.Fatalf("publisher received unknown notification record %s", id)
		}
	}
}

func TestPersistKeepsCriticalNotificationAggregateAndSuppressesDisabled(t *testing.T) {
	t.Parallel()
	harness := startAdvisoryReadSchema(t)
	ctx := context.Background()
	owner := seedAdvisoryReadSession(ctx, t, harness)
	deviceID, observationID := seedAdvisoryReadObservation(ctx, t, harness, owner.UserID, "notification-critical-device", "8.10.1")
	pkg := notificationTestPackage(deviceID, observationID)
	publisher := &notificationPublisherStub{}
	service := &Service{pool: harness.ApplicationPool()}
	if err := service.AttachPublisher(publisher); err != nil {
		t.Fatal(err)
	}
	finding := Finding{AdvisoryID: "OSV-CRITICAL", Severity: "CRITICAL", AffectedRange: "[]", Source: "osv.dev", Identity: pkg.mapping.Identity, MappingConfidence: ConfidenceCurated}
	healthy := notificationProviderStates(ProviderAvailable, ProviderAvailable, ProviderAvailable, ProviderAvailable)
	if _, err := service.persist(ctx, []currentPackage{pkg}, pkg.acceptedAt, ProviderResult{Provider: "multi", State: ProviderAvailable, ProviderStates: healthy, Findings: []Finding{finding}}); err != nil {
		t.Fatalf("persist critical finding: %v", err)
	}
	assertProviderNotificationRows(ctx, t, harness, []providerNotificationRow{{eventType: notification.VulnerabilityCriticalFound}})
	if len(publisher.events) != 1 || publisher.events[0] != notification.VulnerabilityCriticalFound {
		t.Fatalf("critical published events = %#v, want one aggregate event", publisher.events)
	}

	disabled := notificationProviderStates(ProviderDisabled, ProviderDisabled, ProviderDisabled, ProviderDisabled)
	if _, err := service.persist(ctx, []currentPackage{pkg}, pkg.acceptedAt, ProviderResult{Provider: "multi", State: ProviderDisabled, ProviderStates: disabled}); err != nil {
		t.Fatalf("persist disabled provider result: %v", err)
	}
	assertProviderNotificationRows(ctx, t, harness, []providerNotificationRow{{eventType: notification.VulnerabilityCriticalFound}})
	if len(publisher.events) != 1 {
		t.Fatalf("disabled provider published events = %#v, want none", publisher.events)
	}
}

func TestPersistPublishesEachSimultaneousProviderFailure(t *testing.T) {
	t.Parallel()
	harness := startAdvisoryReadSchema(t)
	ctx := context.Background()
	owner := seedAdvisoryReadSession(ctx, t, harness)
	deviceID, observationID := seedAdvisoryReadObservation(ctx, t, harness, owner.UserID, "notification-simultaneous-device", "8.10.1")
	pkg := notificationTestPackage(deviceID, observationID)
	publisher := &notificationPublisherStub{}
	service := &Service{pool: harness.ApplicationPool()}
	if err := service.AttachPublisher(publisher); err != nil {
		t.Fatal(err)
	}
	healthy := notificationProviderStates(ProviderAvailable, ProviderAvailable, ProviderAvailable, ProviderAvailable)
	bothFailed := notificationProviderStates(ProviderUnavailable, ProviderUnavailable, ProviderAvailable, ProviderAvailable)
	if _, err := service.persist(ctx, []currentPackage{pkg}, pkg.acceptedAt, ProviderResult{Provider: "multi", State: ProviderAvailable, ProviderStates: healthy}); err != nil {
		t.Fatalf("persist healthy baseline: %v", err)
	}
	if _, err := service.persist(ctx, []currentPackage{pkg}, pkg.acceptedAt, ProviderResult{Provider: "multi", State: ProviderUnavailable, ProviderStates: bothFailed}); err != nil {
		t.Fatalf("persist simultaneous failures: %v", err)
	}
	assertProviderNotificationRows(ctx, t, harness, []providerNotificationRow{
		{eventType: notification.AdvisoryProviderFailed, provider: "osv"},
		{eventType: notification.AdvisoryProviderFailed, provider: "nvd"},
	})
	if len(publisher.events) != 2 {
		t.Fatalf("simultaneous failure published events = %#v, want two", publisher.events)
	}
}

func TestPersistDoesNotCommitSuppressionBeforePublisherFailure(t *testing.T) {
	t.Parallel()
	harness := startAdvisoryReadSchema(t)
	ctx := context.Background()
	owner := seedAdvisoryReadSession(ctx, t, harness)
	deviceID, observationID := seedAdvisoryReadObservation(ctx, t, harness, owner.UserID, "notification-publish-failure-device", "8.10.1")
	pkg := notificationTestPackage(deviceID, observationID)
	observedVisibility := make([]bool, 0, 2)
	publisher := &notificationPublisherStub{failuresRemaining: 1}
	publisher.onPublish = func(recordID uuid.UUID) error {
		var visible bool
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM advisory_notification_events WHERE id=$1)`, recordID).Scan(&visible); err != nil {
			return err
		}
		observedVisibility = append(observedVisibility, visible)
		return nil
	}
	service := &Service{pool: harness.ApplicationPool()}
	if err := service.AttachPublisher(publisher); err != nil {
		t.Fatal(err)
	}
	healthy := notificationProviderStates(ProviderAvailable, ProviderAvailable, ProviderAvailable, ProviderAvailable)
	osvFailed := notificationProviderStates(ProviderUnavailable, ProviderAvailable, ProviderAvailable, ProviderAvailable)
	if _, err := service.persist(ctx, []currentPackage{pkg}, pkg.acceptedAt, ProviderResult{Provider: "multi", State: ProviderAvailable, ProviderStates: healthy}); err != nil {
		t.Fatalf("persist healthy baseline: %v", err)
	}
	if _, err := service.persist(ctx, []currentPackage{pkg}, pkg.acceptedAt, ProviderResult{Provider: "multi", State: ProviderUnavailable, ProviderStates: osvFailed}); err == nil {
		t.Fatal("persist with transient publisher failure succeeded")
	}
	if len(observedVisibility) != 1 || observedVisibility[0] {
		t.Fatalf("publisher observed committed event before failure = %#v, want one uncommitted event", observedVisibility)
	}
	assertProviderNotificationRows(ctx, t, harness, nil)
	if _, err := service.persist(ctx, []currentPackage{pkg}, pkg.acceptedAt, ProviderResult{Provider: "multi", State: ProviderUnavailable, ProviderStates: osvFailed}); err != nil {
		t.Fatalf("retry after transient publisher failure: %v", err)
	}
	assertProviderNotificationRows(ctx, t, harness, []providerNotificationRow{{eventType: notification.AdvisoryProviderFailed, provider: "osv"}})
	if len(publisher.events) != 1 {
		t.Fatalf("retry published events = %#v, want one durable event", publisher.events)
	}
}

func TestPersistRealNotificationPublisherFailureRollsBackAllState(t *testing.T) {
	t.Parallel()
	harness := startAdvisoryReadSchema(t)
	ctx := context.Background()
	owner := seedAdvisoryReadSession(ctx, t, harness)
	deviceID, observationID := seedAdvisoryReadObservation(ctx, t, harness, owner.UserID, "notification-real-publish-failure-device", "8.10.1")
	pkg := notificationTestPackage(deviceID, observationID)
	seedRealNotificationSubscriptions(ctx, t, harness, owner.UserID, notification.AdvisoryProviderFailed)
	notificationService, err := notification.NewService(harness.ApplicationPool(), advisoryNotificationCipher{})
	if err != nil {
		t.Fatal(err)
	}
	publisher := &partialRealNotificationPublisher{service: notificationService, failOnCall: 2}
	service := &Service{pool: harness.ApplicationPool()}
	if err := service.AttachPublisher(publisher); err != nil {
		t.Fatal(err)
	}
	healthy := notificationProviderStates(ProviderAvailable, ProviderAvailable, ProviderAvailable, ProviderAvailable)
	bothFailed := notificationProviderStates(ProviderUnavailable, ProviderUnavailable, ProviderAvailable, ProviderAvailable)
	if _, err := service.persist(ctx, []currentPackage{pkg}, pkg.acceptedAt, ProviderResult{Provider: "multi", State: ProviderAvailable, ProviderStates: healthy}); err != nil {
		t.Fatalf("persist healthy baseline: %v", err)
	}
	if _, err := service.persist(ctx, []currentPackage{pkg}, pkg.acceptedAt, ProviderResult{Provider: "multi", State: ProviderUnavailable, ProviderStates: bothFailed}); err == nil {
		t.Fatal("persist with partial real notification publication failure succeeded")
	}
	var refreshes, events, unavailable, deliveries, drops, rateWindows, outboxIntents int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
		(SELECT count(*) FROM advisory_refreshes),
		(SELECT count(*) FROM advisory_notification_events),
		(SELECT count(*) FROM advisory_provider_health WHERE state='unavailable' OR consecutive_failures <> 0),
		(SELECT count(*) FROM notification_deliveries),
		(SELECT count(*) FROM notification_delivery_rate_drops),
		(SELECT count(*) FROM notification_delivery_rate_windows),
		(SELECT count(*) FROM outbox_events WHERE topic='notification.delivery-requested')`).Scan(&refreshes, &events, &unavailable, &deliveries, &drops, &rateWindows, &outboxIntents); err != nil {
		t.Fatal(err)
	}
	if refreshes != 1 || events != 0 || unavailable != 0 || deliveries != 0 || drops != 0 || rateWindows != 0 || outboxIntents != 0 {
		t.Fatalf("partial real publication left refreshes=%d events=%d unavailable=%d deliveries=%d drops=%d rate_windows=%d outbox=%d; want baseline refresh only", refreshes, events, unavailable, deliveries, drops, rateWindows, outboxIntents)
	}
}

func TestPersistPublishesStaleProviderOnceAndRearmsAfterHealthyRefresh(t *testing.T) {
	t.Parallel()
	harness := startAdvisoryReadSchema(t)
	ctx := context.Background()
	owner := seedAdvisoryReadSession(ctx, t, harness)
	deviceID, observationID := seedAdvisoryReadObservation(ctx, t, harness, owner.UserID, "notification-stale-device", "8.10.1")
	pkg := notificationTestPackage(deviceID, observationID)
	publisher := &notificationPublisherStub{}
	service := &Service{pool: harness.ApplicationPool()}
	if err := service.AttachPublisher(publisher); err != nil {
		t.Fatal(err)
	}
	healthy := notificationProviderStates(ProviderAvailable, ProviderAvailable, ProviderAvailable, ProviderAvailable)
	if _, err := service.persist(ctx, []currentPackage{pkg}, pkg.acceptedAt, ProviderResult{Provider: "multi", State: ProviderAvailable, ProviderStates: healthy}); err != nil {
		t.Fatalf("persist healthy baseline: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE advisory_provider_health SET last_success_at=clock_timestamp()-interval '37 hours' WHERE provider='nvd'`); err != nil {
		t.Fatal(err)
	}
	// OSV fails while NVD is not refreshed, so the two events must retain
	// separate provider attribution. ProviderStaleAfter is the 36-hour
	// freshness threshold used by the advisory health projection.
	osvFailedNVDUnrefreshed := ProviderResult{Provider: "multi", State: ProviderUnavailable, ProviderStates: map[string]ProviderState{
		"osv": ProviderUnavailable, "epss": ProviderAvailable, "kev": ProviderAvailable,
	}}
	if _, err := service.persist(ctx, []currentPackage{pkg}, pkg.acceptedAt, osvFailedNVDUnrefreshed); err != nil {
		t.Fatalf("persist failed and stale providers: %v", err)
	}
	assertProviderNotificationRows(ctx, t, harness, []providerNotificationRow{
		{eventType: notification.AdvisoryProviderFailed, provider: "osv"},
		{eventType: notification.AdvisoryProviderStale, provider: "nvd"},
	})
	if len(publisher.events) != 2 {
		t.Fatalf("failed and stale published events = %#v, want two", publisher.events)
	}

	if _, err := service.persist(ctx, []currentPackage{pkg}, pkg.acceptedAt, osvFailedNVDUnrefreshed); err != nil {
		t.Fatalf("persist repeated failed and stale providers: %v", err)
	}
	assertProviderNotificationRows(ctx, t, harness, []providerNotificationRow{
		{eventType: notification.AdvisoryProviderFailed, provider: "osv"},
		{eventType: notification.AdvisoryProviderStale, provider: "nvd"},
	})

	// Move the first stale record behind the upcoming healthy timestamp so
	// the second stale episode models elapsed time without sleeping.
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE advisory_notification_events SET created_at=clock_timestamp()-interval '38 hours' WHERE event_type=$1`, notification.AdvisoryProviderStale); err != nil {
		t.Fatal(err)
	}
	if _, err := service.persist(ctx, []currentPackage{pkg}, pkg.acceptedAt, ProviderResult{Provider: "multi", State: ProviderAvailable, ProviderStates: healthy}); err != nil {
		t.Fatalf("persist healthy recovery: %v", err)
	}
	if len(publisher.events) != 2 {
		t.Fatalf("healthy recovery published events = %#v, want none", publisher.events)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE advisory_provider_health SET last_success_at=clock_timestamp()-interval '37 hours' WHERE provider='nvd'`); err != nil {
		t.Fatal(err)
	}
	if _, err := service.persist(ctx, []currentPackage{pkg}, pkg.acceptedAt, ProviderResult{Provider: "multi", State: ProviderAvailable, ProviderStates: map[string]ProviderState{"osv": ProviderAvailable}}); err != nil {
		t.Fatalf("persist stale NVD after recovery: %v", err)
	}
	assertProviderNotificationRows(ctx, t, harness, []providerNotificationRow{
		{eventType: notification.AdvisoryProviderFailed, provider: "osv"},
		{eventType: notification.AdvisoryProviderStale, provider: "nvd"},
		{eventType: notification.AdvisoryProviderStale, provider: "nvd"},
	})
	if len(publisher.events) != 3 {
		t.Fatalf("stale provider after recovery published events = %#v, want one additional event", publisher.events)
	}
}

func TestAdvisoryNotificationOrderUsesExplicitKeysForEqualTimestamps(t *testing.T) {
	events := []advisoryNotificationEvent{
		{eventType: notification.AdvisoryProviderStale, provider: "nvd"},
		{eventType: notification.VulnerabilityCriticalFound},
		{eventType: notification.AdvisoryProviderFailed, provider: "nvd"},
		{eventType: notification.AdvisoryProviderStale, provider: "osv"},
		{eventType: notification.AdvisoryProviderFailed, provider: "osv"},
	}
	orderAdvisoryNotificationEvents(events)
	got := make([]providerNotificationRow, 0, len(events))
	for _, event := range events {
		got = append(got, providerNotificationRow{eventType: event.eventType, provider: event.provider})
	}
	want := []providerNotificationRow{
		{eventType: notification.AdvisoryProviderFailed, provider: "osv"},
		{eventType: notification.AdvisoryProviderFailed, provider: "nvd"},
		{eventType: notification.AdvisoryProviderStale, provider: "osv"},
		{eventType: notification.AdvisoryProviderStale, provider: "nvd"},
		{eventType: notification.VulnerabilityCriticalFound},
	}
	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("equal-timestamp notification order[%d] = %#v, want %#v", index, got[index], want[index])
		}
	}
}

func TestAdvisoryNotificationProviderConstraintKeepsCriticalAggregateNullable(t *testing.T) {
	t.Parallel()
	harness := startAdvisoryReadSchema(t)
	ctx := context.Background()
	refreshID := uuid.New()
	at := time.Now().UTC().Add(-time.Minute)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO advisory_refreshes(id,provider,provider_state,inventory_as_of,provider_as_of,completed_at) VALUES($1,'multi','available',$2,$2,$2)`, refreshID, at); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO advisory_notification_events(id,refresh_id,event_type,provider,created_at) VALUES($1,$2,'vulnerability.critical-found',NULL,$3)`, uuid.New(), refreshID, at); err != nil {
		t.Fatalf("critical aggregate with NULL provider: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO advisory_notification_events(id,refresh_id,event_type,provider,created_at) VALUES($1,$2,'advisory.provider-failed','osv',$3)`, uuid.New(), refreshID, at); err != nil {
		t.Fatalf("provider failure with named provider: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO advisory_notification_events(id,refresh_id,event_type,provider,created_at) VALUES($1,$2,'advisory.provider-stale','nvd',$3)`, uuid.New(), refreshID, at); err != nil {
		t.Fatalf("provider stale with named provider: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO advisory_notification_events(id,refresh_id,event_type,provider,created_at) VALUES($1,$2,'advisory.provider-failed',NULL,$3)`, uuid.New(), refreshID, at); err == nil {
		t.Fatal("provider failure accepted a NULL provider")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO advisory_notification_events(id,refresh_id,event_type,provider,created_at) VALUES($1,$2,'vulnerability.critical-found','osv',$3)`, uuid.New(), refreshID, at); err == nil {
		t.Fatal("critical aggregate accepted a provider")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO advisory_notification_events(id,refresh_id,event_type,provider,created_at) VALUES($1,$2,'vulnerability.critical-found',NULL,$3)`, uuid.New(), refreshID, at); err == nil {
		t.Fatal("critical aggregate accepted a second NULL provider event")
	}
}

func TestAdvisoryNotificationMigrationPreservesHistoricalUnattributedEvents(t *testing.T) {
	t.Parallel()
	harness := testdb.StartEmpty(t)
	ctx := context.Background()
	current, historical := historicalAdvisorySources(t)
	if err := appschema.Apply(ctx, harness.MigrationPool(), historical); err != nil {
		t.Fatalf("apply historical advisory schema: %v", err)
	}
	refreshID := uuid.New()
	at := time.Now().UTC().Add(-time.Minute)
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO advisory_refreshes(id,provider,provider_state,inventory_as_of,provider_as_of,completed_at) VALUES($1,'multi','unavailable',$2,$2,$2)`, refreshID, at); err != nil {
		t.Fatalf("seed historical advisory refresh: %v", err)
	}
	for _, eventType := range []notification.EventType{notification.AdvisoryProviderFailed, notification.AdvisoryProviderStale} {
		if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO advisory_notification_events(id,refresh_id,event_type,created_at) VALUES($1,$2,$3,$4)`, uuid.New(), refreshID, eventType, at); err != nil {
			t.Fatalf("seed historical %s event: %v", eventType, err)
		}
	}
	if err := appschema.Apply(ctx, harness.MigrationPool(), current); err != nil {
		t.Fatalf("apply provider attribution migration: %v", err)
	}
	var preserved int
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM advisory_notification_events WHERE refresh_id=$1 AND provider IS NULL`, refreshID).Scan(&preserved); err != nil {
		t.Fatalf("count preserved historical events: %v", err)
	}
	if preserved != 2 {
		t.Fatalf("preserved historical NULL-provider events = %d, want 2", preserved)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO advisory_notification_events(id,refresh_id,event_type,provider,created_at) VALUES($1,$2,'advisory.provider-failed',NULL,$3)`, uuid.New(), refreshID, at); err == nil {
		t.Fatal("new provider-failed event accepted a NULL provider after migration")
	}
}

type providerNotificationRow struct {
	eventType notification.EventType
	provider  string
}

func assertProviderNotificationRows(ctx context.Context, t *testing.T, harness *testdb.Harness, want []providerNotificationRow) {
	t.Helper()
	rows, err := harness.ApplicationPool().Query(ctx, `SELECT event_type,COALESCE(provider,'') FROM advisory_notification_events ORDER BY event_type,CASE provider WHEN 'osv' THEN 0 WHEN 'nvd' THEN 1 WHEN 'epss' THEN 2 WHEN 'kev' THEN 3 ELSE 4 END,created_at`)
	if err != nil {
		t.Fatalf("query provider notification rows: %v", err)
	}
	defer rows.Close()
	var got []providerNotificationRow
	for rows.Next() {
		var row providerNotificationRow
		if err := rows.Scan(&row.eventType, &row.provider); err != nil {
			t.Fatalf("scan provider notification row: %v", err)
		}
		got = append(got, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read provider notification rows: %v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("provider notification rows = %#v, want %#v", got, want)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("provider notification row[%d] = %#v, want %#v", index, got[index], want[index])
		}
	}
}

func notificationTestPackage(deviceID, observationID string) currentPackage {
	mapping := NewCuratedMapper().Map(HomebrewPackage{Kind: "formula", Tap: "homebrew/core", Token: "curl", Version: "8.10.1"})
	return currentPackage{deviceID: uuid.MustParse(deviceID), observationID: uuid.MustParse(observationID), kind: "formula", tap: "homebrew/core", token: "curl", version: "8.10.1", acceptedAt: time.Now().UTC().Add(-time.Minute), mapping: mapping}
}

func notificationProviderStates(osv, nvd, epss, kev ProviderState) map[string]ProviderState {
	return map[string]ProviderState{"osv": osv, "nvd": nvd, "epss": epss, "kev": kev}
}

type partialRealNotificationPublisher struct {
	service    *notification.Service
	calls      int
	failOnCall int
}

func (publisher *partialRealNotificationPublisher) Publish(ctx context.Context, event notification.EventType, recordID string) error {
	publisher.calls++
	if publisher.calls == publisher.failOnCall {
		return errors.New("transient real notification publication failure")
	}
	return publisher.service.Publish(ctx, event, recordID)
}

func (publisher *partialRealNotificationPublisher) PublishInTx(ctx context.Context, tx pgx.Tx, event notification.EventType, recordID string) error {
	publisher.calls++
	if publisher.calls == publisher.failOnCall {
		return errors.New("transient real notification publication failure")
	}
	return publisher.service.PublishInTx(ctx, tx, event, recordID)
}

type advisoryNotificationCipher struct{}

func (advisoryNotificationCipher) Seal(context.Context, string, []byte) (endpointsecret.SealedValue, error) {
	return endpointsecret.SealedValue{}, nil
}

func (advisoryNotificationCipher) Open(context.Context, string, endpointsecret.SealedValue) ([]byte, error) {
	return nil, nil
}

func seedRealNotificationSubscriptions(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID string, eventType notification.EventType) {
	t.Helper()
	pool := harness.ApplicationPool()
	if _, err := pool.Exec(ctx, `INSERT INTO notification_allowed_hosts(host,created_by_user_id,created_at) VALUES('hooks.example.test',$1,clock_timestamp())`, ownerID); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		sinkID := uuid.New()
		if _, err := pool.Exec(ctx, `INSERT INTO notification_sinks(id,kind,host,endpoint_url_revision_id,endpoint_url_dek_generation,endpoint_url_aad_version,endpoint_url_nonce,endpoint_url_ciphertext,endpoint_url_tag,signing_key_revision_id,signing_key_dek_generation,signing_key_aad_version,signing_key_nonce,signing_key_ciphertext,signing_key_tag,created_by_user_id,created_at) VALUES($1,'webhook','hooks.example.test',$2,1,1,decode('000000000000000000000000','hex'),decode('01','hex'),decode('00000000000000000000000000000000','hex'),$3,1,1,decode('000000000000000000000000','hex'),decode('02','hex'),decode('00000000000000000000000000000000','hex'),$4,clock_timestamp())`, sinkID, uuid.New(), uuid.New(), ownerID); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at) VALUES($1,$2,$3,$4,clock_timestamp())`, uuid.New(), sinkID, eventType, ownerID); err != nil {
			t.Fatal(err)
		}
	}
}

func historicalAdvisorySources(t *testing.T) (appschema.Source, appschema.Source) {
	t.Helper()
	current, err := dbschema.Source()
	if err != nil {
		t.Fatalf("load current schema source: %v", err)
	}
	if len(current.Steps) == 0 {
		t.Fatal("current schema has no migrations")
	}
	stepIndex := -1
	for index, candidate := range current.Steps {
		if candidate.ID == "011" {
			stepIndex = index
			break
		}
	}
	if stepIndex < 0 {
		t.Fatal("current schema has no advisory provider migration 011")
	}
	step := current.Steps[stepIndex]
	raw, err := fs.ReadFile(migrations.Files, path.Join("snapshots", step.FromDigest+".sql.gz"))
	if err != nil {
		t.Fatalf("read historical advisory snapshot: %v", err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("open historical advisory snapshot: %v", err)
	}
	sql, readErr := io.ReadAll(reader)
	closeErr := reader.Close()
	if readErr != nil || closeErr != nil {
		t.Fatalf("read historical advisory snapshot: read=%v close=%v", readErr, closeErr)
	}
	digest := sha256.Sum256(sql)
	if got := hex.EncodeToString(digest[:]); got != step.FromDigest {
		t.Fatalf("historical advisory snapshot digest=%s, want %s", got, step.FromDigest)
	}
	historical := appschema.Source{SQL: sql, Digest: digest, Steps: current.Steps[:stepIndex]}
	return current, historical
}
