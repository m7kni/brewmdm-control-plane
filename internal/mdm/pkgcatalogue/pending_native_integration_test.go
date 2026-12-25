package pkgcatalogue_test

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemessage"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	wire "github.com/m7kni/brewmdm-protocol/go/companionnotices"
)

const pendingNativePath = "/agent/v1/notices/pending-native-updates"

func TestPendingNativeUpdatesMountedRead(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	e, other := f.mac(t, 8191), f.mac(t, 8191)
	_, mac := f.silentMac(t, e)
	_, otherMac := f.silentMac(t, other)
	_, _, err := f.service.SetAssignment(f.ctx, f.owner, f.item, pkgcatalogue.AssignmentInput{
		TargetKind: "enrolment", TargetID: e.String(), VersionPolicy: pkgcatalogue.PolicyFollowApproved,
		Mode: pkgcatalogue.ModeRequired, ReleaseDelayDays: 1, DeadlineDays: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.promote(t, f.first)
	f.exec(t, `UPDATE mdm_package_catalogue_promotions SET promoted_at=promoted_at-interval '2 days' WHERE item_id=$1`, f.item)
	pool := f.h.ApplicationPool()
	notices, err := devicemessage.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	const public = "https://notices-console.example.test"
	config := httpapi.RouterConfig{ReleaseVersion: "fixture", Ready: appReportingReady{},
		CompanionNotices: &httpapi.CompanionNoticeRoutesConfig{PublicOrigin: public, AgentOrigin: reportingOrigin,
			Sessions: auth.NewStore(pool), Sender: notices,
			Agent: httpapi.AgentNoticeRoutesConfig{Authority: httpapi.NewAgentSessionAuthorizer(pool), Service: notices, PendingNative: f.service},
		},
	}
	mounted := func(config httpapi.RouterConfig) http.Handler {
		t.Helper()
		base, err := httpapi.NewRouter(config)
		if err != nil {
			t.Fatal(err)
		}
		router, err := httpapi.ComposeDeviceHostGate(base, reportingOrigin, reportingOrigin)
		if err != nil {
			t.Fatal(err)
		}
		return router
	}
	router := mounted(config)
	request := func(device uuid.UUID, path string, status int) *httptest.ResponseRecorder {
		t.Helper()
		return sendAppReporting(t, router, device, path, nil, status)
	}
	var capturedPositive bool
	read := func(device uuid.UUID, state wire.PendingNativeUpdatesStateV1, count int) wire.PendingNativeUpdatesResponseV1 {
		t.Helper()
		res := request(device, pendingNativePath, http.StatusOK)
		packet, err := wire.DecodePendingNativeUpdatesResponseV1(res.Body.Bytes())
		if err != nil || packet.State != state || len(packet.Updates) != count || res.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("read pending native updates: got %s (%v), want %s with %d rows", res.Body, err, state, count)
		}
		if count > 0 && !capturedPositive && f.deliveries(t, e) != 0 {
			// The downstream fixture can consume the exact synthetic server bytes.
			t.Logf("pending native provision: %s", res.Body)
			capturedPositive = true
		}
		return packet
	}
	known, incomplete := wire.PendingNativeUpdatesStateV1Known, wire.PendingNativeUpdatesStateV1Incomplete

	inv := inventory.NewService(pool)
	observeOldVersion := func() {
		t.Helper()
		if _, err := inv.Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
			t.Fatal(err)
		}
		f.answerStandingInventory(t, e, apps(tool("1.0")))
	}
	observeOldVersion()
	reporter := f.appReportingRouter(t, reportingOrigin)
	scope := getAppScopes(t, reporter, mac, 1)[0]
	sampled := f.reportingSecond(t, scope.ScopeID)
	report := func(at uint64, state string) {
		t.Helper()
		sendAppReporting(t, reporter, mac, reportingPending, reportingClientReceipt(t, scope, at, state), http.StatusNoContent)
	}
	ageProcessReport := func() {
		t.Helper()
		f.exec(t, `UPDATE mdm_app_reporting SET issued_at=issued_at-interval '1 hour',sampled_at=sampled_at-interval '1 hour',observed_at=observed_at-interval '1 hour' WHERE scope_id=$1`, scope.ScopeID)
	}
	report(sampled-2, "running")
	read(mac, known, 0) // A reporting scope and inventory alone are not a timed update.
	f.reconcile(t)
	waiting := f.target(t, e)
	if waiting.DeadlineAt == nil || waiting.State != pkgcatalogue.StateWaitingAppClose || f.deliveries(t, e) != 0 {
		t.Fatalf("fixture lacks a persisted deadline with no queue: %+v", waiting)
	}
	if dated := getAppScopes(t, reporter, mac, 1)[0]; dated.ScopeID != scope.ScopeID || dated.Title != toolItem.DisplayName || dated.DeadlineAt != waiting.DeadlineAt.Unix() {
		t.Fatalf("fixture lacks the unchanged dated reporting scope: %+v", dated)
	}
	beforeQueue := pendingNativeFixtureState(t, f, e, mac)
	pending := read(mac, known, 1).Updates[0]
	if pending.Title != toolItem.DisplayName || pending.TargetVersion != f.first.TargetVersion ||
		pending.DeadlineAt != waiting.DeadlineAt.UTC().Format(time.RFC3339Nano) || pending.Process.RunningState == nil ||
		*pending.Process.RunningState != wire.PendingNativeUpdatesRunningStateV1Running {
		t.Fatalf("user cannot see the update that is waiting for the app to close: %+v", pending)
	}
	if after := pendingNativeFixtureState(t, f, e, mac); !bytes.Equal(beforeQueue, after) {
		t.Fatal("pre-queue notice changed the clock, observation or queue")
	}
	// A retained clock and scope cannot stand in for fresh installed inventory.
	f.ageStandingInventory(t, e, 7*24*time.Hour)
	read(mac, incomplete, 0)
	f.ageStandingInventory(t, e, -7*24*time.Hour)

	report(sampled-1, "not-running")
	if got := f.reconcile(t); got.Queued != 1 || len(got.Failures) != 0 {
		t.Fatalf("fixture failed to queue native update: %+v", got)
	}
	report(sampled, "running") // Reopened after queueing but before the first send.
	before := pendingNativeFixtureState(t, f, e, mac)
	request(uuid.Nil, pendingNativePath, http.StatusUnauthorized)
	request(mac, pendingNativePath+"?", http.StatusBadRequest)
	outside := httptest.NewRecorder()
	router.ServeHTTP(outside, httptest.NewRequest(http.MethodGet, public+pendingNativePath, nil))
	if outside.Code != http.StatusNotFound {
		t.Fatalf("wrong origin: %d", outside.Code)
	}
	read(otherMac, known, 0)
	row := read(mac, known, 1).Updates[0]
	if row.ItemID != f.item.String() || row.Title != toolItem.DisplayName || row.TargetVersion != f.first.TargetVersion ||
		row.DeadlineAt != waiting.DeadlineAt.UTC().Format(time.RFC3339Nano) || row.Process.Result != wire.PendingNativeUpdatesResultV1Observed ||
		row.Process.RunningState == nil || *row.Process.RunningState != wire.PendingNativeUpdatesRunningStateV1Running ||
		row.Process.ObservedAt == nil || *row.Process.ObservedAt != time.Unix(int64(sampled), 0).UTC().Format(time.RFC3339Nano) { // #nosec G115 -- reportingSecond reads the current database time.
		t.Fatalf("wrong current pending update: %+v", row)
	}
	read(mac, known, 1)
	if after := pendingNativeFixtureState(t, f, e, mac); !bytes.Equal(before, after) {
		t.Fatal("pending-native reads changed durable session, scope, clock, queue, receipt or delivery state")
	}
	withoutSource := *config.CompanionNotices
	withoutSource.Agent.PendingNative = nil
	config.CompanionNotices = &withoutSource
	unavailable := sendAppReporting(t, mounted(config), mac, pendingNativePath, nil, http.StatusServiceUnavailable)
	if _, err := wire.DecodePendingNativeUpdatesResponseV1(unavailable.Body.Bytes()); err == nil {
		t.Fatal("unavailable masqueraded as a successful packet")
	}
	t.Logf("pending native refusal: %s", unavailable.Body)

	ageProcessReport()
	stale := read(mac, known, 1).Updates[0].Process
	if stale.Result != wire.PendingNativeUpdatesResultV1Stale || stale.RunningState != nil || stale.ObservedAt == nil {
		t.Fatalf("aged matching observation was not stale: %+v", stale)
	}
	// An older citation is not renewed by a display read.
	f.ageStandingInventory(t, e, 7*24*time.Hour)
	read(mac, incomplete, 0)
	f.ageStandingInventory(t, e, -7*24*time.Hour)
	// A promotion leaves the clock and old queue intact, but the old
	// attempt cannot stand for the newly selected, still-delayed version.
	second := f.admitApproved(t, func(p *flatpkgtest.Package) { p.Version, p.ShortVersion = "2.0", "2.0" })
	f.promote(t, second)
	read(mac, known, 0)
	// Returning to the previously selected revision after the delay makes
	// the still-live update visible, but cannot revive the old process fact.
	f.promote(t, f.first)
	f.exec(t, `UPDATE mdm_package_catalogue_promotions SET promoted_at=promoted_at-interval '2 days' WHERE item_id=$1`, f.item)
	returned := read(mac, known, 1).Updates[0]
	if returned.DeadlineAt != row.DeadlineAt {
		t.Fatalf("promotion reset the deadline: %s", returned.DeadlineAt)
	}
	unknown := returned.Process
	if unknown.Result != wire.PendingNativeUpdatesResultV1Unknown || unknown.RunningState != nil || unknown.ObservedAt != nil {
		t.Fatalf("obsolete binding still exposed a process sample: %+v", unknown)
	}
	scope = getAppScopes(t, reporter, mac, 1)[0]
	report(f.reportingSecond(t, scope.ScopeID), "not-running")
	var generation uuid.UUID
	if err := pool.QueryRow(f.ctx, `SELECT authentication_generation FROM mdm_devices WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, e).Scan(&generation); err != nil {
		t.Fatal(err)
	}
	const changeGeneration = `UPDATE mdm_devices SET authentication_generation=$2 WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`
	f.exec(t, changeGeneration, e, uuid.New())
	read(mac, known, 0)
	f.exec(t, changeGeneration, e, generation)
	read(mac, known, 1)
	install, _ := f.sent(t, e)
	sent := f.target(t, e).LatestAttempt
	if sent == nil || sent.DispatchedAt == nil || sent.DispatchReason != pkgcatalogue.DispatchAppClosed {
		t.Fatalf("first send did not record its time and early dispatch reason: %+v", sent)
	}
	read(mac, known, 0) // Sending is distinct from acknowledgement or installation.
	f.answered(t, e, install, "NotNow")
	if n := f.count(t, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 WHERE q.enrolment_id=$1 AND c.command_uuid=$2 AND q.state='queued' AND q.sent_at IS NOT NULL`, e, install); n != 1 {
		t.Fatal("fixture did not return the previously sent command to the queue")
	}
	read(mac, known, 0) // Retrying the same issued command is not a first send.

	// Once the process report ages out, fresh inventory can pass the pre-queue
	// checks. The retry must still not appear as an update awaiting first send.
	ageProcessReport()
	observeOldVersion()
	held := f.target(t, e)
	if held.State != pkgcatalogue.StateWaitingProcessEvidence || held.Observation.ObservedAt == nil ||
		!held.Observation.ObservedAt.After(*sent.DispatchedAt) || held.LatestAttempt == nil || held.LatestAttempt.Delivery.ID != sent.Delivery.ID ||
		held.LatestAttempt.DispatchedAt == nil || !held.LatestAttempt.DispatchedAt.Equal(*sent.DispatchedAt) ||
		held.LatestAttempt.DispatchReason != sent.DispatchReason {
		t.Fatalf("fresh inventory did not leave the same attempt on hold with its historical send: %+v / %+v", held, held.LatestAttempt)
	}
	read(mac, known, 0)

	// End the deferred install without erasing its dispatch history. A newly
	// eligible release still waiting to queue should appear on the same clock.
	cancel := command.NewCancellation(pool, audit.NewPostgresAppender())
	if n, err := cancel.Cancel(f.ctx, f.owner, e, uuid.MustParse(install)); err != nil || n != 1 {
		t.Fatalf("cancel deferred install: count=%d err=%v", n, err)
	}
	f.promote(t, second)
	f.exec(t, `UPDATE mdm_package_catalogue_promotions SET promoted_at=promoted_at-interval '2 days' WHERE item_id=$1 AND revision_id=$2`,
		f.item, uuid.MustParse(second.ID))
	observeOldVersion()
	scope = getAppScopes(t, reporter, mac, 1)[0]
	report(f.reportingSecond(t, scope.ScopeID), "running")
	next := f.target(t, e)
	previous := next.LatestAttempt
	if next.State != pkgcatalogue.StateWaitingAppClose || next.Desired == nil || next.Desired.RevisionID != second.ID ||
		next.DeadlineAt == nil || !next.DeadlineAt.Equal(*waiting.DeadlineAt) || f.deliveries(t, e) != 1 ||
		previous == nil || previous.Delivery.ID != sent.Delivery.ID || previous.RevisionID != f.first.ID ||
		previous.Delivery.Queued.Command != "cancelled" || previous.DispatchedAt == nil || !previous.DispatchedAt.Equal(*sent.DispatchedAt) {
		t.Fatalf("new release should be held before queueing with the previous send retained: %+v / %+v", next, previous)
	}
	newPending := read(mac, known, 1).Updates[0]
	if newPending.ItemID != f.item.String() || newPending.TargetVersion != second.TargetVersion || newPending.DeadlineAt != row.DeadlineAt ||
		newPending.Process.RunningState == nil || *newPending.Process.RunningState != wire.PendingNativeUpdatesRunningStateV1Running {
		t.Fatalf("wrong pre-queue notice after a previous send: %+v", newPending)
	}

	f.exec(t, `UPDATE device_sessions SET idle_expires_at=clock_timestamp() WHERE device_id=$1`, mac)
	request(mac, pendingNativePath, http.StatusUnauthorized)
}

func pendingNativeFixtureState(t *testing.T, f deliveryFixture, enrolment, device uuid.UUID) []byte {
	t.Helper()
	var raw []byte
	err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(s) ORDER BY s.id) FROM device_sessions s WHERE s.device_id=$2),
 (SELECT jsonb_agg(to_jsonb(p) ORDER BY p.item_id) FROM mdm_app_reporting p WHERE p.enrolment_id=$1),
 (SELECT jsonb_agg(to_jsonb(d) ORDER BY d.item_id) FROM mdm_package_catalogue_update_deadlines d WHERE d.enrolment_id=$1),
 (SELECT jsonb_agg(to_jsonb(a) ORDER BY a.id) FROM mdm_package_catalogue_delivery_attempts a WHERE a.enrolment_id=$1),
 (SELECT jsonb_agg(to_jsonb(d) ORDER BY d.id) FROM mdm_enterprise_application_deliveries d WHERE d.enrolment_id=$1),
 (SELECT jsonb_agg(to_jsonb(q) ORDER BY q.id) FROM mdm_enrolment_queue q WHERE q.enrolment_id=$1),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.queue_id) FROM mdm_catalogue_inventory_receipts r WHERE r.enrolment_id=$1),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.message_id,r.local_uid) FROM device_message_receipts r WHERE r.device_id=$2),
 (SELECT jsonb_agg(to_jsonb(o) ORDER BY o.operation_id) FROM operation_targets o WHERE o.endpoint_id=$2)
 )`, enrolment, device).Scan(&raw)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestReadPendingNativeUpdatesRefusalsAreExpectedRollbacks(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	e := f.mac(t, 8191)
	token, _ := f.silentMac(t, e)
	var logs bytes.Buffer
	ctx := obs.WithLogger(f.ctx, slog.New(slog.NewJSONHandler(&logs, nil)))

	if _, _, err := f.service.ReadPendingNativeUpdates(ctx, make([]byte, 32)); !errors.Is(err, pkgcatalogue.ErrForbidden) {
		t.Fatalf("unknown session error = %v, want ErrForbidden", err)
	}
	bare, err := pkgcatalogue.NewService(f.h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := bare.ReadPendingNativeUpdates(ctx, token); !errors.Is(err, pkgcatalogue.ErrDeliveryUnavailable) {
		t.Fatalf("disabled delivery error = %v, want ErrDeliveryUnavailable", err)
	}
	if strings.Contains(logs.String(), string(obs.EventTransactionFailed)) || logs.Len() != 0 {
		t.Fatalf("expected rollback logged store failure: %s", logs.String())
	}
}
