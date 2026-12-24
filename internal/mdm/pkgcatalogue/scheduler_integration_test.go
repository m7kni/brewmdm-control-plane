package pkgcatalogue_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cataloguewake"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

// The maintenance tick queues the normal enterprise command with no user or
// agent identity. The fake Mac only reports inventory; no installer is run.
func TestStandingCatalogueSweepCommitsDeliveryAndResumesOnAnotherWorker(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	first, second := f.mac(t, 8191), f.mac(t, 8191)
	if bytes.Compare(first[:], second[:]) > 0 {
		first, second = second, first
	}
	group := f.group(t, second)
	assign(t, f, "enrolment", first, pkgcatalogue.PolicyFollowApproved, "")
	assign(t, f, "group", group, pkgcatalogue.PolicyFollowApproved, "")
	f.promote(t, f.first)
	for _, e := range []uuid.UUID{first, second} {
		if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
			t.Fatal(err)
		}
		f.answerStandingInventory(t, e, apps(tool(f.first.TargetVersion)))
	}
	candidate := f.admitApproved(t, func(p *flatpkgtest.Package) {
		p.Version, p.ShortVersion = "2.0", "2.0"
	})
	f.promote(t, candidate)

	newWorker := func(page int) *pkgcatalogue.AssignmentSweep {
		t.Helper()
		worker, err := pkgcatalogue.NewAssignmentSweep(f.service)
		if err != nil {
			t.Fatal(err)
		}
		worker.SetPageSizeForTest(page)
		return worker
	}
	tick := func(worker *pkgcatalogue.AssignmentSweep) {
		t.Helper()
		if err := worker.Tick(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	position := func() (round, last pgtype.UUID) {
		t.Helper()
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT round_id,last_enrolment_id FROM mdm_package_catalogue_sweep_checkpoint`).Scan(&round, &last); err != nil {
			t.Fatal(err)
		}
		return round, last
	}
	worker := newWorker(1)
	tick(worker) // Commit a finite fence without visiting a pair.
	round, last := position()
	if !round.Valid || last.Valid {
		t.Fatalf("new round: %v, last %v", round, last)
	}

	// Fail the attempt insert after the shared producer queues and audits it.
	f.exec(t, `ALTER TABLE mdm_package_catalogue_delivery_attempts ADD CONSTRAINT catalogue_fixture_refusal CHECK (false) NOT VALID`)
	var pgErr *pgconn.PgError
	if err := worker.Tick(f.ctx); !errors.As(err, &pgErr) || pgErr.ConstraintName != "catalogue_fixture_refusal" {
		t.Fatalf("attempt refusal = %v", err)
	}
	f.exec(t, `ALTER TABLE mdm_package_catalogue_delivery_attempts DROP CONSTRAINT catalogue_fixture_refusal`)
	if gotRound, gotLast := position(); gotRound != round || gotLast.Valid {
		t.Fatalf("failed admission advanced progress: %v, %v", gotRound, gotLast)
	}
	if f.deliveries(t, first) != 0 || f.count(t, `SELECT count(*) FROM mdm_commands WHERE request_type='InstallEnterpriseApplication'`) != 0 ||
		f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.application.delivery-requested'`) != 0 {
		t.Fatal("failed admission left a delivery, command or accepted audit")
	}

	tick(worker)
	if gotRound, gotLast := position(); gotRound != round || !gotLast.Valid || gotLast.Bytes != first {
		t.Fatalf("first committed target: %v, %v", gotRound, gotLast)
	}
	if f.deliveries(t, first) != 1 || f.deliveries(t, second) != 0 {
		t.Fatal("the first one-pair tick did not stop after its committed target")
	}

	// Lose the matching group before the next page. The stale bookmark is
	// not authority, even with an approved promotion and current inventory.
	f.moveGroup(t, group, 2, first)
	restarted := newWorker(1)
	tick(restarted)
	if gotRound, gotLast := position(); gotRound != round || !gotLast.Valid || gotLast.Bytes != second {
		t.Fatalf("worker did not resume at the second target: %v, %v", gotRound, gotLast)
	}
	if f.deliveries(t, first) != 1 || f.deliveries(t, second) != 0 {
		t.Fatal("restart replayed the first target or queued for a former member")
	}
	tick(newWorker(10)) // Finish the old round.
	f.moveGroup(t, group, 3, second)
	tick(newWorker(10)) // The next round sees current coverage; no replay of first.
	if f.deliveries(t, first) != 1 || f.deliveries(t, second) != 1 {
		t.Fatal("next round did not admit only the newly covered enrolment")
	}
	for _, e := range []uuid.UUID{first, second} {
		var revision, generation string
		var digest []byte
		var ownActor bool
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT a.revision_id::text,a.authentication_generation::text,d.package_sha256,
 a.queued_by_scheduler AND num_nonnulls(a.queued_by_user_id,a.queued_by_session_id,a.agent_use_id)=0
 AND num_nonnulls(d.requested_by_user_id,d.requested_by_session_id,d.requested_by_agent_use_id)=0
 AND audit.actor_user_id IS NULL AND audit.actor_device_id IS NULL
 FROM mdm_package_catalogue_delivery_attempts a
 JOIN mdm_enterprise_application_deliveries d ON d.id=a.delivery_id
 JOIN mdm_commands c ON c.command_uuid=d.command_uuid AND c.request_type='InstallEnterpriseApplication'
 JOIN mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=a.enrolment_id AND q.state='queued'
 JOIN audit_events audit ON audit.subject_id=a.enrolment_id AND audit.event_type='mdm.application.delivery-requested'
   AND audit.data->>'actorKind'='catalogue-scheduler' AND audit.data->>'deliveryId'=d.id::text AND audit.data->>'commandUuid'=c.command_uuid
 JOIN mdm_enrolments e ON e.id=a.enrolment_id
 JOIN mdm_devices dev ON dev.device_channel_id=e.device_channel_id AND dev.authentication_generation=a.authentication_generation
 WHERE a.enrolment_id=$1 AND a.attempt=1 AND a.reason='update'`, e).Scan(&revision, &generation, &digest, &ownActor); err != nil {
			t.Fatal(err)
		}
		if revision != candidate.ID || generation == "" || !bytes.Equal(digest, mustHex(t, candidate.PackageSHA256)) || !ownActor {
			t.Fatal("admission did not retain the exact revision, generation, bytes and scheduler actor")
		}
	}
	_, manifest := f.sent(t, second)
	pkg, body := f.fetched(t, manifest, candidate)
	if !bytes.Equal(body, f.readBack(t, f.item, candidate.ID)) {
		t.Fatal("the synthetic Mac was offered different bytes from its admitted revision")
	}
	f.moveGroup(t, group, 4, first)
	f.refuses(t, "lost standing coverage after send", manifest, pkg)
}

func TestStandingCatalogueSweepWaitsForCompleteInventoryAndLiveAssignment(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	e := f.mac(t, 8191)
	assignment := assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
	worker, err := pkgcatalogue.NewAssignmentSweep(f.service)
	if err != nil {
		t.Fatal(err)
	}
	tick := func() {
		t.Helper()
		if err := worker.Tick(f.ctx); err != nil {
			t.Fatal(err)
		}
		if f.deliveries(t, e) != 0 {
			t.Fatal("the sweep issued an install without a valid live decision")
		}
	}
	tick()
	tick() // Replays cannot enqueue a second inventory query while one is open.
	if got := f.count(t, `SELECT count(*) FROM mdm_commands WHERE request_type='InstalledApplicationList'`); got != 1 {
		t.Fatalf("missing evidence left %d inventory queries, want one", got)
	}
	f.answerStandingInventory(t, e, map[string]any{"InstalledApplicationList": []any{map[string]any{"ShortVersion": "1.0"}}})
	tick()
	if got := f.count(t, `SELECT count(*) FROM mdm_commands WHERE request_type='InstalledApplicationList'`); got != 1 {
		t.Fatalf("incomplete response left %d inventory queries, want cooldown", got)
	}
	if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
		t.Fatal(err)
	}
	f.answerStandingInventory(t, e, apps())
	limits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	f.ageStandingInventory(t, e, limits.InventoryFreshness+time.Minute)
	tick() // A complete but expired list still cannot admit delivery.

	// The unsigned storage seam can settle a complete list, but it cannot
	// refresh standing authority while the assignment is still live.
	unsigned, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList")
	if err != nil {
		t.Fatal(err)
	}
	f.answer(t, e, unsigned.CommandUUID, apps())
	if got := f.count(t, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 WHERE q.enrolment_id=$1 AND c.command_uuid=$2 AND q.state='acknowledged'`, e, unsigned.CommandUUID); got != 1 {
		t.Fatal("the unsigned fixture acknowledgement did not settle its inventory query")
	}
	if got := f.count(t, `SELECT count(*) FROM mdm_catalogue_inventory_receipts p
 JOIN mdm_enrolment_queue q ON q.id=p.queue_id JOIN mdm_commands c ON c.id=q.command_id
 WHERE q.enrolment_id=$1 AND c.command_uuid=$2`, e, unsigned.CommandUUID); got != 0 {
		t.Fatalf("unsigned acknowledgement created %d standing inventory receipts, want none", got)
	}
	tick()

	if _, err := f.service.WithdrawAssignment(f.ctx, f.owner, f.item, uuid.MustParse(assignment.ID)); err != nil {
		t.Fatal(err)
	}
	if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
		t.Fatal(err)
	}
	f.answerStandingInventory(t, e, apps())
	tick() // Complete absence is not authority without the assignment.
}

func TestStandingCatalogueRefreshWhileManualDeliveryIsQueued(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	// The manual path accepted a list without a standing receipt. Its queued
	// delivery must prevent a second install, not stop routine inventory.
	e, _ := f.queuedInstall(t)
	tick := func() {
		t.Helper()
		worker, err := pkgcatalogue.NewAssignmentSweep(f.service)
		if err != nil {
			t.Fatal(err)
		}
		if err := worker.Tick(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	const routine = `SELECT c.id FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 WHERE q.enrolment_id=$1 AND c.request_type='InstalledApplicationList' AND q.state='queued'`
	tick()
	if got := f.count(t, `SELECT count(*) FROM (`+routine+`) pending`, e); got != 0 {
		t.Fatalf("during inventory cooldown: %d pending lists, want none", got)
	}
	f.exec(t, `UPDATE mdm_enrolment_queue q SET created_at=q.created_at-interval '1 day',updated_at=q.updated_at-interval '1 day'
 FROM mdm_commands c WHERE q.command_id=c.id AND q.enrolment_id=$1 AND c.request_type='InstalledApplicationList'`, e)
	tick()
	tick() // A replacement worker must reuse the same open routine query.
	var routineID uuid.UUID
	if err := f.h.ApplicationPool().QueryRow(f.ctx, routine, e).Scan(&routineID); err != nil {
		t.Fatalf("no routine refresh while the install was queued: %v", err)
	}
	if got := f.count(t, `SELECT count(*) FROM (`+routine+`) pending`, e); got != 1 || f.deliveries(t, e) != 1 {
		t.Fatalf("restart left %d pending lists and %d deliveries, want one of each", got, f.deliveries(t, e))
	}
	install, _ := f.sent(t, e)
	f.answer(t, e, install, nil)
	if got := f.count(t, `SELECT count(*) FROM mdm_enterprise_application_deliveries d
 JOIN mdm_commands c ON c.id=d.verification_command_id AND c.request_type='InstalledApplicationList'
 WHERE d.enrolment_id=$1 AND d.command_uuid=$2 AND c.id<>$3`, e, install, routineID); got != 1 {
		t.Fatal("acknowledgement did not queue a separately correlated verification list")
	}
}

func assignTwoStandingTitles(t *testing.T, f deliveryFixture, e uuid.UUID) map[string]any {
	t.Helper()
	assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
	second := f
	input := toolItem
	input.DisplayName, input.InstallerIdentifier, input.TargetBundleIdentifier = "Example Helper", "com.example.helper.pkg", "com.example.helper"
	item, created, err := f.service.CreateItem(f.ctx, f.owner, input)
	if err != nil || !created {
		t.Fatalf("second item: created=%t, err=%v", created, err)
	}
	second.item = uuid.MustParse(item.ID)
	second.first = second.admitApproved(t, func(p *flatpkgtest.Package) {
		p.Identifier, p.BundleID = input.InstallerIdentifier, input.TargetBundleIdentifier
	})
	assign(t, second, "enrolment", e, pkgcatalogue.PolicyFixed, second.first.ID)

	return map[string]any{"Identifier": input.TargetBundleIdentifier, "ShortVersion": second.first.TargetVersion}
}

func TestStandingCatalogueSweepRefreshesOneCompleteListForTwoTitles(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	e := f.mac(t, 8191)
	secondApp := assignTwoStandingTitles(t, f, e)
	installed := apps(tool(f.first.TargetVersion), secondApp)
	if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
		t.Fatal(err)
	}
	replay := f.answerStandingInventory(t, e, installed)
	readReceipt := func() (queueID uuid.UUID, receivedAt time.Time, payload []byte) {
		t.Helper()
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT p.queue_id,p.received_at,p.raw_payload
 FROM mdm_catalogue_inventory_receipts p JOIN mdm_enrolment_queue q ON q.id=p.queue_id
 WHERE p.enrolment_id=$1 AND q.state='acknowledged'`, e).Scan(&queueID, &receivedAt, &payload); err != nil {
			t.Fatalf("read signed inventory receipt: %v", err)
		}
		return queueID, receivedAt, payload
	}
	queueID, receivedAt, payload := readReceipt()
	if len(payload) == 0 {
		t.Fatal("the first signed acknowledgement did not save a complete list")
	}
	// A different, unrelated app in the duplicate makes replacement visible
	// without changing either assigned title's reported version.
	duplicate := apps(tool(f.first.TargetVersion), secondApp, map[string]any{"Identifier": "com.example.extra", "ShortVersion": "1.0"})
	replay(duplicate)
	if id, at, raw := readReceipt(); id != queueID || !at.Equal(receivedAt) || !bytes.Equal(raw, payload) {
		t.Fatal("the duplicate signed acknowledgement replaced the first standing inventory receipt")
	}
	if got := f.count(t, `SELECT count(*) FROM mdm_catalogue_inventory_receipts WHERE enrolment_id=$1`, e); got != 1 {
		t.Fatalf("duplicate acknowledgement left %d standing inventory receipts, want one", got)
	}
	worker, err := pkgcatalogue.NewAssignmentSweep(f.service)
	if err != nil {
		t.Fatal(err)
	}
	check := func(wantQueries int) {
		t.Helper()
		if err := worker.Tick(f.ctx); err != nil {
			t.Fatal(err)
		}
		if got := f.count(t, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 WHERE q.enrolment_id=$1 AND c.request_type='InstalledApplicationList'`, e); got != wantQueries || f.deliveries(t, e) != 0 {
			t.Fatalf("inventory queries=%d, want %d; deliveries=%d, want 0", got, wantQueries, f.deliveries(t, e))
		}
	}
	check(1) // Both titles are current; do not start an extra query.

	limits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	age := limits.InventoryFreshness - limits.SweepInventoryRetry/2
	if age <= 0 {
		t.Fatal("fixture needs time inside the refresh margin")
	}
	f.ageStandingInventory(t, e, age)
	f.exec(t, `UPDATE mdm_enrolment_queue q SET created_at=p.received_at,updated_at=p.received_at
 FROM mdm_catalogue_inventory_receipts p WHERE p.queue_id=q.id AND p.enrolment_id=$1`, e)
	check(2) // Still fresh enough to decide both versions, but due a routine refresh.
	check(2) // Both titles share this open query, including across another round.
	f.answerStandingInventory(t, e, installed)
	check(2) // The new complete observation satisfies both without another query.
}

func TestStandingCatalogueSweepRefreshesAfterAuthenticationGenerationRollover(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	e := f.mac(t, 8191)
	secondApp := assignTwoStandingTitles(t, f, e)
	query, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList")
	if err != nil {
		t.Fatal(err)
	}
	f.answerStandingInventory(t, e, apps(tool(f.first.TargetVersion), secondApp))

	worker, err := pkgcatalogue.NewAssignmentSweep(f.service)
	if err != nil {
		t.Fatal(err)
	}
	check := func(stage string, wantLists, wantQueued int) {
		t.Helper()
		if err := worker.Tick(f.ctx); err != nil {
			t.Fatalf("%s: sweep: %v", stage, err)
		}
		var lists, queued, installs int
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT
 count(*) FILTER (WHERE c.request_type='InstalledApplicationList'),
 count(*) FILTER (WHERE c.request_type='InstalledApplicationList' AND q.state='queued'),
 count(*) FILTER (WHERE c.request_type='InstallEnterpriseApplication')
 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1`, e).Scan(&lists, &queued, &installs); err != nil {
			t.Fatal(err)
		}
		if lists != wantLists || queued != wantQueued || installs != 0 {
			t.Fatalf("%s: lists=%d, queued=%d, installs=%d; want %d, %d, 0", stage, lists, queued, installs, wantLists, wantQueued)
		}
	}
	check("current receipt", 1, 0)

	// Model a generation change with retained history on this same enrolment.
	// The original signed acknowledgement remains recent; do not age the queue.
	rotate := func() {
		t.Helper()
		f.exec(t, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid()
 WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, e)
	}
	rotate()
	if got := f.count(t, `SELECT count(*) FROM mdm_catalogue_inventory_receipts p
 JOIN mdm_enrolment_queue q ON q.id=p.queue_id AND q.state='acknowledged'
 JOIN mdm_commands c ON c.id=q.command_id
 JOIN mdm_enrolments e ON e.id=q.enrolment_id AND e.enabled AND NOT e.checked_out AND e.device_channel_id=p.device_channel_id
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
 WHERE e.id=$1 AND c.command_uuid=$2 AND p.raw_payload IS NOT NULL AND p.authentication_generation<>d.authentication_generation`, e, query.CommandUUID); got != 1 {
		t.Fatal("fixture did not retain the acknowledged complete list under the prior generation")
	}
	check("generation rollover", 2, 1)
	check("sweep replay", 2, 1)

	// Even after another rollover, a recent incomplete reply still cools
	// down the scheduler. The earlier complete list does not override it.
	f.answerStandingInventory(t, e, map[string]any{"InstalledApplicationList": []any{map[string]any{"ShortVersion": "1.0"}}})
	if got := f.count(t, `SELECT count(*) FROM mdm_catalogue_inventory_receipts p
 JOIN mdm_enrolment_queue q ON q.id=p.queue_id AND q.state='acknowledged'
 WHERE p.enrolment_id=$1 AND p.raw_payload IS NULL`, e); got != 1 {
		t.Fatalf("incomplete signed acknowledgement left %d incomplete receipts, want one", got)
	}
	rotate()
	check("prior-generation incomplete reply", 2, 0)
}

func TestStandingCatalogueCommittedChangesWakeWithoutAnIdentity(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	e := f.mac(t, 8191)
	lease, err := f.h.ApplicationPool().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	conn := lease.Hijack()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(f.ctx), time.Second)
		defer cancel()
		_ = conn.Close(ctx)
	})
	if err := cataloguewake.Listen(f.ctx, conn); err != nil {
		t.Fatal(err)
	}
	next := func(edge string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
		defer cancel()
		hint, err := conn.WaitForNotification(ctx)
		if err != nil || hint == nil || hint.Payload != "" {
			t.Fatalf("%s did not send an empty committed hint: %v", edge, err)
		}
		return hint.Channel
	}
	f.promote(t, f.first)
	channel := next("promotion")
	_ = assign(t, f, "enrolment", e, pkgcatalogue.PolicyFollowApproved, "")
	next("assignment")
	query, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList")
	if err != nil {
		t.Fatal(err)
	}
	f.answer(t, e, query.CommandUUID, apps())
	next("first inventory acknowledgement")

	// A later sentinel on the same session cannot overtake a real notification
	// from one of the replay transactions, so no wall-clock silence is needed.
	f.promote(t, f.first)
	_ = assign(t, f, "enrolment", e, pkgcatalogue.PolicyFollowApproved, "")
	f.answer(t, e, query.CommandUUID, apps())
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `SELECT pg_notify($1,'sentinel')`, channel); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
	defer cancel()
	if hint, err := conn.WaitForNotification(ctx); err != nil || hint == nil || hint.Payload != "sentinel" {
		t.Fatalf("replay emitted a hint ahead of sentinel: %+v, %v", hint, err)
	}
}
