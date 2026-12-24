package appsbooks

import (
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// Authenticate clears the device channel's queue, which drops the queued
// InstallApplication and nulls the install's queue reference. The install was
// sent once: it reads as a result no longer available and is not queued again.
func TestInstallIsNotSentAgainAfterReenrolmentClearsTheQueue(t *testing.T) {
	t.Parallel()
	f := newCatalogueStoreFixture(t)
	pool := f.h.ApplicationPool()
	adam, pricing, bundle := "123456", "STDQ", "app.example.fixture"
	device := f.seedInstallDevice(t, "fixture-serial-1")
	group := f.seedGroup(t, "requeue-group")
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, device)
	exec(`INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at) VALUES($1,$2,$3,$4,$5,$6,clock_timestamp())`, uuid.New(), f.uid, adam, pricing, group, f.session.UserID)
	f.syncInstalls(t)
	if err := recordBundle(f.ctx, pool, ContentMetadata{AdamID: adam, BundleID: bundle}); err != nil {
		t.Fatal(err)
	}
	f.prepare(t, Associate, "fixture-event-associate", []Assignment{{adam, pricing, "fixture-serial-1"}})
	secret := []byte("constructed-webhook-secret")
	if err := f.tx(func(tx pgx.Tx) error {
		return ApplyNotificationTx(f.ctx, tx, f.uid, secret, secret, fixture(t, "notification.json"))
	}); err != nil {
		t.Fatal(err)
	}
	target := installTarget{Adam: adam, Pricing: pricing, Serial: "fixture-serial-1", Bundle: bundle, Enrolment: device}
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT id FROM mdm_apps_books_installs WHERE enrolment_id=$1`, device).Scan(&target.ID); err != nil {
		t.Fatal(err)
	}
	if err := queueInstall(f.ctx, pool, f.uid, target); err != nil {
		t.Fatal(err)
	}
	if count, _ := f.queuedInstalls(t, device); count != 1 {
		t.Fatalf("queued installs before re-enrolment = %d, want 1", count)
	}

	var channel string
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, device).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	if err := f.tx(func(tx pgx.Tx) error {
		_, err := mdmdb.New(tx).ClearMDMQueueForAuthenticate(f.ctx, channel)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if states := f.installStates(t); states[device] != InstallResultUnavailable {
		t.Fatalf("an install whose queue entry re-enrolment cleared reads %v", states)
	}
	var candidates int
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT count(*) FROM (`+installCandidatesSQL+`) c`, f.uid, installRowsPerPass).Scan(&candidates); err != nil {
		t.Fatal(err)
	}
	if candidates != 0 {
		t.Fatalf("an install already sent is a candidate again: %d", candidates)
	}
	if err := queueInstall(f.ctx, pool, f.uid, target); err != nil {
		t.Fatal(err)
	}
	if count, _ := f.queuedInstalls(t, device); count != 0 {
		t.Fatalf("InstallApplication was queued again after re-enrolment: %d", count)
	}
}

// A wiped device that enrols again gets a new authentication generation and its
// old queue is cleared. InstallApplication is re-sent once for the new
// generation, never a second time within the same generation.
func TestInstallIsSentOncePerAuthenticationGenerationAfterReenrolment(t *testing.T) {
	t.Parallel()
	f := newCatalogueStoreFixture(t)
	pool := f.h.ApplicationPool()
	adam, pricing, bundle := "123456", "STDQ", "app.example.fixture"
	device := f.seedInstallDevice(t, "fixture-serial-1")
	group := f.seedGroup(t, "reenrol-generation-group")
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, device)
	exec(`INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at) VALUES($1,$2,$3,$4,$5,$6,clock_timestamp())`, uuid.New(), f.uid, adam, pricing, group, f.session.UserID)
	f.syncInstalls(t)
	if err := recordBundle(f.ctx, pool, ContentMetadata{AdamID: adam, BundleID: bundle}); err != nil {
		t.Fatal(err)
	}
	f.prepare(t, Associate, "fixture-event-associate", []Assignment{{adam, pricing, "fixture-serial-1"}})
	secret := []byte("constructed-webhook-secret")
	if err := f.tx(func(tx pgx.Tx) error {
		return ApplyNotificationTx(f.ctx, tx, f.uid, secret, secret, fixture(t, "notification.json"))
	}); err != nil {
		t.Fatal(err)
	}
	var channel string
	var gen1 uuid.UUID
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT e.device_channel_id,d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$1`, device).Scan(&channel, &gen1); err != nil {
		t.Fatal(err)
	}
	target := installTarget{Adam: adam, Pricing: pricing, Serial: "fixture-serial-1", Bundle: bundle, Enrolment: device}
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT id FROM mdm_apps_books_installs WHERE enrolment_id=$1`, device).Scan(&target.ID); err != nil {
		t.Fatal(err)
	}
	if err := queueInstall(f.ctx, pool, f.uid, target); err != nil {
		t.Fatal(err)
	}
	if count, _ := f.queuedInstalls(t, device); count != 1 {
		t.Fatalf("queued installs in first generation = %d, want 1", count)
	}

	// Authenticate rotates the device's authentication generation and clears the
	// channel queue when the device re-enrols.
	var gen2 uuid.UUID
	if err := f.tx(func(tx pgx.Tx) error {
		queries := mdmdb.New(tx)
		rotated, err := queries.RotateMDMAuthenticationGeneration(f.ctx, channel)
		if err != nil {
			return err
		}
		if !rotated.Valid {
			t.Fatal("rotated authentication generation is null")
		}
		gen2 = uuid.UUID(rotated.Bytes)
		_, err = queries.ClearMDMQueueForAuthenticate(f.ctx, channel)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if gen2 == gen1 {
		t.Fatal("re-enrolment did not rotate authentication generation")
	}

	if states := f.installStates(t); states[device] != InstallAwaitingDelivery {
		t.Fatalf("after re-enrolment into a new generation, install state reads %v, want %s", states, InstallAwaitingDelivery)
	}
	var candidates int
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT count(*) FROM (`+installCandidatesSQL+`) c`, f.uid, installRowsPerPass).Scan(&candidates); err != nil {
		t.Fatal(err)
	}
	if candidates != 1 {
		t.Fatalf("install candidates after re-enrolment = %d, want 1", candidates)
	}
	if err := queueInstall(f.ctx, pool, f.uid, target); err != nil {
		t.Fatal(err)
	}
	if count, _ := f.queuedInstalls(t, device); count != 1 {
		t.Fatalf("queued installs after re-enrolment = %d, want 1", count)
	}
	var recordedGen *uuid.UUID
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT queued_authentication_generation FROM mdm_apps_books_installs WHERE id=$1`, target.ID).Scan(&recordedGen); err != nil {
		t.Fatal(err)
	}
	if recordedGen == nil || *recordedGen != gen2 {
		t.Fatalf("queued_authentication_generation = %v, want %s", recordedGen, gen2)
	}

	// A repeat pass in the same generation does not queue a second install.
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT count(*) FROM (`+installCandidatesSQL+`) c`, f.uid, installRowsPerPass).Scan(&candidates); err != nil {
		t.Fatal(err)
	}
	if candidates != 0 {
		t.Fatalf("install candidates after re-send in same generation = %d, want 0", candidates)
	}
	if err := queueInstall(f.ctx, pool, f.uid, target); err != nil {
		t.Fatal(err)
	}
	if count, _ := f.queuedInstalls(t, device); count != 1 {
		t.Fatalf("queued installs after repeat pass in same generation = %d, want 1", count)
	}

	// Clearing the queue without a new authentication generation suppresses re-send.
	if err := f.tx(func(tx pgx.Tx) error {
		_, err := mdmdb.New(tx).ClearMDMQueueForAuthenticate(f.ctx, channel)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if states := f.installStates(t); states[device] != InstallResultUnavailable {
		t.Fatalf("after same-generation queue clear, install state reads %v, want %s", states, InstallResultUnavailable)
	}
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT count(*) FROM (`+installCandidatesSQL+`) c`, f.uid, installRowsPerPass).Scan(&candidates); err != nil {
		t.Fatal(err)
	}
	if candidates != 0 {
		t.Fatalf("install candidates after same-generation queue clear = %d, want 0", candidates)
	}
	if err := queueInstall(f.ctx, pool, f.uid, target); err != nil {
		t.Fatal(err)
	}
	if count, _ := f.queuedInstalls(t, device); count != 0 {
		t.Fatalf("InstallApplication was sent twice in the same generation: %d", count)
	}

	// A third authentication generation re-sends once more.
	var gen3 uuid.UUID
	if err := f.tx(func(tx pgx.Tx) error {
		rotated, err := mdmdb.New(tx).RotateMDMAuthenticationGeneration(f.ctx, channel)
		if err != nil {
			return err
		}
		gen3 = uuid.UUID(rotated.Bytes)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := queueInstall(f.ctx, pool, f.uid, target); err != nil {
		t.Fatal(err)
	}
	if count, _ := f.queuedInstalls(t, device); count != 1 {
		t.Fatalf("queued installs in third generation = %d, want 1", count)
	}
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT queued_authentication_generation FROM mdm_apps_books_installs WHERE id=$1`, target.ID).Scan(&recordedGen); err != nil {
		t.Fatal(err)
	}
	if recordedGen == nil || *recordedGen != gen3 {
		t.Fatalf("queued_authentication_generation in third generation = %v, want %s", recordedGen, gen3)
	}
}

// A device that took the command route in an earlier generation can move to the
// declaration route when it re-enrols with declarative management enabled: the
// prior command-route columns are cleared so the single-route table constraint
// holds.
func TestInstallReenrolmentCanMoveFromCommandToDeclarationRoute(t *testing.T) {
	t.Parallel()
	f := newCatalogueStoreFixture(t)
	pool := f.h.ApplicationPool()
	adam, pricing, bundle := "123456", "STDQ", "app.example.fixture"
	device := f.seedInstallDevice(t, "fixture-serial-1")
	group := f.seedGroup(t, "reenrol-ddm-group")
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, device)
	exec(`INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at) VALUES($1,$2,$3,$4,$5,$6,clock_timestamp())`, uuid.New(), f.uid, adam, pricing, group, f.session.UserID)
	f.syncInstalls(t)
	if err := recordBundle(f.ctx, pool, ContentMetadata{AdamID: adam, BundleID: bundle}); err != nil {
		t.Fatal(err)
	}
	f.prepare(t, Associate, "fixture-event-associate", []Assignment{{adam, pricing, "fixture-serial-1"}})
	secret := []byte("constructed-webhook-secret")
	if err := f.tx(func(tx pgx.Tx) error {
		return ApplyNotificationTx(f.ctx, tx, f.uid, secret, secret, fixture(t, "notification.json"))
	}); err != nil {
		t.Fatal(err)
	}
	var channel string
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, device).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	target := installTarget{Adam: adam, Pricing: pricing, Serial: "fixture-serial-1", Bundle: bundle, Enrolment: device}
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT id FROM mdm_apps_books_installs WHERE enrolment_id=$1`, device).Scan(&target.ID); err != nil {
		t.Fatal(err)
	}
	if err := queueInstall(f.ctx, pool, f.uid, target); err != nil {
		t.Fatal(err)
	}
	if count, _ := f.queuedInstalls(t, device); count != 1 {
		t.Fatalf("queued installs before re-enrolment = %d, want 1", count)
	}

	if err := f.tx(func(tx pgx.Tx) error {
		queries := mdmdb.New(tx)
		if _, err := queries.RotateMDMAuthenticationGeneration(f.ctx, channel); err != nil {
			return err
		}
		_, err := queries.ClearMDMQueueForAuthenticate(f.ctx, channel)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'fixture')`, device)
	exec(`UPDATE mdm_enrolments SET ddm_client_capabilities=$2 WHERE id=$1`, device, declarativeCapabilities)
	f.capabilityReport(t, device)

	if err := queueInstall(f.ctx, pool, f.uid, target); err != nil {
		t.Fatal(err)
	}
	if count, _ := f.queuedInstalls(t, device); count != 0 {
		t.Fatalf("declarative re-enrolment queued InstallApplication: %d", count)
	}
	if states := f.installStates(t); states[device] != InstallDeclarationAssigned {
		t.Fatalf("re-enrolled declarative install state = %v, want %s", states, InstallDeclarationAssigned)
	}
}
