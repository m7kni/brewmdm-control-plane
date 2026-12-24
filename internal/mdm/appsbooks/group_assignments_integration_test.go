package appsbooks

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// seedLedgerJob inserts one request as the ledger would hold it, directly, so
// every state a count reads is seeded rather than inferred.
func (f catalogueStoreFixture) seedLedgerJob(t *testing.T, operation, state string, createdAt time.Time, adam, pricing string, serials map[string]string) uuid.UUID {
	t.Helper()
	job := uuid.New()
	event := "event-" + job.String()
	var err error
	switch state {
	case "prepared":
		_, err = f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_apps_books_jobs(id,unit_id,operation,state,created_at) VALUES($1,$2,$3,'prepared',$4)`, job, f.uid, operation, createdAt)
	case "pending":
		_, err = f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_apps_books_jobs(id,unit_id,operation,state,created_at,event_id,accepted_at) VALUES($1,$2,$3,'pending',$4,$5,$4)`, job, f.uid, operation, createdAt, event)
	case "complete", "failed":
		_, err = f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_apps_books_jobs(id,unit_id,operation,state,created_at,event_id,accepted_at,completed_at) VALUES($1,$2,$3,$4,$5,$6,$5,$5)`, job, f.uid, operation, state, createdAt, event)
	case "abandoned":
		_, err = f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_apps_books_jobs(id,unit_id,operation,state,created_at,release_reason,completed_at) VALUES($1,$2,$3,'abandoned',$4,'not-sent',$4)`, job, f.uid, operation, createdAt)
	default:
		t.Fatalf("unknown job state %q", state)
	}
	if err != nil {
		t.Fatal(err)
	}
	for serial, targetState := range serials {
		if _, err = f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_apps_books_job_assignments(job_id,unit_id,adam_id,pricing_param,serial_number,state) VALUES($1,$2,$3,$4,$5,$6)`, job, f.uid, adam, pricing, serial, targetState); err != nil {
			t.Fatal(err)
		}
	}
	return job
}

func (f catalogueStoreFixture) seedLicence(t *testing.T, job uuid.UUID, adam, pricing, serial string, assigned, uncertain bool, at time.Time) {
	t.Helper()
	var err error
	if assigned {
		_, err = f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_apps_books_assignments(unit_id,adam_id,pricing_param,serial_number,assigned,uncertain,confirmed_by_job_id,confirmed_at) VALUES($1,$2,$3,$4,true,$5,$6,$7)`, f.uid, adam, pricing, serial, uncertain, job, at)
	} else {
		_, err = f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_apps_books_assignments(unit_id,adam_id,pricing_param,serial_number,assigned,uncertain,confirmed_by_job_id,confirmed_at,unassigned_at,grace_until) VALUES($1,$2,$3,$4,false,false,$5,$6,$6::timestamptz,$6::timestamptz+interval '30 days')`, f.uid, adam, pricing, serial, job, at)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// freshen gives the fixture's owner session the fresh proof that an assignment
// edit requires.
func (f catalogueStoreFixture) freshen(t *testing.T) {
	t.Helper()
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE sessions SET fresh_at=clock_timestamp() WHERE id=$1`, f.session.ID); err != nil {
		t.Fatal(err)
	}
}

func (f catalogueStoreFixture) seedGroup(t *testing.T, name string) uuid.UUID {
	t.Helper()
	id := uuid.New()
	digest := sha256.Sum256([]byte(name))
	err := pgx.BeginFunc(f.ctx, f.h.MigrationPool(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(f.ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,0,$3,clock_timestamp(),clock_timestamp())`, id, name, f.session.UserID); err != nil {
			return err
		}
		if _, err := tx.Exec(f.ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,$2,$4,$3,clock_timestamp())`, id, name, f.session.UserID, digest[:]); err != nil {
			return err
		}
		_, err := tx.Exec(f.ctx, `UPDATE device_groups SET current_revision=1 WHERE id=$1`, id)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func (f catalogueStoreFixture) assignment(t *testing.T, adam, pricing string) AssetAssignment {
	t.Helper()
	out, err := f.service.ReadAssignments(f.ctx, f.session)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range out.Items {
		if item.UnitID == f.unit.ID && item.AdamID == adam && item.PricingParam == pricing {
			return item
		}
	}
	return AssetAssignment{}
}

// Each serial below is seeded in exactly one of the states the counts read.
// The expected numbers are written out by hand, not derived from the query.
func TestAssignmentCountsComeFromSeededLedgerRows(t *testing.T) {
	t.Parallel()
	f := newCatalogueStoreFixture(t)
	base := time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)
	adam, pricing := "asset-one", "STDQ"

	older := f.seedLedgerJob(t, "ASSOCIATE", "complete", base, adam, pricing, map[string]string{"S-DEPLOYED": "succeeded", "S-RETRIED": "failed", "S-REMOVED": "succeeded", "S-RELEASED": "succeeded"})
	f.seedLicence(t, older, adam, pricing, "S-DEPLOYED", true, false, base)
	f.seedLicence(t, older, adam, pricing, "S-UNCERTAIN", true, true, base)
	f.seedLicence(t, older, adam, pricing, "S-REMOVED", false, false, base)
	f.seedLicence(t, older, adam, pricing, "S-DISASSOCIATING", true, false, base)

	// A newer request supersedes an older failure for the same serial.
	newer := f.seedLedgerJob(t, "ASSOCIATE", "complete", base.Add(time.Hour), adam, pricing, map[string]string{"S-RETRIED": "succeeded"})
	f.seedLicence(t, newer, adam, pricing, "S-RETRIED", true, false, base.Add(time.Hour))
	f.seedLedgerJob(t, "ASSOCIATE", "pending", base.Add(2*time.Hour), adam, pricing, map[string]string{"S-ACCEPTED": "pending", "S-RETRYING": "pending"})
	f.seedLedgerJob(t, "ASSOCIATE", "prepared", base.Add(3*time.Hour), adam, pricing, map[string]string{"S-PREPARED": "pending"})
	f.seedLedgerJob(t, "ASSOCIATE", "failed", base.Add(4*time.Hour), adam, pricing, map[string]string{"S-FAILED": "failed"})
	// A failure older than the live request is not the newest outcome.
	f.seedLedgerJob(t, "ASSOCIATE", "failed", base.Add(-time.Hour), adam, pricing, map[string]string{"S-RETRYING": "failed"})
	// An abandoned request never reached Apple and a disassociation is not a deployment.
	f.seedLedgerJob(t, "ASSOCIATE", "abandoned", base.Add(5*time.Hour), adam, pricing, map[string]string{"S-NEVER-SENT": "pending"})
	f.seedLedgerJob(t, "DISASSOCIATE", "pending", base.Add(6*time.Hour), adam, pricing, map[string]string{"S-DISASSOCIATING": "pending"})
	// Another asset in the same library keeps its own counts.
	other := f.seedLedgerJob(t, "ASSOCIATE", "complete", base, "asset-two", pricing, map[string]string{"S-OTHER": "succeeded"})
	f.seedLicence(t, other, "asset-two", pricing, "S-OTHER", true, false, base)

	got := f.assignment(t, adam, pricing).Counts
	// deployed: S-DEPLOYED, S-RETRIED, S-DISASSOCIATING (still licensed until Apple confirms)
	// pending: S-UNCERTAIN, S-ACCEPTED, S-RETRYING, S-PREPARED
	// failed: S-FAILED
	// uncounted: S-REMOVED, S-NEVER-SENT
	want := AssetCounts{Deployed: 3, Pending: 4, Failed: 1}
	if got != want {
		t.Fatalf("counts = %+v, want %+v", got, want)
	}
	if other := f.assignment(t, "asset-two", pricing).Counts; other != (AssetCounts{Deployed: 1}) {
		t.Fatalf("other asset counts = %+v", other)
	}
	if empty := f.assignment(t, "asset-three", pricing); empty.AdamID != "" {
		t.Fatalf("an asset with no ledger rows or groups is listed: %+v", empty)
	}
}

// A failed association that a later disassociation confirmed is settled: the
// serial is no longer failed. A disassociation that itself failed is the newest
// outcome, so it still reads as failed.
func TestConfirmedDisassociationSupersedesOlderFailedAssociation(t *testing.T) {
	t.Parallel()
	f := newCatalogueStoreFixture(t)
	base := time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)
	adam, pricing := "asset-disassociated", "STDQ"

	f.seedLedgerJob(t, "ASSOCIATE", "failed", base, adam, pricing, map[string]string{"S-CONFIRMED": "failed", "S-DISASSOC-FAILED": "failed", "S-STILL-FAILED": "failed"})
	f.seedLedgerJob(t, "DISASSOCIATE", "complete", base.Add(time.Hour), adam, pricing, map[string]string{"S-CONFIRMED": "succeeded"})
	f.seedLedgerJob(t, "DISASSOCIATE", "failed", base.Add(time.Hour), adam, pricing, map[string]string{"S-DISASSOC-FAILED": "failed"})

	got := f.assignment(t, adam, pricing).Counts
	// failed: S-DISASSOC-FAILED (newest request failed), S-STILL-FAILED
	want := AssetCounts{Failed: 2}
	if got != want {
		t.Fatalf("counts = %+v, want %+v", got, want)
	}
}

func TestAssignmentEditReplacesGroupsAndKeepsHistory(t *testing.T) {
	t.Parallel()
	f := newCatalogueStoreFixture(t)
	f.freshen(t)
	page := f.observe(t, false, time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC))
	if _, err := f.record(page); err != nil {
		t.Fatal(err)
	}
	first, second := f.seedGroup(t, "First group"), f.seedGroup(t, "Second group")
	unit := f.unit.ID
	groupsOf := func(adam, pricing string) []string {
		var ids []string
		for _, group := range f.assignment(t, adam, pricing).Groups {
			ids = append(ids, group.GroupID)
		}
		return ids
	}
	if err := f.service.ReplaceAssignment(f.ctx, f.session, unit, "opaque-id", "STDQ", []string{first.String(), second.String()}); err != nil {
		t.Fatal(err)
	}
	if got := groupsOf("opaque-id", "STDQ"); len(got) != 2 {
		t.Fatalf("groups after first edit = %v", got)
	}
	// Another price of the same asset is a different item.
	if got := groupsOf("opaque-id", "PLUS"); len(got) != 0 {
		t.Fatalf("PLUS groups = %v", got)
	}
	var firstAt time.Time
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT assigned_at FROM mdm_apps_books_group_assignments WHERE group_id=$1 AND removed_at IS NULL`, first).Scan(&firstAt); err != nil {
		t.Fatal(err)
	}
	if err := f.service.ReplaceAssignment(f.ctx, f.session, unit, "opaque-id", "STDQ", []string{first.String()}); err != nil {
		t.Fatal(err)
	}
	if got := groupsOf("opaque-id", "STDQ"); !reflect.DeepEqual(got, []string{first.String()}) {
		t.Fatalf("groups after removal = %v", got)
	}
	var keptAt time.Time
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT assigned_at FROM mdm_apps_books_group_assignments WHERE group_id=$1 AND removed_at IS NULL`, first).Scan(&keptAt); err != nil || !keptAt.Equal(firstAt) {
		t.Fatalf("a group that stays keeps its assignment time: %v %v %v", firstAt, keptAt, err)
	}
	var retired int
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_apps_books_group_assignments WHERE group_id=$1 AND removed_at IS NOT NULL`, second).Scan(&retired); err != nil || retired != 1 {
		t.Fatalf("the removed group is retired, not deleted: %d %v", retired, err)
	}
	if err := f.service.ReplaceAssignment(f.ctx, f.session, unit, "opaque-id", "STDQ", nil); err != nil {
		t.Fatal(err)
	}
	if got := groupsOf("opaque-id", "STDQ"); len(got) != 0 {
		t.Fatalf("groups after withdrawing = %v", got)
	}
}

func TestAssignmentEditRefusals(t *testing.T) {
	t.Parallel()
	f := newCatalogueStoreFixture(t)
	f.freshen(t)
	page := f.observe(t, false, time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC))
	if _, err := f.record(page); err != nil {
		t.Fatal(err)
	}
	group := f.seedGroup(t, "Group").String()
	unit := f.unit.ID
	cases := []struct {
		name string
		call func() error
		want error
	}{
		{"unknown asset", func() error {
			return f.service.ReplaceAssignment(f.ctx, f.session, unit, "not-listed", "STDQ", []string{group})
		}, ErrAssignmentNotFound},
		{"unknown group", func() error {
			return f.service.ReplaceAssignment(f.ctx, f.session, unit, "opaque-id", "STDQ", []string{uuid.NewString()})
		}, ErrAssignmentNotFound},
		{"unknown library", func() error {
			return f.service.ReplaceAssignment(f.ctx, f.session, uuid.NewString(), "opaque-id", "STDQ", []string{group})
		}, ErrAssignmentNotFound},
		{"duplicate group", func() error {
			return f.service.ReplaceAssignment(f.ctx, f.session, unit, "opaque-id", "STDQ", []string{group, group})
		}, ErrInvalid},
		{"malformed group", func() error {
			return f.service.ReplaceAssignment(f.ctx, f.session, unit, "opaque-id", "STDQ", []string{"not-a-uuid"})
		}, ErrInvalid},
		// Assignments are routine (#1550): the refused session has idled out.
		{"idled-out session", func() error {
			if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day', idle_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, f.session.ID); err != nil {
				t.Fatal(err)
			}
			return f.service.ReplaceAssignment(f.ctx, f.session, unit, "opaque-id", "STDQ", []string{group})
		}, ErrAssignmentForbidden},
		{"no session", func() error {
			return f.service.ReplaceAssignment(f.ctx, auth.Session{}, unit, "opaque-id", "STDQ", []string{group})
		}, ErrAssignmentForbidden},
	}
	for _, c := range cases {
		if err := c.call(); !errors.Is(err, c.want) {
			t.Errorf("%s: error = %v, want %v", c.name, err, c.want)
		}
	}
	var rows int
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_apps_books_group_assignments`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("refused edits wrote %d rows: %v", rows, err)
	}
}

// A single accepted save of the most groups one asset may carry is past the
// old page bound of 50; the read must still return it.
func TestAssignmentReadReturnsEverySavedGroupPastThePageBound(t *testing.T) {
	t.Parallel()
	f := newCatalogueStoreFixture(t)
	f.freshen(t)
	if _, err := f.record(f.observe(t, false, time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC))); err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, f.service.assign.GroupsPerAsset)
	for i := 0; i < f.service.assign.GroupsPerAsset; i++ {
		ids = append(ids, f.seedGroup(t, fmt.Sprintf("Group %02d", i)).String())
	}
	if err := f.service.ReplaceAssignment(f.ctx, f.session, f.unit.ID, "opaque-id", "STDQ", ids); err != nil {
		t.Fatal(err)
	}
	if got := len(f.assignment(t, "opaque-id", "STDQ").Groups); got != f.service.assign.GroupsPerAsset {
		t.Fatalf("read returned %d groups, want %d", got, f.service.assign.GroupsPerAsset)
	}
}

// An edit that would leave more rows than the read can return is refused, and
// the read keeps working at the limit.
func TestAssignmentEditRefusesWhatTheReadCannotReturn(t *testing.T) {
	t.Parallel()
	f := newCatalogueStoreFixture(t)
	f.freshen(t)
	if _, err := f.record(f.observe(t, false, time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC))); err != nil {
		t.Fatal(err)
	}
	group := f.seedGroup(t, "Only group")
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at)
 SELECT gen_random_uuid(),$1,'bulk-'||n,'STDQ',$2,$3,clock_timestamp() FROM generate_series(1,$4) n`, f.uid, group, f.session.UserID, f.service.assign.AssignmentRows); err != nil {
		t.Fatal(err)
	}
	err := f.service.ReplaceAssignment(f.ctx, f.session, f.unit.ID, "opaque-id", "STDQ", []string{group.String()})
	if !errors.Is(err, ErrAssignmentCapReached) {
		t.Fatalf("edit past the row limit = %v, want ErrAssignmentCapReached", err)
	}
	out, err := f.service.ReadAssignments(f.ctx, f.session)
	if err != nil || len(out.Items) != f.service.assign.AssignmentRows {
		t.Fatalf("read at the limit = %d items, %v", len(out.Items), err)
	}
}

// Two edits on different libraries must not both pass the installation-wide
// cap. The test holds the cap lock the way a concurrent edit would and proves
// the edit queues behind it on that lock (it appears as a waiting advisory
// lock), then completes once the lock is released.
func TestAssignmentEditWaitsForTheInstallationCapLock(t *testing.T) {
	t.Parallel()
	f := newCatalogueStoreFixture(t)
	f.freshen(t)
	if _, err := f.record(f.observe(t, false, time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC))); err != nil {
		t.Fatal(err)
	}
	group := f.seedGroup(t, "Locked group").String()
	holder, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(f.ctx) }()
	if _, err := holder.Exec(f.ctx, `SELECT pg_advisory_xact_lock($1)`, assignmentCapLockKey); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- f.service.ReplaceAssignment(f.ctx, f.session, f.unit.ID, "opaque-id", "STDQ", []string{group})
	}()
	// The edit is waiting when an ungranted advisory lock on the key exists.
	waiting := false
	for i := 0; i < 200 && !waiting; i++ {
		select {
		case err := <-done:
			t.Fatalf("the edit finished while the cap lock was held: %v", err)
		default:
		}
		if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE database = (SELECT oid FROM pg_database WHERE datname = current_database()) AND locktype='advisory' AND NOT granted AND ((classid::bigint<<32)|objid::bigint)=$1)`, assignmentCapLockKey).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if !waiting {
			time.Sleep(50 * time.Millisecond)
		}
	}
	if !waiting {
		t.Fatal("the edit never queued on the installation cap lock")
	}
	if err := holder.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("edit after the lock was released: %v", err)
	}
}

func TestGroupDeviceLicenceChangesAuditBrowserAndAgent(t *testing.T) {
	t.Parallel()
	f := newCatalogueStoreFixture(t)
	f.freshen(t)
	const adam, pricing = "123456", "STDQ"
	page := f.observe(t, false, time.Now().UTC())
	revocable := true
	page.Assets[0].AdamID = adam
	page.Assets[0].Revocable = &revocable
	if _, err := f.record(page); err != nil {
		t.Fatal(err)
	}
	groups := []string{f.seedGroup(t, "Licence audit group").String()}
	for range 2 {
		if err := f.service.ReplaceLicenceAssignment(f.ctx, f.session, f.unit.ID, adam, pricing, groups, true); err != nil {
			t.Fatal(err)
		}
	}
	assertAudit := func(enabled bool, attribution map[string]string, use *uuid.UUID) {
		t.Helper()
		var matching int
		err := f.h.AdminPool().QueryRow(f.ctx, `SELECT count(*) FROM audit_events a
 JOIN outbox_events o ON o.topic='audit.event-recorded' AND o.payload->>'auditEventId'=a.id::text
 LEFT JOIN api_agent_domain_events link ON link.event_id=a.id
 WHERE a.event_type='mdm.apps-books.device-licences-set' AND a.actor_user_id=$1 AND a.subject_id=$2
 AND a.data=(jsonb_build_object('schemaVersion',1,'unitId',$2::uuid,'adamId',$3::text,'pricingParam',$4::text,'enabled',$5::boolean)||$6::jsonb)
 AND link.use_event_id IS NOT DISTINCT FROM $7::uuid`, f.session.UserID, f.uid, adam, pricing, enabled, attribution, use).Scan(&matching)
		if err != nil || matching != 1 {
			t.Fatalf("enabled=%t: found %d matching audit events with outbox and attribution, want one: %v", enabled, matching, err)
		}
	}
	assertAudit(true, map[string]string{"sessionId": f.session.ID}, nil)

	tokens, err := apitoken.NewService(f.h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	minted, err := tokens.Mint(f.ctx, f.session, apitoken.MintInput{Name: "Licence audit agent", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	actor, err := tokens.AdmitAgent(f.ctx, minted.Secret, "PUT /api/v1/mdm/apps-catalogue/assignments")
	if err != nil {
		t.Fatal(err)
	}
	agent := auth.Session{UserID: actor.MintedByUserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(actor.TokenID), UseID: actor.UseID, Capability: authz.OperationsCreate}}
	if err := f.service.ReplaceAssignment(auth.WithAdmittedAgent(f.ctx, agent), agent, f.unit.ID, adam, pricing, nil); err != nil {
		t.Fatal(err)
	}
	assertAudit(false, map[string]string{"agentCredentialId": actor.TokenID, "agentUseId": actor.UseID.String()}, &actor.UseID)
	var enabled bool
	if err := f.h.AdminPool().QueryRow(f.ctx, `SELECT enabled FROM mdm_apps_books_licence_plans WHERE (unit_id,adam_id,pricing_param)=($1,$2,$3)`, f.uid, adam, pricing).Scan(&enabled); err != nil || enabled {
		t.Fatalf("licence plan after withdrawal: enabled=%t, err=%v", enabled, err)
	}
}

func TestGroupInstallModePreservesOmittedIntentAndRetiresChanges(t *testing.T) {
	t.Parallel()
	f := newCatalogueStoreFixture(t)
	f.freshen(t)
	if _, err := f.record(f.observe(t, false, time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC))); err != nil {
		t.Fatal(err)
	}
	group := f.seedGroup(t, "install mode group")
	groups := []string{group.String()}
	for _, step := range []struct {
		mode, want string
		rows       int
	}{
		{"", "required", 1}, {"optional", "optional", 2}, {"", "optional", 2}, {"optional", "optional", 2}, {"required", "required", 3},
	} {
		if err := f.service.ReplaceInstallAssignment(f.ctx, f.session, f.unit.ID, "opaque-id", "STDQ", groups, nil, step.mode, nil, nil, nil); err != nil {
			t.Fatal(err)
		}
		got := f.assignment(t, "opaque-id", "STDQ").Groups
		if len(got) != 1 || got[0].InstallMode != step.want {
			t.Fatalf("mode %q: groups %+v, want %q", step.mode, got, step.want)
		}
		var rows int
		if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_apps_books_group_assignments WHERE group_id=$1`, group).Scan(&rows); err != nil || rows != step.rows {
			t.Fatalf("mode %q: history has %d rows, want %d: %v", step.mode, rows, step.rows, err)
		}
	}
}
