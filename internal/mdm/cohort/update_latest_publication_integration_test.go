package cohort

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
)

// latestFixedDevices is the owner service's device reader for this test: the
// one cohort Mac on its reported OS. The cohort's own reader is proved
// elsewhere (TestLatestDeviceReadsTakeReportedFactsAndApplyTheRoleFilter);
// here only the withdrawal's use of the reported major matters.
type latestFixedDevices struct {
	devices map[string][]softwareupdate.LatestDevice
}

func (f latestFixedDevices) LatestDevices(context.Context, pgx.Tx) (map[string][]softwareupdate.LatestDevice, bool, error) {
	return f.devices, true, nil
}

// BMC-0404 AC3: a stored hardware-group resolution publishes through the
// cohort path only. Prepare saves the accepted target as an operator-origin
// enforcement declaration and previews one update workload whose include group
// is the record's link; the snapshot proves membership from the record's
// device_ids. A held record and a group with no record publish nothing. An
// exclude-mode withdrawal is an audited removal from the record, and the next
// prepared preview withdraws that device's enforcement through the same publish.
func TestLatestGroupPublishesThroughTheCohortPathAndWithdrawsOnlyByAuditedStep(t *testing.T) {
	t.Parallel()
	s, h, owner, _, enrolment := publicationFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	pool := h.ApplicationPool()

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	exclude := softwareupdate.LatestIntent{DelayDays: 1, DeadlineTime: "17:00:00", MajorUpgrades: softwareupdate.MajorUpgradesExclude}
	if err = softwareupdate.SetLatestIntent(ctx, tx, "server", exclude, uuid.Nil, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	// A stored record one major above the Mac's reported 27.0: the state an
	// include-to-exclude switch leaves behind.
	if _, err = pool.Exec(ctx, `INSERT INTO mdm_update_latest_group_resolutions(role,group_key,hardware,device_ids,resolved_os_version,resolved_target_build,resolved_builds,resolved_posting_date,resolved_anchor_date,resolved_delay_days,resolved_release_age_days,resolved_local_deadline,resolved_at)
 VALUES('server','28.0.1',ARRAY['J700AP'],ARRAY[$1],'28.0.1',NULL,ARRAY['27A100'],'2026-10-01','2026-10-01',1,1,'2030-01-02T17:00:00',clock_timestamp())`, enrolment.String()); err != nil {
		t.Fatal(err)
	}

	// No record, no publication: a provisional group is refused.
	if _, err = s.PrepareLatestPublication(ctx, owner, "server", "28.1"); !errors.Is(err, softwareupdate.ErrLatestGroupNotFound) {
		t.Fatalf("prepare without a stored record: %v", err)
	}
	// A held record publishes nothing.
	if _, err = pool.Exec(ctx, `UPDATE mdm_update_latest_group_resolutions SET hold_after_deadline='2030-01-09T17:00:00' WHERE role='server'`); err != nil {
		t.Fatal(err)
	}
	if _, err = s.PrepareLatestPublication(ctx, owner, "server", "28.0.1"); !errors.Is(err, ErrLatestGroupHeld) {
		t.Fatalf("prepare of a held record: %v", err)
	}
	var links int
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM mdm_update_latest_group_links`).Scan(&links); err != nil || links != 0 {
		t.Fatalf("a refused prepare left links=%d (%v)", links, err)
	}
	if _, err = pool.Exec(ctx, `UPDATE mdm_update_latest_group_resolutions SET hold_after_deadline=NULL WHERE role='server'`); err != nil {
		t.Fatal(err)
	}

	first, err := s.PrepareLatestPublication(ctx, owner, "server", "28.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if !first.Preview.Publishable || first.Preview.Counts.Included != 1 || first.Preview.Counts.Add != 1 || first.Target.ProductVersion != "28.0.1" {
		t.Fatalf("first prepare = %+v", first)
	}
	var payload []byte
	var origin string
	if err = pool.QueryRow(ctx, `SELECT r.payload::text,d.origin FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id WHERE d.id=$1`, first.DeclarationID).Scan(&payload, &origin); err != nil {
		t.Fatal(err)
	}
	if policy, parseErr := updateenforcement.Parse(payload); parseErr != nil || policy.TargetOSVersion != "28.0.1" || policy.TargetLocalDateTime != "2030-01-02T17:00:00" || origin != "operator" {
		t.Fatalf("prepared declaration %s origin=%s (%v)", payload, origin, parseErr)
	}
	// Prepare publishes nothing: no desired revision, no assignment.
	var effects int
	if err = pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_declaration_assignments)+(SELECT count(*) FROM mdm_cohort_desired_revisions)`).Scan(&effects); err != nil || effects != 0 {
		t.Fatalf("prepare effects=%d (%v)", effects, err)
	}
	proposal := func(declaration string) Request {
		return Request{Workloads: []Proposal{{Workload: Workload{ID: first.WorkloadID, Kind: UpdateWorkload, Roles: []string{"server"}, IncludeGroups: []string{first.LinkID}, ExcludeGroups: []string{}, Exceptions: map[string]bool{}}, SourceID: declaration}}}
	}
	unknown := func(label string, request Request) {
		t.Helper()
		preview, err := s.Preview(ctx, owner, request)
		if err != nil || preview.Publishable || preview.Counts.Unknown != 1 {
			t.Fatalf("%s: preview = %+v (%v), want one Unknown", label, preview, err)
		}
	}
	// D293: the hold is a snapshot rule. A resolve that holds the record after
	// prepare and before (or after) the preview leaves the group unpublishable:
	// the generic preview of the link is Unknown, and the prepared preview is
	// refused at publish.
	if _, err = pool.Exec(ctx, `UPDATE mdm_update_latest_group_resolutions SET hold_after_deadline='2030-01-09T17:00:00' WHERE role='server'`); err != nil {
		t.Fatal(err)
	}
	unknown("held record, generic preview", proposal(first.DeclarationID))
	if _, err = s.Publish(ctx, owner, first.Preview.ID, ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("a preview prepared before the hold: publish = %v, want ErrConflict", err)
	}
	if _, err = pool.Exec(ctx, `UPDATE mdm_update_latest_group_resolutions SET hold_after_deadline=NULL WHERE role='server'`); err != nil {
		t.Fatal(err)
	}
	// The link is usable only in the shape prepare builds.
	reshaped := func(change func(*Proposal)) Request {
		request := proposal(first.DeclarationID)
		change(&request.Workloads[0])
		return request
	}
	unknown("another workload id", reshaped(func(p *Proposal) { p.ID = uuid.NewString() }))
	unknown("both roles", reshaped(func(p *Proposal) { p.Roles = []string{"laptop", "server"} }))
	unknown("the other role", reshaped(func(p *Proposal) { p.Roles = []string{"laptop"} }))
	unknown("the link as an exclude group", reshaped(func(p *Proposal) { p.IncludeGroups, p.ExcludeGroups = []string{}, []string{first.LinkID} }))
	// D304: the group's declaration sources only the group's own workload. A
	// generic update workload for the whole role sourcing it is Unknown.
	unknown("another workload sourcing the reserved declaration", Request{Workloads: []Proposal{{Workload: Workload{ID: uuid.NewString(), Kind: UpdateWorkload, Roles: []string{"server"}, IncludeGroups: []string{}, ExcludeGroups: []string{}, Exceptions: map[string]bool{}}, SourceID: first.DeclarationID}}})
	if first, err = s.PrepareLatestPublication(ctx, owner, "server", "28.0.1"); err != nil || !first.Preview.Publishable {
		t.Fatalf("prepare after the hold cleared = %+v (%v)", first, err)
	}

	// The declaration is the publication's own: every operator route refuses it,
	// and no operator can create one under the reserved prefix.
	appender := audit.NewPostgresAppender()
	operator := declarative.NewOperatorService(pool, appender, false)
	reservedRefusal := func(label string, err error) {
		t.Helper()
		if !errors.Is(err, declarative.ErrCohortUpdateSourceReserved) {
			t.Fatalf("%s: %v, want the reserved refusal", label, err)
		}
	}
	var identifier string
	if err = pool.QueryRow(ctx, `SELECT identifier FROM mdm_declarations WHERE id=$1`, first.DeclarationID).Scan(&identifier); err != nil {
		t.Fatal(err)
	}
	_, err = operator.Save(ctx, owner, declarative.OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: softwareupdate.EnforcementDeclarationType, Identifier: declarative.CohortUpdateSourcePrefix + "server.operator", Payload: []byte(`{"TargetOSVersion":"28.0.1","TargetLocalDateTime":"2030-01-02T17:00:00"}`), EnrolmentIDs: []string{enrolment.String()}}, "reserved-create-key-0001")
	reservedRefusal("operator create under the prefix", err)
	_, err = operator.Save(ctx, owner, declarative.OperatorSaveRequest{DeclarationID: first.DeclarationID, DeclarationClass: "configuration", DeclarationType: softwareupdate.EnforcementDeclarationType, Identifier: identifier, Payload: []byte(`{"TargetOSVersion":"28.0.1","TargetLocalDateTime":"2030-01-01T17:00:00"}`), EnrolmentIDs: []string{enrolment.String()}}, "reserved-revise-key-0001")
	reservedRefusal("operator revision", err)
	_, err = operator.Assign(ctx, owner, first.DeclarationID, enrolment.String(), "reserved-assign-key-0001")
	reservedRefusal("operator assign", err)
	_, err = operator.Unassign(ctx, owner, first.DeclarationID, enrolment.String(), "reserved-unassign-key-01")
	reservedRefusal("operator unassign", err)
	_, err = operator.Rename(ctx, owner, first.DeclarationID, "Renamed")
	reservedRefusal("operator rename", err)
	reservedRefusal("engine assign", declarative.NewPostgresEngine(pool, false).Assign(ctx, uuid.MustParse(first.DeclarationID), enrolment))
	reservedRefusal("engine unassign", declarative.NewPostgresEngine(pool, false).Unassign(ctx, uuid.MustParse(first.DeclarationID), enrolment))
	_, err = declarative.NewPostgresEngine(pool, false).Save(ctx, declarative.SaveRequest{DeclarationClass: "configuration", DeclarationType: softwareupdate.EnforcementDeclarationType, Identifier: declarative.CohortUpdateSourcePrefix + "server.engine", Payload: []byte(`{"TargetOSVersion":"28.0.1","TargetLocalDateTime":"2030-01-02T17:00:00"}`), EnrolmentIDs: []uuid.UUID{enrolment}})
	reservedRefusal("engine create under the prefix", err)
	withdrawer, err := NewWithdrawer(s, appender, operator)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = withdrawer.PreviewWithdrawal(ctx, owner, WithdrawalRequest{DeclarationID: first.DeclarationID, PreviewID: first.Preview.ID}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("configuration withdrawal of the publication's declaration: %v", err)
	}
	var operatorAssignments int
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_assignments WHERE declaration_id=$1`, first.DeclarationID).Scan(&operatorAssignments); err != nil || operatorAssignments != 0 {
		t.Fatalf("a refused operator route left assignments=%d (%v)", operatorAssignments, err)
	}
	if _, err = s.Publish(ctx, owner, first.Preview.ID, ""); err != nil {
		t.Fatalf("publish of the prepared group: %v", err)
	}
	var revision string
	if err = pool.QueryRow(ctx, `SELECT r.body->>'declarationId' FROM mdm_cohort_desired_heads h JOIN mdm_cohort_desired_revisions r ON r.id=h.revision_id WHERE h.workload_id=$1`, first.WorkloadID).Scan(&revision); err != nil || revision != first.DeclarationID {
		t.Fatalf("published head declaration = %q, want %s (%v)", revision, first.DeclarationID, err)
	}

	// The same accepted target again reuses the link, workload and declaration.
	again, err := s.PrepareLatestPublication(ctx, owner, "server", "28.0.1")
	if err != nil || again.LinkID != first.LinkID || again.WorkloadID != first.WorkloadID || again.DeclarationID != first.DeclarationID || again.Preview.Counts.Unchanged != 1 {
		t.Fatalf("second prepare = %+v (%v)", again, err)
	}

	// Publication is refused after any post-preview movement of each new cohort
	// source: the link, the group record and the intent.
	for source, statement := range map[string]string{
		"link":   `UPDATE mdm_update_latest_group_links SET updated_at=clock_timestamp() WHERE role='server'`,
		"record": `UPDATE mdm_update_latest_group_resolutions SET hardware=hardware WHERE role='server'`,
		"intent": `UPDATE mdm_update_latest_intents SET set_at=set_at WHERE role='server'`,
	} {
		prepared, err := s.PrepareLatestPublication(ctx, owner, "server", "28.0.1")
		if err != nil || !prepared.Preview.Publishable {
			t.Fatalf("prepare before the %s moved = %+v (%v)", source, prepared, err)
		}
		if _, err = pool.Exec(ctx, statement); err != nil {
			t.Fatal(err)
		}
		if _, err = s.Publish(ctx, owner, prepared.Preview.ID, ""); !errors.Is(err, ErrConflict) {
			t.Fatalf("publish after the %s moved: %v", source, err)
		}
	}

	// A record whose accepted target moved after a prepare: a preview of the old
	// declaration is not publishable (the link's declaration no longer carries
	// the record's target), and a new prepare makes a new declaration.
	if _, err = pool.Exec(ctx, `UPDATE mdm_update_latest_group_resolutions SET resolved_local_deadline='2030-01-01T17:00:00' WHERE role='server'`); err != nil {
		t.Fatal(err)
	}
	stale, err := s.Preview(ctx, owner, proposal(first.DeclarationID))
	if err != nil || stale.Publishable || stale.Counts.Unknown != 1 {
		t.Fatalf("preview of a declaration the record no longer accepts = %+v (%v)", stale, err)
	}
	moved, err := s.PrepareLatestPublication(ctx, owner, "server", "28.0.1")
	if err != nil || moved.DeclarationID == first.DeclarationID || moved.WorkloadID != first.WorkloadID || !moved.Preview.Publishable || moved.Preview.Counts.Change != 1 {
		t.Fatalf("prepare after the target moved = %+v (%v)", moved, err)
	}
	// Once the link names the new declaration, a preview that still carries the
	// old one is not publishable either.
	if old, err := s.Preview(ctx, owner, proposal(first.DeclarationID)); err != nil || old.Publishable || old.Counts.Unknown != 1 {
		t.Fatalf("preview of a superseded declaration = %+v (%v)", old, err)
	}
	if _, err = s.Publish(ctx, owner, moved.Preview.ID, ""); err != nil {
		t.Fatalf("publish of the moved target: %v", err)
	}

	// Withdrawal: the owner service, include mode refused, then exclude.
	devices := latestFixedDevices{devices: map[string][]softwareupdate.LatestDevice{"server": {{ID: enrolment.String(), Hardware: "J700AP", OSVersion: "27.0"}}, "laptop": {}}}
	latestOwner, err := softwareupdate.NewLatestOwner(pool, devices)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := softwareupdate.LoadLatest(ctx, pool, false, "server")
	if err != nil || len(stored) != 1 {
		t.Fatalf("stored intent %+v (%v)", stored, err)
	}
	request := softwareupdate.LatestMajorWithdrawalRequest{Role: "server", GroupKey: "28.0.1", DeviceIDs: []string{enrolment.String()}, ExpectedResolutionRevision: stored[0].ResolutionRevision}
	if _, err = latestOwner.WithdrawMajor(ctx, owner, softwareupdate.LatestMajorWithdrawalRequest{Role: "server", GroupKey: "28.0.1", DeviceIDs: []string{uuid.NewString()}, ExpectedResolutionRevision: request.ExpectedResolutionRevision}); !errors.Is(err, softwareupdate.ErrLatestConflict) {
		t.Fatalf("withdrawal of a device not in the record: %v", err)
	}
	if _, err = latestOwner.WithdrawMajor(ctx, owner, softwareupdate.LatestMajorWithdrawalRequest{Role: "server", GroupKey: "28.0.1", DeviceIDs: request.DeviceIDs, ExpectedResolutionRevision: request.ExpectedResolutionRevision + 1}); !errors.Is(err, softwareupdate.ErrLatestConflict) {
		t.Fatalf("withdrawal on a stale revision: %v", err)
	}
	// An operations.create actor who is not a live Owner or Admin is refused.
	if _, err = latestOwner.WithdrawMajor(ctx, cohortSession(t, h, "operator"), request); !errors.Is(err, softwareupdate.ErrLatestForbidden) {
		t.Fatalf("withdrawal by an operator: %v", err)
	}
	// A device already on the record's major is not withdrawable.
	sameMajor, err := softwareupdate.NewLatestOwner(pool, latestFixedDevices{devices: map[string][]softwareupdate.LatestDevice{"server": {{ID: enrolment.String(), Hardware: "J700AP", OSVersion: "28.0"}}, "laptop": {}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = sameMajor.WithdrawMajor(ctx, owner, request); !errors.Is(err, softwareupdate.ErrLatestConflict) {
		t.Fatalf("withdrawal of a device on the same major: %v", err)
	}
	if _, err = pool.Exec(ctx, `UPDATE mdm_update_latest_intents SET major_upgrades='include' WHERE role='server'`); err != nil {
		t.Fatal(err)
	}
	if _, err = latestOwner.WithdrawMajor(ctx, owner, request); !errors.Is(err, softwareupdate.ErrLatestConflict) {
		t.Fatalf("withdrawal in include mode: %v", err)
	}
	// Every refusal above changed nothing: same revision, same members, no audit.
	var refusedRevision int64
	var members []string
	var refusedAudits int
	if err = h.AdminPool().QueryRow(ctx, `SELECT i.resolution_revision,r.device_ids,(SELECT count(*) FROM audit_events WHERE event_type='mdm.update-latest.major-withdrawn') FROM mdm_update_latest_intents i JOIN mdm_update_latest_group_resolutions r ON r.role=i.role WHERE i.role='server'`).Scan(&refusedRevision, &members, &refusedAudits); err != nil {
		t.Fatal(err)
	}
	if refusedRevision != request.ExpectedResolutionRevision || len(members) != 1 || refusedAudits != 0 {
		t.Fatalf("a refused withdrawal changed state: revision %d members %v audits %d", refusedRevision, members, refusedAudits)
	}
	if _, err = pool.Exec(ctx, `UPDATE mdm_update_latest_intents SET major_upgrades='exclude' WHERE role='server'`); err != nil {
		t.Fatal(err)
	}
	withdrawn, err := latestOwner.WithdrawMajor(ctx, owner, request)
	if err != nil || len(withdrawn.DeviceIDs) != 1 || !withdrawn.Vacated || withdrawn.ResolutionRevision != request.ExpectedResolutionRevision+1 {
		t.Fatalf("withdrawal = %+v (%v)", withdrawn, err)
	}
	var audited []byte
	if err = h.AdminPool().QueryRow(ctx, `SELECT data::text FROM audit_events WHERE event_type='mdm.update-latest.major-withdrawn' AND actor_user_id=$1`, owner.UserID).Scan(&audited); err != nil {
		t.Fatalf("withdrawal audit: %v", err)
	}
	var fact struct {
		SchemaVersion      int      `json:"schemaVersion"`
		Role               string   `json:"role"`
		GroupKey           string   `json:"groupKey"`
		DeviceIDs          []string `json:"deviceIds"`
		ResolutionRevision int64    `json:"resolutionRevision"`
	}
	if json.Unmarshal(audited, &fact) != nil || fact.SchemaVersion != 1 || fact.Role != "server" || fact.GroupKey != "28.0.1" || len(fact.DeviceIDs) != 1 || fact.DeviceIDs[0] != enrolment.String() || fact.ResolutionRevision != withdrawn.ResolutionRevision {
		t.Fatalf("audit data = %s", audited)
	}

	// The next prepared preview withdraws the enforcement through the publish.
	after, err := s.PrepareLatestPublication(ctx, owner, "server", "28.0.1")
	if err != nil || after.Preview.Counts.Withdraw != 1 || after.Preview.Counts.Excluded != 1 || after.WorkloadID != first.WorkloadID || after.DeclarationID != moved.DeclarationID {
		t.Fatalf("prepare after withdrawal = %+v (%v)", after, err)
	}
	if _, err = s.Publish(ctx, owner, after.Preview.ID, ""); err != nil {
		t.Fatalf("publish of the withdrawal: %v", err)
	}
}
