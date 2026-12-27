package deviceassignment

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const testIssuer = "https://issuer.example.test"

type fixture struct {
	t       *testing.T
	ctx     context.Context
	harness *testdb.Harness
	service *Service
	actor   string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	service, err := NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, ctx: context.Background(), harness: harness, service: service, actor: uuid.NewString()}
	f.exec(`WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'operator',false FROM person`, f.actor)
	digest := make([]byte, 32)
	f.exec(`INSERT INTO oidc_connections (singleton,id,issuer,client_id,client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,jit_enabled,config_revision,config_digest,state,created_at,updated_at) VALUES (true,$1,$2,'client','secret://oidc/test','version/1','client_secret_basic','https://console.example.test/callback','https://issuer.example.test/discovery',$3,'https://issuer.example.test/authorize','https://issuer.example.test/token','https://issuer.example.test/jwks',false,1,$3,'active',clock_timestamp(),clock_timestamp())`, uuid.NewString(), testIssuer, digest)
	return f
}

func (f *fixture) exec(sql string, args ...any) {
	f.t.Helper()
	if _, err := f.harness.ApplicationPool().Exec(f.ctx, sql, args...); err != nil {
		f.t.Fatalf("%s: %v", sql, err)
	}
}

func (f *fixture) device() string {
	f.t.Helper()
	id := uuid.NewString()
	f.exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,authority_version,created_at,platform,homebrew_prefix) VALUES($1,$3,'test','active',$2,1,clock_timestamp(),'macos','/opt/homebrew')`, id, f.actor, "Assignment test Mac "+id)
	return id
}

// directoryUser provisions an active SCIM identity and returns its subject.
func (f *fixture) directoryUser(subject, userName string) string {
	f.t.Helper()
	user, identity := uuid.NewString(), uuid.NewString()
	f.exec(`WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'operator',false FROM person`, user)
	f.exec(`INSERT INTO oidc_identities(id,connection_id,issuer,subject,user_id) SELECT $1,id,issuer,$2,$3 FROM oidc_connections`, identity, subject, user)
	f.exec(`INSERT INTO scim_identities(id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at) VALUES($1,$2,$3,$4,$5,$6,$2,true,clock_timestamp(),clock_timestamp())`, uuid.NewString(), subject, userName, user, identity, testIssuer)
	return subject
}

func (f *fixture) assign(input Input) (Result, error) {
	f.t.Helper()
	return f.service.Assign(f.ctx, input)
}

func (f *fixture) view(device string) View {
	f.t.Helper()
	view, err := f.service.Read(f.ctx, device, 10)
	if err != nil {
		f.t.Fatalf("Read() = %v", err)
	}
	return view
}

func operator(f *fixture, device string) Input {
	return Input{DeviceID: device, Source: SourceManual, ActorUserID: f.actor}
}

func TestReassignEndsTheCurrentAssignment(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	device := f.device()
	alice := f.directoryUser("alice-subject", "alice@example.test")
	bob := f.directoryUser("bob-subject", "bob@example.test")

	in := operator(f, device)
	in.Provider, in.SubjectID = testIssuer, alice
	first, err := f.assign(in)
	if err != nil || first.Outcome != OutcomeRecorded || !first.Assignment.Verified || first.Assignment.Kind != KindUser {
		t.Fatalf("first assign = %#v, %v", first, err)
	}
	in.SubjectID = bob
	second, err := f.assign(in)
	if err != nil || second.Outcome != OutcomeRecorded {
		t.Fatalf("reassign = %#v, %v", second, err)
	}
	view := f.view(device)
	if view.Holder != HolderUser || view.Current == nil || *view.Current.SubjectID != bob || *view.Current.UserName != "bob@example.test" {
		t.Fatalf("current after reassign = %#v", view)
	}
	if len(view.History) != 1 || view.History[0].ID != first.Assignment.ID || view.History[0].EndedAt == nil || *view.History[0].EndReason != "reassigned" {
		t.Fatalf("history after reassign = %#v", view.History)
	}
	if !view.History[0].EndedAt.Equal(view.Current.StartedAt) {
		t.Fatalf("previous ended %v, current started %v: want one boundary", view.History[0].EndedAt, view.Current.StartedAt)
	}
	again, err := f.assign(in)
	if err != nil || again.Outcome != OutcomeUnchanged || again.Assignment.ID != second.Assignment.ID {
		t.Fatalf("same holder again = %#v, %v; want unchanged", again, err)
	}
}

func TestRetireEndsTheCurrentAssignmentAndRefusesNewOnes(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	device := f.device()
	alice := f.directoryUser("alice-subject", "alice@example.test")
	in := operator(f, device)
	in.Provider, in.SubjectID = testIssuer, alice
	if _, err := f.assign(in); err != nil {
		t.Fatal(err)
	}
	if err := f.service.Retire(f.ctx, device); err != nil {
		t.Fatalf("Retire() = %v", err)
	}
	view := f.view(device)
	if view.Holder != HolderUnassigned || view.Current != nil || len(view.History) != 1 || *view.History[0].EndReason != "retired" || view.History[0].EndedAt == nil {
		t.Fatalf("after retire = %#v", view)
	}
	if err := f.service.Retire(f.ctx, device); err != nil {
		t.Fatalf("second Retire() = %v, want a no-op", err)
	}
	// One instant for both columns: managed_endpoints_retirement_consistent needs revoked_at = retired_at.
	f.exec(`UPDATE managed_endpoints SET status='revoked', revoked_at=$3, retired_at=$3, retired_by_owner_user_id=$2 WHERE id=$1`, device, f.actor, time.Now().UTC())
	if _, err := f.assign(in); !errors.Is(err, ErrConflict) {
		t.Fatalf("assign to retired device = %v, want ErrConflict", err)
	}
}

func TestEnrolmentReplayRecordsOnce(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	device := f.device()
	alice := f.directoryUser("alice-subject", "alice@example.test")
	bob := f.directoryUser("bob-subject", "bob@example.test")
	enrolment := uuid.NewString()
	in := Input{DeviceID: device, Source: SourceEnrolment, EnrolmentID: enrolment, Provider: testIssuer, SubjectID: alice}

	first, err := f.assign(in)
	if err != nil || first.Outcome != OutcomeRecorded {
		t.Fatalf("first = %#v, %v", first, err)
	}
	replay, err := f.assign(in)
	if err != nil || replay.Outcome != OutcomeReplayed || replay.Assignment.ID != first.Assignment.ID {
		t.Fatalf("replay = %#v, %v", replay, err)
	}
	var rows int
	if err := f.harness.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM device_directory_assignments WHERE device_id=$1`, device).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("rows after replay = %d, %v; want 1", rows, err)
	}
	// A later reassignment is not undone by replaying the old enrolment.
	op := operator(f, device)
	op.Provider, op.SubjectID = testIssuer, bob
	if _, err := f.assign(op); err != nil {
		t.Fatal(err)
	}
	late, err := f.assign(in)
	if err != nil || late.Outcome != OutcomeReplayed || *f.view(device).Current.SubjectID != bob {
		t.Fatalf("late replay = %#v, %v, current %#v", late, err, f.view(device).Current)
	}
	// The same enrolment naming another subject is a conflict, not a rewrite.
	in.SubjectID = bob
	if _, err := f.assign(in); !errors.Is(err, ErrConflict) {
		t.Fatalf("enrolment with changed subject = %v, want ErrConflict", err)
	}
}

func TestLabelCannotOverwriteVerifiedAssignment(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	device := f.device()
	alice := f.directoryUser("alice-subject", "alice@example.test")
	verified := operator(f, device)
	verified.Provider, verified.SubjectID = testIssuer, alice
	first, err := f.assign(verified)
	if err != nil || !first.Assignment.Verified {
		t.Fatalf("verified assign = %#v, %v", first, err)
	}

	for name, input := range map[string]Input{
		"operator label": {DeviceID: device, Source: SourceManual, ActorUserID: f.actor, Label: "Front desk"},
		"csv label":      {DeviceID: device, Source: SourceImport, Label: "Front desk"},
		"csv shared":     {DeviceID: device, Source: SourceImport, Shared: true},
		"csv unmatched":  {DeviceID: device, Source: SourceImport, Provider: testIssuer, SubjectID: "nobody"},
	} {
		if _, err := f.assign(input); !errors.Is(err, ErrVerifiedAssignment) {
			t.Fatalf("%s = %v, want ErrVerifiedAssignment", name, err)
		}
	}
	view := f.view(device)
	if view.Current == nil || view.Current.ID != first.Assignment.ID || len(view.History) != 0 {
		t.Fatalf("verified assignment changed: %#v", view)
	}

	// An unverified record yields to a later one; a verified one wins over a label.
	other := f.device()
	label := Input{DeviceID: other, Source: SourceImport, Label: "Front desk"}
	if res, err := f.assign(label); err != nil || res.Assignment.Verified {
		t.Fatalf("label assign = %#v, %v", res, err)
	}
	label.Label = "Back desk"
	if _, err := f.assign(label); err != nil {
		t.Fatalf("label over label = %v", err)
	}
	over := Input{DeviceID: other, Source: SourceEnrolment, EnrolmentID: uuid.NewString(), Provider: testIssuer, SubjectID: alice}
	if res, err := f.assign(over); err != nil || !res.Assignment.Verified || f.view(other).Holder != HolderUser {
		t.Fatalf("verified over label = %#v, %v", res, err)
	}
	// Only an operator may mark a verified device shared.
	shared := operator(f, device)
	shared.Shared = true
	if _, err := f.assign(shared); err != nil || f.view(device).Holder != HolderShared {
		t.Fatalf("operator shared = %v, holder %v", err, f.view(device).Holder)
	}
}

func TestAmbiguousOrUnknownMatchStaysUnresolved(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	device := f.device()
	f.directoryUser("twin-one", "twin@example.test")
	f.directoryUser("twin-two", "TWIN@example.test")
	f.directoryUser("solo-subject", "solo@example.test")

	for _, name := range []string{"twin@example.test", "missing@example.test"} {
		in := operator(f, device)
		in.UserName = name
		_, err := f.assign(in)
		want := ErrUnresolved
		if name == "twin@example.test" {
			want = ErrAmbiguous
		}
		if !errors.Is(err, want) {
			t.Fatalf("assign %q = %v, want %v", name, err, want)
		}
	}
	if view := f.view(device); view.Holder != HolderUnassigned || len(view.History) != 0 {
		t.Fatalf("unresolved match recorded something: %#v", view)
	}
	if res, err := f.service.Match(f.ctx, "twin@example.test"); err != nil || res.Status != MatchAmbiguous || res.SubjectID != "" {
		t.Fatalf("Match(twin) = %#v, %v", res, err)
	}
	solo := operator(f, device)
	solo.UserName = "Solo@Example.Test"
	got, err := f.assign(solo)
	if err != nil || !got.Assignment.Verified || *got.Assignment.SubjectID != "solo-subject" {
		t.Fatalf("unique match = %#v, %v", got, err)
	}
	// An enrolment naming a subject the SCIM store never provisioned is unresolved too.
	enrol := Input{DeviceID: f.device(), Source: SourceEnrolment, EnrolmentID: uuid.NewString(), Provider: testIssuer, SubjectID: "ghost"}
	if _, err := f.assign(enrol); !errors.Is(err, ErrUnresolved) {
		t.Fatalf("unknown enrolment subject = %v, want ErrUnresolved", err)
	}
}

func TestSharedAndUnassignedReadAsSuch(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	device := f.device()
	if view := f.view(device); view.Holder != HolderUnassigned || view.Current != nil || view.History == nil {
		t.Fatalf("unassigned view = %#v", view)
	}
	shared := operator(f, device)
	shared.Shared = true
	if _, err := f.assign(shared); err != nil {
		t.Fatal(err)
	}
	view := f.view(device)
	if view.Holder != HolderShared || view.Current == nil || view.Current.Kind != KindShared || view.Current.Verified || view.Current.SubjectID != nil {
		t.Fatalf("shared view = %#v", view)
	}
}

// channel registers an MDM device channel correlated to device with status.
func (f *fixture) channel(device, status string) string {
	f.t.Helper()
	channel := "channel-" + uuid.NewString()
	f.exec(`INSERT INTO mdm_devices(device_channel_id) VALUES($1)`, channel)
	f.exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,$4,$4,'{}'::jsonb,sha256('evidence'),clock_timestamp())`, uuid.NewString(), channel, device, status)
	return channel
}

func (f *fixture) retireChannel(channel string) {
	f.t.Helper()
	tx, err := f.harness.ApplicationPool().Begin(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if err := RetireForMDMChannelTx(f.ctx, tx, channel, nil, time.Now().UTC()); err != nil {
		f.t.Fatalf("RetireForMDMChannelTx() = %v", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		f.t.Fatal(err)
	}
}

func TestRetireForMDMChannelEndsOnlyVerifiedCorrelations(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	verified, heuristic := f.device(), f.device()
	for _, device := range []string{verified, heuristic} {
		in := operator(f, device)
		in.Shared = true
		if _, err := f.assign(in); err != nil {
			t.Fatal(err)
		}
	}
	f.retireChannel(f.channel(heuristic, "high"))
	if view := f.view(heuristic); view.Holder != HolderShared {
		t.Fatalf("a heuristic correlation ended the assignment: %#v", view)
	}
	f.retireChannel(f.channel(verified, "verified"))
	view := f.view(verified)
	if view.Holder != HolderUnassigned || len(view.History) != 1 || *view.History[0].EndReason != "retired" {
		t.Fatalf("verified correlation: %#v, want ended as retired", view)
	}
}

func TestRetireForMDMChannelLocksTheDeviceBeforeEndingAssignments(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	device := f.device()
	shared := operator(f, device)
	shared.Shared = true
	if _, err := f.assign(shared); err != nil {
		t.Fatal(err)
	}
	channel := f.channel(device, "verified")

	retire, err := f.harness.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = retire.Rollback(f.ctx) }()
	if err := RetireForMDMChannelTx(f.ctx, retire, channel, nil, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	// The device row is locked: a competing writer cannot take it.
	probe, err := f.harness.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	var id string
	err = probe.QueryRow(f.ctx, `SELECT id::text FROM managed_endpoints WHERE id=$1 FOR UPDATE NOWAIT`, device).Scan(&id)
	_ = probe.Rollback(f.ctx)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
		t.Fatalf("device row lock probe = %v, want lock_not_available", err)
	}

	// A concurrent assign of the same holder waits, then records a new row; it
	// never reports Unchanged for a row that is ended a moment later.
	type outcome struct {
		result Result
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		result, err := f.service.Assign(f.ctx, shared)
		done <- outcome{result, err}
	}()
	select {
	case got := <-done:
		t.Fatalf("assign finished while retirement held the device lock: %#v", got)
	case <-time.After(500 * time.Millisecond):
	}
	if err := retire.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	got := <-done
	if got.err != nil || got.result.Outcome != OutcomeRecorded {
		t.Fatalf("assign after retirement = %#v, %v; want a recorded replacement", got.result, got.err)
	}
	view := f.view(device)
	if view.Holder != HolderShared || len(view.History) != 1 || *view.History[0].EndReason != "retired" {
		t.Fatalf("after interleaving = %#v, want one live row and the old one retired", view)
	}
}

func TestSameUserAssignUpgradesAnUnverifiedRow(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	device := f.device()
	imported, err := f.assign(Input{DeviceID: device, Source: SourceImport, Provider: testIssuer, SubjectID: "late-subject"})
	if err != nil || imported.Assignment.Verified {
		t.Fatalf("import of an unprovisioned user = %#v, %v; want an unverified row", imported, err)
	}
	f.directoryUser("late-subject", "late@example.test")
	in := operator(f, device)
	in.Provider, in.SubjectID = testIssuer, "late-subject"
	upgraded, err := f.assign(in)
	if err != nil || upgraded.Outcome != OutcomeRecorded || !upgraded.Assignment.Verified {
		t.Fatalf("same user once provisioned = %#v, %v; want a recorded verified row", upgraded, err)
	}
	view := f.view(device)
	if view.Current == nil || view.Current.ID != upgraded.Assignment.ID || len(view.History) != 1 || *view.History[0].EndReason != "reassigned" {
		t.Fatalf("after upgrade = %#v", view)
	}
	again, err := f.assign(in)
	if err != nil || again.Outcome != OutcomeUnchanged {
		t.Fatalf("verified row again = %#v, %v; want unchanged", again, err)
	}
}

// A replaced client under the same issuer gives one provider and subject a
// directory identity in each namespace (#1667). An assignment stays one row,
// named by the active namespace, and the history limit counts assignments.
func TestAReplacedNamespaceKeepsOneRowPerAssignment(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	device := f.device()
	subject := f.directoryUser("alice-subject", "alice@old.example.test")
	in := operator(f, device)
	in.Provider, in.SubjectID = testIssuer, subject
	for range 3 {
		if _, err := f.assign(in); err != nil {
			t.Fatal(err)
		}
		if err := f.service.Retire(f.ctx, device); err != nil {
			t.Fatal(err)
		}
		device = f.device()
		in.DeviceID = device
	}
	assigned, err := f.assign(in)
	if err != nil {
		t.Fatal(err)
	}
	other := operator(f, device)
	other.Provider, other.SubjectID = testIssuer, f.directoryUser("bob-subject", "bob@example.test")
	for i := range 4 {
		next := in
		if i%2 == 0 {
			next = other
		}
		if _, err := f.assign(next); err != nil {
			t.Fatal(err)
		}
	}

	// Replace the namespace as a deployment apply does: the old rows stay as
	// inactive history and the same subjects are provisioned again.
	f.exec(`UPDATE scim_identities SET active=false,deactivated_at=clock_timestamp()`)
	f.exec(`UPDATE oidc_connections SET state='disabled',disabled_at=clock_timestamp()`)
	f.exec(`INSERT INTO oidc_connections (issuer,client_id,client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,jit_enabled,config_revision,config_digest) SELECT issuer,'replacement',client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,false,1,config_digest FROM oidc_connections`)
	if view := f.view(device); view.Current == nil || view.Current.UserName == nil || *view.Current.UserName != "alice@old.example.test" || len(view.History) != 4 {
		t.Fatalf("before the directory is provisioned again = %#v", view)
	}
	for name, subject := range map[string]string{"alice@new.example.test": "alice-subject", "bob@new.example.test": "bob-subject"} {
		user, identity := uuid.NewString(), uuid.NewString()
		f.exec(`WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
			INSERT INTO access_assignments(user_id,role,limited) SELECT id,'operator',false FROM person`, user)
		f.exec(`INSERT INTO oidc_identities(id,connection_id,issuer,subject,user_id) SELECT $1,id,issuer,$2,$3 FROM oidc_connections WHERE state='active'`, identity, subject, user)
		f.exec(`INSERT INTO scim_identities(id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at) VALUES($1,$2,$3,$4,$5,$6,$2,true,clock_timestamp()-interval '1 day',clock_timestamp()-interval '1 day')`, uuid.NewString(), subject, name, user, identity, testIssuer)
	}
	view := f.view(device)
	if view.Current == nil || *view.Current.SubjectID != subject || *view.Current.UserName != "alice@new.example.test" {
		t.Fatalf("current = %#v, want the active namespace's name", view.Current)
	}
	seen := map[string]bool{}
	for _, item := range view.History {
		if seen[item.ID] {
			t.Fatalf("assignment %s is listed twice", item.ID)
		}
		seen[item.ID] = true
	}
	if len(view.History) != 4 || !seen[assigned.Assignment.ID] {
		t.Fatalf("history = %d rows, want the 4 ended assignments of this device", len(view.History))
	}
	limited, err := f.service.Read(f.ctx, device, 3)
	if err != nil || len(limited.History) != 3 || limited.History[0].ID == limited.History[1].ID || limited.History[1].ID == limited.History[2].ID {
		t.Fatalf("limited history = %#v, %v, want 3 distinct assignments", limited.History, err)
	}
}
