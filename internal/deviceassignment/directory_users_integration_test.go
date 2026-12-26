package deviceassignment

import (
	"errors"
	"testing"

	"github.com/google/uuid"
)

func (f *fixture) people(search string) []DirectoryUser {
	f.t.Helper()
	people, err := ListDirectoryUsers(f.ctx, f.harness.ApplicationPool(), search, "", 10)
	if err != nil {
		f.t.Fatalf("ListDirectoryUsers(%q) = %v", search, err)
	}
	return people
}

func (f *fixture) person(id string) DirectoryUser {
	f.t.Helper()
	person, err := ReadDirectoryUser(f.ctx, f.harness.ApplicationPool(), id)
	if err != nil {
		f.t.Fatalf("ReadDirectoryUser(%s) = %v", id, err)
	}
	return person
}

func (f *fixture) devices(person DirectoryUser) []DirectoryUserDevice {
	f.t.Helper()
	devices, err := ListDirectoryUserDevices(f.ctx, f.harness.ApplicationPool(), person, nil, 10)
	if err != nil {
		f.t.Fatalf("ListDirectoryUserDevices() = %v", err)
	}
	return devices
}

func (f *fixture) give(device, subject string) {
	f.t.Helper()
	in := operator(f, device)
	in.Provider, in.SubjectID = testIssuer, subject
	if _, err := f.assign(in); err != nil {
		f.t.Fatalf("assign %s = %v", subject, err)
	}
}

func (f *fixture) displayName(subject, name, source string) {
	f.t.Helper()
	var by any
	if source == "owner-maintained" {
		by = f.actor
	}
	f.exec(`UPDATE users SET display_name=$2,display_name_source=$3,display_name_updated_at=clock_timestamp(),display_name_updated_by_user_id=$4::uuid WHERE id=(SELECT user_id FROM oidc_identities WHERE subject=$1)`, subject, name, source, by)
}

func TestRenamingADirectoryUserKeepsTheirDevices(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	device := f.device()
	alice := f.directoryUser("alice-subject", "alice@example.test")
	f.displayName(alice, "Alice Adams", "scim")
	f.give(device, alice)
	before := f.people("")
	if len(before) != 1 || *before[0].UserName != "alice@example.test" || *before[0].DisplayName != "Alice Adams" || before[0].CurrentDevices != 1 {
		t.Fatalf("before the rename = %#v", before)
	}

	f.exec(`UPDATE scim_identities SET user_name='alice.baker@example.test' WHERE oidc_subject=$1`, alice)
	f.displayName(alice, "Alice Baker", "scim")

	after := f.person(before[0].ID)
	if after.ID != before[0].ID || *after.UserName != "alice.baker@example.test" || *after.DisplayName != "Alice Baker" {
		t.Fatalf("after the rename = %#v", after)
	}
	if devices := f.devices(after); len(devices) != 1 || devices[0].DeviceID != device || devices[0].EndedAt != nil {
		t.Fatalf("devices after the rename = %#v", devices)
	}
	view := f.view(device)
	if view.Current == nil || view.Current.DirectoryUserID == nil || *view.Current.DirectoryUserID != before[0].ID || *view.Current.DisplayName != "Alice Baker" {
		t.Fatalf("device record after the rename = %#v", view.Current)
	}
}

func TestUsersWithOneDisplayNameStayDistinct(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	first, second := f.device(), f.device()
	one := f.directoryUser("sam-one", "sam.one@example.test")
	two := f.directoryUser("sam-two", "sam.two@example.test")
	f.displayName(one, "Sam Smith", "scim")
	f.displayName(two, "Sam Smith", "scim")
	f.give(first, one)
	f.give(second, two)

	people := f.people("sam smith")
	if len(people) != 2 || people[0].ID == people[1].ID {
		t.Fatalf("people = %#v, want two", people)
	}
	want := map[string]string{one: first, two: second}
	for _, person := range people {
		devices := f.devices(f.person(person.ID))
		if len(devices) != 1 || devices[0].DeviceID != want[person.SubjectID] || person.CurrentDevices != 1 {
			t.Fatalf("%s holds %#v, want only %s", person.SubjectID, devices, want[person.SubjectID])
		}
	}
	// A page boundary between two equal names loses and repeats no one.
	page, err := ListDirectoryUsers(f.ctx, f.harness.ApplicationPool(), "sam smith", "", 1)
	if err != nil || len(page) != 1 {
		t.Fatalf("first page = %#v, %v", page, err)
	}
	rest, err := ListDirectoryUsers(f.ctx, f.harness.ApplicationPool(), "sam smith", page[0].ID, 10)
	if err != nil || len(rest) != 1 || rest[0].ID == page[0].ID {
		t.Fatalf("second page = %#v, %v; want the other one", rest, err)
	}
}

func TestDirectoryUserDevicesListsCurrentThenEarlierOnes(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	alice := f.directoryUser("alice-subject", "alice@example.test")
	bob := f.directoryUser("bob-subject", "bob@example.test")
	kept, moved, gone := f.device(), f.device(), f.device()
	f.give(kept, alice)
	f.give(moved, alice)
	f.give(moved, bob)
	f.give(gone, alice)
	if err := f.service.Retire(f.ctx, gone); err != nil {
		t.Fatal(err)
	}
	f.exec(`UPDATE managed_endpoints SET status='revoked',revoked_at=now(),retired_at=now(),retired_by_owner_user_id=$2 WHERE id=$1`, gone, f.actor)

	person := f.people("alice")[0]
	if person.CurrentDevices != 1 {
		t.Fatalf("current devices = %d, want 1", person.CurrentDevices)
	}
	devices := f.devices(person)
	if len(devices) != 3 || devices[0].DeviceID != kept || devices[0].EndedAt != nil || devices[0].Source != SourceManual || !devices[0].Verified {
		t.Fatalf("devices = %#v, want the current one first", devices)
	}
	if devices[1].DeviceID != gone || *devices[1].EndReason != "retired" || !devices[1].DeviceRetired {
		t.Fatalf("retired device = %#v", devices[1])
	}
	if devices[2].DeviceID != moved || *devices[2].EndReason != "reassigned" || devices[2].DeviceRetired || devices[2].DeviceName != "Assignment test Mac "+moved {
		t.Fatalf("reassigned device = %#v", devices[2])
	}
	for i := range devices {
		after := DevicePosition{Current: devices[i].EndedAt == nil, StartedAt: devices[i].StartedAt, ID: devices[i].ID}
		rest, err := ListDirectoryUserDevices(f.ctx, f.harness.ApplicationPool(), person, &after, 10)
		if err != nil || len(rest) != len(devices)-i-1 || len(rest) > 0 && rest[0].ID != devices[i+1].ID {
			t.Fatalf("after row %d = %#v, %v", i, rest, err)
		}
	}
}

func TestOnlyPeopleWithADeviceAreListed(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	alice := f.directoryUser("alice-subject", "alice@example.test")
	f.displayName(alice, "Typed by an owner", "owner-maintained")
	f.directoryUser("idle-subject", "idle@example.test")
	f.give(f.device(), alice)
	unmatched := operator(f, f.device())
	unmatched.Source, unmatched.ActorUserID = SourceImport, ""
	unmatched.Provider, unmatched.SubjectID = testIssuer, "nobody-subject"
	if _, err := f.assign(unmatched); err != nil {
		t.Fatal(err)
	}

	people := f.people("")
	if len(people) != 1 || people[0].SubjectID != alice || people[0].DirectoryActive == nil || !*people[0].DirectoryActive {
		t.Fatalf("people = %#v, want only the holder", people)
	}
	if people[0].DisplayName != nil {
		t.Fatalf("display name = %q, want none: an owner typed it", *people[0].DisplayName)
	}
	var idle string
	if err := f.harness.ApplicationPool().QueryRow(f.ctx, `SELECT id::text FROM oidc_identities WHERE subject='idle-subject'`).Scan(&idle); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{idle, uuid.NewString()} {
		if _, err := ReadDirectoryUser(f.ctx, f.harness.ApplicationPool(), id); !errors.Is(err, ErrNotFound) {
			t.Fatalf("ReadDirectoryUser(%s) = %v, want ErrNotFound", id, err)
		}
	}
	for search, want := range map[string]int{"ALICE@": 1, "alice-subject": 1, "alice-sub": 0, "%": 0, "a_ice": 0, "idle": 0} {
		if got := f.people(search); len(got) != want {
			t.Errorf("search %q found %d, want %d", search, len(got), want)
		}
	}

	f.exec(`UPDATE scim_identities SET active=false,deactivated_at=clock_timestamp() WHERE oidc_subject=$1`, alice)
	if person := f.person(people[0].ID); person.DirectoryActive == nil || *person.DirectoryActive {
		t.Fatalf("deactivated person = %#v, want inactive and still listed", person)
	}
}

func TestAReplacedNamespaceKeepsTheLinkToAPerson(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	device := f.device()
	alice := f.directoryUser("alice-subject", "alice@old.example.test")
	f.give(device, alice)
	old := f.people("")[0].ID

	f.exec(`UPDATE scim_identities SET active=false,deactivated_at=clock_timestamp()`)
	f.exec(`UPDATE oidc_connections SET state='disabled',disabled_at=clock_timestamp()`)
	f.exec(`INSERT INTO oidc_connections (issuer,client_id,client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,jit_enabled,config_revision,config_digest) SELECT issuer,'replacement',client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,false,1,config_digest FROM oidc_connections`)
	user, identity := uuid.NewString(), uuid.NewString()
	f.exec(`WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'operator',false FROM person`, user)
	f.exec(`INSERT INTO oidc_identities(id,connection_id,issuer,subject,user_id) SELECT $1,id,issuer,$2,$3 FROM oidc_connections WHERE state='active'`, identity, alice, user)
	f.exec(`INSERT INTO scim_identities(id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at) VALUES($1,$2,'alice@new.example.test',$3,$4,$5,$2,true,clock_timestamp(),clock_timestamp())`, uuid.NewString(), alice, user, identity, testIssuer)

	people := f.people("")
	if len(people) != 1 || people[0].ID != identity || *people[0].UserName != "alice@new.example.test" || people[0].CurrentDevices != 1 {
		t.Fatalf("people = %#v, want one person under the active namespace", people)
	}
	if person := f.person(old); person.ID != identity {
		t.Fatalf("the earlier link opens %#v, want %s", person, identity)
	}
	if view := f.view(device); view.Current == nil || *view.Current.DirectoryUserID != identity {
		t.Fatalf("device record = %#v, want the same identity", view.Current)
	}

	// The display links can follow a namespace change. Targeting provenance
	// must not: only an explicit reassignment pins the new exact identity.
	input := operator(f, device)
	input.UserName = "alice@new.example.test"
	result, err := f.assign(input)
	if err != nil || result.Outcome != OutcomeRecorded {
		t.Fatalf("explicit assignment in the replacement namespace: outcome %q, err %v", result.Outcome, err)
	}
	var live, historical string
	if err := f.harness.ApplicationPool().QueryRow(f.ctx, `SELECT
		(SELECT oidc_identity_id::text FROM device_directory_assignments WHERE device_id=$1 AND ended_at IS NULL),
		(SELECT oidc_identity_id::text FROM device_directory_assignments WHERE device_id=$1 AND ended_at IS NOT NULL)`, device).
		Scan(&live, &historical); err != nil || live != identity || historical != old {
		t.Fatal("the new assignment did not pin the replacement identity or rewrote the earlier link")
	}
}
