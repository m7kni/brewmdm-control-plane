package localadmin_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/localadmin"
	"github.com/micromdm/plist"
)

// More refused rotations than any history window never hide the password the
// Mac relies on, or an earlier one it may still need: the current version,
// its due date and every revealable version are read directly.
func TestStatusNamesTheCurrentPasswordWhateverItsHistory(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	owner := x.session(t, "owner")
	ctx := context.Background()
	enrolment, first := x.created(t, owner)
	x.reportAccounts(t, enrolment, "fleetadmin")
	rotated, err := x.service.RequestRotation(ctx, owner, enrolment, "local-admin-"+uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	x.answer(t, enrolment, decode(t, x.deliver(t, enrolment).Body).CommandUUID, "Acknowledged")
	const refused = 25
	for range refused {
		if _, err = x.service.RequestRotation(ctx, owner, enrolment, "local-admin-"+uuid.NewString()); err != nil {
			t.Fatal(err)
		}
		x.answer(t, enrolment, decode(t, x.deliver(t, enrolment).Body).CommandUUID, "Error")
	}
	status := x.status(t, owner, enrolment)
	if status.CredentialID == nil || *status.CredentialID != rotated.CredentialID || status.RotationDueAt == nil || status.RotationBlock != nil {
		t.Fatalf("%d refused rotations hid the current password: current=%v due=%v block=%v", refused, status.CredentialID, status.RotationDueAt, status.RotationBlock)
	}
	current, ok := credentialState(status, rotated.CredentialID)
	if !ok || current.State != localadmin.StateCurrent || !current.Revealable {
		t.Fatalf("current version not offered for reveal: %+v %v", current, ok)
	}
	earlier, ok := credentialState(status, first)
	if !ok || earlier.State != localadmin.StateSuperseded || !earlier.Revealable {
		t.Fatalf("the superseded creation (a possible secure-token password) was hidden: %+v %v", earlier, ok)
	}
	failed := 0
	for _, c := range status.Credentials {
		if c.State == localadmin.StateFailed {
			failed++
		}
	}
	if failed != localadmin.MaximumListedFailedVersions || len(status.Credentials) != 2+failed {
		t.Fatalf("listed %d versions with %d failed, want the 2 held ones and the newest %d failed", len(status.Credentials), failed, localadmin.MaximumListedFailedVersions)
	}
	if revealed := x.reveal(t, owner, enrolment, rotated.CredentialID); revealed.State != localadmin.StateCurrent {
		t.Fatalf("current version reveal %+v", revealed.State)
	}
}

// A version bound to another enrolment of the same Mac is never read, listed
// or revealed through this enrolment's URL, and nothing is audited under it.
func TestRevealAndStatusAreBoundToTheEnrolmentInTheURL(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	owner := x.session(t, "owner")
	ctx := context.Background()
	enrolment, credential := x.created(t, owner)
	var channel string
	if err := x.h.MigrationPool().QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	user, other := "LOCAL-ADMIN-USER-"+uuid.NewString(), uuid.New()
	x.exec(t, `INSERT INTO mdm_users(user_channel_id,device_channel_id) VALUES($1,$2)`, user, channel)
	x.exec(t, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,user_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2||':'||$3,$2,$3,'user',true,'com.apple.mgmt.test','magic','aa',1)`, other, channel, user)
	x.exec(t, `UPDATE mdm_ade_local_admin_custody SET enrolment_id=$2 WHERE id=$1`, credential, other)
	if _, err := x.service.Reveal(ctx, owner, enrolment, credential, "device_recovery"); !errors.Is(err, localadmin.ErrNotFound) {
		t.Fatalf("another enrolment's version revealed through this enrolment: %v", err)
	}
	status := x.status(t, owner, enrolment)
	if status.CredentialID != nil || len(status.Credentials) != 0 || status.Account != nil {
		t.Fatalf("another enrolment's version described this enrolment: %+v", status)
	}
	var audits int
	if err := x.h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.local-admin.password-revealed'`).Scan(&audits); err != nil || audits != 0 {
		t.Fatalf("reveal audits %d %v", audits, err)
	}
}

// insertDeviceConfigured queues a DeviceConfigured for the enrolment in the
// given queue state, as the check-in producer would have.
func (x *harness) insertDeviceConfigured(t *testing.T, enrolment uuid.UUID, state string) {
	t.Helper()
	command, commandUUID := uuid.New(), uuid.NewString()
	body, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Command": map[string]any{"RequestType": "DeviceConfigured"}})
	if err != nil {
		t.Fatal(err)
	}
	x.exec(t, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'DeviceConfigured',$3,clock_timestamp()+interval '1 day')`, command, commandUUID, body)
	parked := state == "parked"
	x.exec(t, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state,parked_at,park_reason) SELECT $1,$2,$3,COALESCE(MAX(queue_position),0)+1,$4,
  CASE WHEN $5 THEN clock_timestamp() END, CASE WHEN $5 THEN 'synthetic' END FROM mdm_enrolment_queue WHERE enrolment_id=$2`, uuid.New(), enrolment, command, state, parked)
}

// Once DeviceConfigured is queued, in flight or acknowledged the Mac is being
// released from Setup Assistant, so an AccountConfiguration queued now would
// arrive too late and use up the generation's creation. A failed or parked
// DeviceConfigured leaves the Mac waiting, so the creation still queues.
func TestNoAccountConfigurationAfterDeviceConfigured(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	owner := x.session(t, "owner")
	profile := x.profile(t, "macos", true)
	x.put(t, owner, profile, localadmin.Policy{Account: localadmin.Account{ShortName: "fleetadmin", PrimaryAccount: localadmin.PrimaryStandard}, RotationIntervalDays: 30})
	for _, tc := range []struct {
		state  string
		queued bool
	}{{"queued", false}, {"in_flight", false}, {"acknowledged", false}, {"failed", true}, {"parked", true}} {
		enrolment, _ := x.enrol(t, profile, "macos")
		x.insertDeviceConfigured(t, enrolment, tc.state)
		hook := x.prepare(t, enrolment)
		if (hook != nil) != tc.queued {
			t.Fatalf("DeviceConfigured %s: the pre-check sealed=%v, want %v", tc.state, hook != nil, tc.queued)
		}
		if hook != nil && !x.runHook(t, enrolment, hook) {
			t.Fatalf("DeviceConfigured %s: AccountConfiguration not queued", tc.state)
		}
	}
	// A DeviceConfigured queued after the pre-check (by a concurrent
	// TokenUpdate) still stops the creation under the hook's own lock.
	enrolment, _ := x.enrol(t, profile, "macos")
	hook := x.prepare(t, enrolment)
	if hook == nil {
		t.Fatal("the pre-check refused a Mac that can take its account")
	}
	x.insertDeviceConfigured(t, enrolment, "queued")
	if x.runHook(t, enrolment, hook) {
		t.Fatal("AccountConfiguration queued behind a queued DeviceConfigured")
	}
}

// Two Owners open the policy page; one saves. A save made from the other's
// earlier read is refused and changes nothing, whether the profile had no
// policy then or had one at an older revision; a save from the latest read
// goes through and advances the revision by one.
func TestPolicySaveRefusesAStaleRevision(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	a := x.session(t, "owner")
	b := x.session(t, "owner")
	ctx := context.Background()
	profile := x.profile(t, "macos", true)
	key := localadmin.ProfileKey{ServerID: server, ProfileUUID: profile}
	theirs := localadmin.Policy{Account: localadmin.Account{ShortName: "bsadmin", PrimaryAccount: localadmin.PrimaryAdministrator}, RotationIntervalDays: 7}
	mine := localadmin.Policy{Account: localadmin.Account{ShortName: "asadmin", PrimaryAccount: localadmin.PrimaryStandard}, RotationIntervalDays: 30}
	read := func() localadmin.ProfilePolicy {
		t.Helper()
		policies, err := x.service.ListPolicies(ctx, a)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range policies.Profiles {
			if p.ProfileUUID == profile {
				return p
			}
		}
		t.Fatal("profile not listed")
		return localadmin.ProfilePolicy{}
	}
	if before := read(); before.Revision != 0 || before.Policy != nil {
		t.Fatalf("a profile without a policy reads revision %d", before.Revision)
	}
	saved, err := x.service.PutPolicy(ctx, b, key, theirs, 0)
	if err != nil || saved.Revision != 1 {
		t.Fatalf("first save %+v %v", saved, err)
	}
	if _, err = x.service.PutPolicy(ctx, a, key, mine, 0); !errors.Is(err, localadmin.ErrConflict) {
		t.Fatalf("a save made before another Owner's first save was not refused: %v", err)
	}
	if after := read(); after.Revision != 1 || after.Policy == nil || after.Policy.ShortName != "bsadmin" {
		t.Fatalf("a refused save changed the policy: %+v", after.Policy)
	}
	again, err := x.service.PutPolicy(ctx, a, key, mine, 1)
	if err != nil || again.Revision != 2 {
		t.Fatalf("save from the latest read %+v %v", again, err)
	}
	if _, err = x.service.PutPolicy(ctx, b, key, theirs, 1); !errors.Is(err, localadmin.ErrConflict) {
		t.Fatalf("a save from an older revision was not refused: %v", err)
	}
	if final := read(); final.Revision != 2 || final.Policy.ShortName != "asadmin" {
		t.Fatalf("final policy %+v revision %d", final.Policy, final.Revision)
	}
	var audits int
	if err = x.h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.local-admin.policy-saved' AND data->>'profileUuid'=$1`, profile).Scan(&audits); err != nil || audits != 2 {
		t.Fatalf("policy audits %d %v, want one per saved revision", audits, err)
	}
}

// An open change on the Mac (here a live rotation of the account an earlier
// generation created, on a Mac re-enrolled without a wipe) is never collided
// with: the creation is skipped instead of failing the TokenUpdate on the
// one-open-change index.
func TestAccountConfigurationNeverCollidesWithAnOpenChange(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	owner := x.session(t, "owner")
	ctx := context.Background()
	enrolment, _ := x.created(t, owner)
	var channel string
	if err := x.h.MigrationPool().QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	x.exec(t, `UPDATE mdm_devices SET authentication_generation=$2 WHERE device_channel_id=$1`, channel, uuid.New())
	x.exec(t, `DELETE FROM mdm_enrolment_queue WHERE enrolment_id=$1`, enrolment)
	x.reportAccounts(t, enrolment, "fleetadmin")
	if _, err := x.service.RequestRotation(ctx, owner, enrolment, "local-admin-"+uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	if x.queueCreation(t, enrolment) {
		t.Fatal("AccountConfiguration queued while a change is open")
	}
}

// Every macOS ADE profile is listed: a profile's policy is never hidden
// behind a fixed window, however many profiles sort before it.
func TestPolicyReadHidesNoProfile(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	owner := x.session(t, "owner")
	x.exec(t, `INSERT INTO mdm_ade_profiles(server_id,profile_uuid,platform,os_major,os_minor,definition)
SELECT $1, 'A'||lpad(i::text,31,'0'), 'macos', 15, 0, '{"profile_name":"Synthetic","await_device_configured":true}'::jsonb FROM generate_series(1,256) AS i`, server)
	last := "Z" + strings.ToUpper(strings.ReplaceAll(uuid.NewString(), "-", ""))[:31]
	x.exec(t, `INSERT INTO mdm_ade_profiles(server_id,profile_uuid,platform,os_major,os_minor,definition) VALUES($1,$2,'macos',15,0,'{"profile_name":"Last","await_device_configured":true}'::jsonb)`, server, last)
	x.put(t, owner, last, localadmin.Policy{Account: localadmin.Account{ShortName: "fleetadmin", PrimaryAccount: localadmin.PrimaryStandard}, RotationIntervalDays: 30})
	read, err := x.service.ListPolicies(context.Background(), owner)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range read.Profiles {
		found = found || p.ProfileUUID == last && p.Policy != nil
	}
	if !found || len(read.Profiles) != 257 {
		t.Fatalf("listed %d of 257 profiles; the one holding a policy listed=%v", len(read.Profiles), found)
	}
}

// Every Mac that will not get the managed administrator because it already
// reports an account with the managed short name is listed, in the policy
// read and in the save's answer.
func TestPolicyReadHidesNoConflict(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	owner := x.session(t, "owner")
	ctx := context.Background()
	profile := x.profile(t, "macos", true)
	policy := localadmin.Policy{Account: localadmin.Account{ShortName: "fleetadmin", PrimaryAccount: localadmin.PrimaryStandard}, RotationIntervalDays: 30}
	x.put(t, owner, profile, policy)
	const conflicting = 101
	for i := range conflicting {
		enrolment, channel := x.enrol(t, "", "macos")
		var serial string
		if err := x.h.MigrationPool().QueryRow(ctx, `SELECT serial_number FROM mdm_devices WHERE device_channel_id=$1`, channel).Scan(&serial); err != nil {
			t.Fatal(err)
		}
		x.exec(t, `INSERT INTO mdm_ade_devices(server_id,serial_number,document,effective_second,effective_nanosecond,deleted) VALUES($1,$2,jsonb_build_object('profile_uuid',$3::text,'profile_status','assigned'),1,0,false)`, server, serial, profile)
		command := uuid.New()
		x.exec(t, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'UserList','x',clock_timestamp()+interval '1 day')`, command, uuid.NewString())
		x.exec(t, `INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at) VALUES($1,$2,'UserList',$3,to_jsonb('fleetadmin'::text),clock_timestamp())`, enrolment, command, fmt.Sprintf("UserList/Users/%d/UserName", i%3))
	}
	read, err := x.service.ListPolicies(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range read.Profiles {
		if p.ProfileUUID == profile && len(p.Conflicts) != conflicting {
			t.Fatalf("the policy read listed %d conflicting Macs, want %d", len(p.Conflicts), conflicting)
		}
	}
	saved := x.put(t, owner, profile, policy)
	if len(saved.Conflicts) != conflicting {
		t.Fatalf("the save listed %d conflicting Macs, want %d", len(saved.Conflicts), conflicting)
	}
}
