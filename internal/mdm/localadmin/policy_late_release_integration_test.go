package localadmin_test

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/localadmin"
)

// The policy read counts a Mac released from Setup Assistant before the policy
// existed, and only on positive evidence in its current Authenticate
// generation. Every other no-create case is left out.
func TestPolicyReadCountsOnlyMacsReleasedBeforeThePolicyExisted(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	owner := x.session(t, "owner")
	ctx := context.Background()
	profile := x.profile(t, "macos", true)
	other := x.profile(t, "macos", true)
	policy := localadmin.Policy{Account: localadmin.Account{ShortName: "fleetadmin", PrimaryAccount: localadmin.PrimaryStandard}, RotationIntervalDays: 30}

	// mac enrols under the profile, optionally with an ADE assignment record.
	mac := func(under string, status *string) (uuid.UUID, string) {
		t.Helper()
		enrolment, channel := x.enrol(t, under, "macos")
		var serial string
		if err := x.h.MigrationPool().QueryRow(ctx, `SELECT serial_number FROM mdm_devices WHERE device_channel_id=$1`, channel).Scan(&serial); err != nil {
			t.Fatal(err)
		}
		x.exec(t, `INSERT INTO mdm_ade_devices(server_id,serial_number,document,effective_second,effective_nanosecond,deleted)
VALUES($1,$2,jsonb_strip_nulls(jsonb_build_object('profile_uuid',$3::text,'profile_status',$4::text)),1,0,false)`, server, serial, under, status)
		return enrolment, channel
	}
	assigned, empty := "assigned", "empty"

	// Released before the other profile's policy existed: counted there.
	lateOne, _ := mac(profile, &assigned)
	x.insertDeviceConfigured(t, lateOne, "acknowledged")
	lateTwo, _ := mac(profile, &assigned)
	x.insertDeviceConfigured(t, lateTwo, "queued")
	// Excluded: the generation began after the release (older generation).
	staleGeneration, channel := mac(profile, &assigned)
	x.insertDeviceConfigured(t, staleGeneration, "acknowledged")
	x.exec(t, `UPDATE mdm_devices SET authentication_generation=$2 WHERE device_channel_id=$1`, channel, uuid.New())
	// Excluded: the generation start is not recorded.
	unknownStart, channel := mac(profile, &assigned)
	x.insertDeviceConfigured(t, unknownStart, "acknowledged")
	x.exec(t, `DELETE FROM mdm_activation_lock_authentications WHERE device_channel_id=$1`, channel)
	// Excluded: no longer assigned the profile.
	unassigned, _ := mac(profile, &empty)
	x.insertDeviceConfigured(t, unassigned, "acknowledged")
	// Excluded: the release failed, so the Mac is still waiting.
	failed, _ := mac(profile, &assigned)
	x.insertDeviceConfigured(t, failed, "failed")
	// Excluded: ordinary no-create, never released.
	_, _ = mac(profile, &assigned)
	// Excluded: it already has its account for this generation.
	created, _ := mac(profile, &assigned)
	x.insertDeviceConfigured(t, created, "acknowledged")
	x.exec(t, `INSERT INTO mdm_ade_local_admin_custody(id,device_channel_id,enrolment_id,authentication_generation,operation,state,command_id,server_id,profile_uuid,
  admin_short_name,admin_hidden,primary_account,rotation_interval_days,dek_generation,aad_version,nonce,ciphertext,tag,requested_at,updated_at)
SELECT $1,e.device_channel_id,e.id,d.authentication_generation,'create','pending',c.id,$3,$4,'fleetadmin',false,'standard',30,1,1,decode(repeat('00',12),'hex'),'\x00',decode(repeat('00',16),'hex'),now(),now()
FROM mdm_enrolments e JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id, LATERAL (SELECT id FROM mdm_commands ORDER BY created_at DESC LIMIT 1) c WHERE e.id=$2`, uuid.New(), created, server, profile)
	// Excluded: another profile with no release at all.
	_, _ = mac(other, &assigned)

	x.put(t, owner, profile, policy)
	x.put(t, owner, other, policy)

	count := func(label string, p localadmin.ProfilePolicy, want int) {
		t.Helper()
		if p.LateReleaseCount != want {
			t.Errorf("%s: late count %d, want %d", label, p.LateReleaseCount, want)
		}
	}
	read, err := x.service.ListPolicies(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range read.Profiles {
		switch p.ProfileUUID {
		case profile:
			count("read", p, 2)
		case other:
			count("read other", p, 0)
		}
	}
	// A save made under an existing policy (revision 2) can no longer say the
	// policy was absent at the release, so nothing is counted.
	count("save revision 2", x.put(t, owner, profile, policy), 0)
}

// A Mac released under an existing policy is not late, even with no account.
func TestPolicyReadDoesNotCountAMacReleasedAfterThePolicy(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	owner := x.session(t, "owner")
	profile := x.profile(t, "macos", true)
	x.put(t, owner, profile, localadmin.Policy{Account: localadmin.Account{ShortName: "fleetadmin", PrimaryAccount: localadmin.PrimaryStandard}, RotationIntervalDays: 30})
	enrolment, channel := x.enrol(t, profile, "macos")
	var serial string
	if err := x.h.MigrationPool().QueryRow(context.Background(), `SELECT serial_number FROM mdm_devices WHERE device_channel_id=$1`, channel).Scan(&serial); err != nil {
		t.Fatal(err)
	}
	x.exec(t, `INSERT INTO mdm_ade_devices(server_id,serial_number,document,effective_second,effective_nanosecond,deleted) VALUES($1,$2,jsonb_build_object('profile_uuid',$3::text,'profile_status','assigned'),1,0,false)`, server, serial, profile)
	x.insertDeviceConfigured(t, enrolment, "acknowledged")
	read, err := x.service.ListPolicies(context.Background(), owner)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range read.Profiles {
		if p.ProfileUUID == profile && p.LateReleaseCount != 0 {
			t.Fatalf("a Mac released after the policy was counted: %d", p.LateReleaseCount)
		}
	}
}
