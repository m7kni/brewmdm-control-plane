package main

import (
	"bytes"
	"encoding/base64"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/policy/policykeytest"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/micromdm/plist"
)

// createPolicyKey makes the first policy signing key, as the first enrolment does.
func (f rolloutFixture) createPolicyKey(t *testing.T) {
	t.Helper()
	if err := appschema.BindPublicOrigin(f.ctx, f.h.MigrationPool(), splitConsoleOrigin); err != nil {
		t.Fatal(err)
	}
	keys, err := policy.NewStaticWrappingKeyProvider(1, bytes.Repeat([]byte{0x2a}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(f.ctx, f.h.ApplicationPool(), func(tx pgx.Tx) error {
		_, err := policy.NewService(nil, keys, nil).LockEnrollmentPolicyCommitment(f.ctx, tx)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// trustCommands is how many trust profiles the server ever queued for a Mac.
func (f rolloutFixture) trustCommands(t *testing.T, mac enrolledMac) int {
	t.Helper()
	return f.count(t, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 WHERE q.enrolment_id=$1 AND c.request_type='InstallProfile' AND c.raw_payload<>'BREWMDM-SEALED:InstallProfile'::bytea`, mac.enrolment)
}

func readTrust(t *testing.T, profile []byte) (identifier string, epoch uint64, publicKey, origin string) {
	t.Helper()
	var value struct {
		PayloadIdentifier string
		PayloadContent    []struct {
			PolicyTrust struct {
				KeyEpoch  uint64 `plist:"keyEpoch"`
				PublicKey string `plist:"publicKey"`
				Origin    string `plist:"origin"`
			}
		}
	}
	if err := plist.Unmarshal(profile, &value); err != nil || len(value.PayloadContent) != 2 {
		t.Fatalf("profile = %+v, %v", value, err)
	}
	pin := value.PayloadContent[0].PolicyTrust
	return value.PayloadIdentifier, pin.KeyEpoch, pin.PublicKey, pin.Origin
}

func TestTheTrustProfileReachesAMacBeforeItsEnrolmentProfile(t *testing.T) {
	f := newRolloutFixture(t)
	mac := f.seedMac(t, true, true)
	f.installAgent(t, mac)
	f.createPolicyKey(t)
	f.sweep(t)
	f.sweep(t)
	enrolment := f.only(t, mac, "queued", "")

	first, err := f.queue.ReportAndNext(f.ctx, mac.enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil || first.Command == nil || first.Command.RequestType != "InstallProfile" {
		t.Fatalf("first command = %+v, %v", first.Command, err)
	}
	var command struct{ Command struct{ Payload []byte } }
	if err := plist.Unmarshal(first.Body, &command); err != nil {
		t.Fatal(err)
	}
	var key []byte
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT public_key FROM policy_signing_roots WHERE state='active'`).Scan(&key); err != nil {
		t.Fatal(err)
	}
	identifier, epoch, publicKey, origin := readTrust(t, command.Command.Payload)
	if identifier != "app.brewmdm.agent-trust" || epoch != 1 || publicKey != base64.RawURLEncoding.EncodeToString(key) || origin != "https://devices.example.test" {
		t.Fatalf("trust profile = %s epoch %d origin %s", identifier, epoch, origin)
	}
	second, err := f.queue.ReportAndNext(f.ctx, mac.enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: first.Command.UUID})
	if err != nil || second.Command == nil || second.Command.UUID != enrolment.command.String() {
		t.Fatalf("second command = %+v, %v; want the enrolment profile", second.Command, err)
	}

	// The rollout setting goes off: the enrolment profile is removed, the trust
	// profile is not.
	f.exec(t, `UPDATE mdm_agent_rollout_deliveries SET state='closed',close_reason='policy-off',settled_at=clock_timestamp() WHERE enrolment_id=$1`, mac.enrolment)
	f.exec(t, `DELETE FROM device_group_enrolment_membership_spans WHERE enrolment_id=$1`, mac.enrolment)
	f.sweep(t)
	if got := f.count(t, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='RemoveProfile' AND position('app.brewmdm.agent-trust'::bytea IN c.raw_payload)>0`, mac.enrolment); got != 0 {
		t.Fatal("the sweep removed the trust profile")
	}
	if got := f.count(t, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='RemoveProfile'`, mac.enrolment); got != 1 {
		t.Fatalf("enrolment profile removals = %d, want one", got)
	}
}

func TestTheTrustProfileIsSentAgainOnlyWhenSomethingChanged(t *testing.T) {
	f := newRolloutFixture(t)
	mac := f.seedMac(t, true, true)
	f.sweep(t)
	if got := f.trustCommands(t, mac); got != 0 {
		t.Fatalf("%d trust profiles before there is a key", got)
	}
	f.createPolicyKey(t)
	want := func(count int, why string) {
		t.Helper()
		f.sweep(t)
		f.sweep(t)
		if got := f.trustCommands(t, mac); got != count {
			t.Fatalf("%s: %d trust profiles, want %d", why, got, count)
		}
	}
	settle := func(state string) {
		t.Helper()
		f.exec(t, `UPDATE mdm_enrolment_queue SET state=$2 WHERE enrolment_id=$1 AND state='queued'`, mac.enrolment, state)
	}
	want(1, "first")
	settle("acknowledged")
	want(1, "acknowledged")
	policykeytest.Replace(f.ctx, t, f.h.ApplicationPool())
	want(2, "after a change of key")
	settle("failed")
	want(2, "just refused")
	f.exec(t, `UPDATE mdm_agent_trust_deliveries SET sent_at=sent_at-interval '2 days'`)
	want(3, "refused two days ago")
	settle("acknowledged")
	f.exec(t, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, mac.channel)
	want(4, "after a new MDM enrolment")
}

// A Mac keeps the profile when it leaves the rollout, so it must still hear of a
// change of key.
func TestTheTrustProfileFollowsAKeyChangeAfterTheMacLeavesTheRollout(t *testing.T) {
	f := newRolloutFixture(t)
	mac := f.seedMac(t, true, true)
	f.createPolicyKey(t)
	want := func(count int, why string) {
		t.Helper()
		f.sweep(t)
		f.sweep(t)
		if got := f.trustCommands(t, mac); got != count {
			t.Fatalf("%s: %d trust profiles, want %d", why, got, count)
		}
	}
	want(1, "in the rollout")
	f.exec(t, `UPDATE mdm_enrolment_queue SET state='acknowledged' WHERE enrolment_id=$1 AND state='queued'`, mac.enrolment)
	f.exec(t, `DELETE FROM device_group_enrolment_membership_spans WHERE enrolment_id=$1`, mac.enrolment)
	want(1, "after it left the rollout")
	policykeytest.Replace(f.ctx, t, f.h.ApplicationPool())
	want(2, "after a change of key outside the rollout")
}

func TestTheTrustProfileGoesOnlyToManagedMacsWithAnAgent(t *testing.T) {
	f := newRolloutFixture(t)
	f.createPolicyKey(t)
	linked := f.seedMacOutsideRollout(t, false, true)
	noAgent := f.seedMacOutsideRollout(t, true, true)
	phone, person, noRight := f.seedMac(t, true, true), f.seedMac(t, true, true), f.seedMac(t, true, true)
	agent := f.seedAgent(t, "Linked agent", "SYNTHETIC-LINKED")
	f.exec(t, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
 VALUES($1,$2,$3,'verified','verified','{}',sha256('fixture'::bytea),clock_timestamp())`, uuid.New(), linked.channel, agent)
	f.exec(t, `UPDATE mdm_devices SET platform='ios',model_family='iPhone' WHERE device_channel_id=$1`, phone.channel)
	f.exec(t, `UPDATE mdm_enrolments SET enrolment_type='user-enrollment-device' WHERE id=$1`, person.enrolment)
	f.exec(t, `UPDATE mdm_issued_access_rights SET rights_mask=1 WHERE enrolment_id=$1`, noRight.enrolment)
	f.sweep(t)
	for name, test := range map[string]struct {
		mac  enrolledMac
		want int
	}{"a Mac with a linked agent": {linked, 1}, "a Mac with no agent": {noAgent, 0}, "a phone": {phone, 0}, "a personal enrolment": {person, 0}, "a Mac that takes no profiles": {noRight, 0}} {
		if got := f.trustCommands(t, test.mac); got != test.want {
			t.Errorf("%s got %d trust profiles, want %d", name, got, test.want)
		}
	}

	downloaded, err := f.service.TrustProfile(f.ctx, f.session)
	if err != nil {
		t.Fatal(err)
	}
	if identifier, epoch, _, _ := readTrust(t, downloaded); identifier != "app.brewmdm.agent-trust" || epoch != 1 {
		t.Fatalf("download = %s epoch %d", identifier, epoch)
	}
	if _, err := f.service.TrustProfile(f.ctx, auth.Session{}); err == nil {
		t.Fatal("the profile was served without a session")
	}
}
