package servicecert_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/micromdm/plist"

	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/servicecert"
)

type mdmResult = mdmcommand.Result

// enrolUser seeds one enabled macOS user channel on deviceChannel. shortName
// empty leaves the user record without one.
func (f *fixture) enrolUser(t *testing.T, deviceChannel, userChannel, shortName string) uuid.UUID {
	t.Helper()
	id := uuid.New()
	pool := f.h.ApplicationPool()
	var name any = shortName
	if shortName == "" {
		name = nil
	}
	if _, err := pool.Exec(f.ctx, `INSERT INTO mdm_users(user_channel_id,device_channel_id,short_name,long_name) VALUES($1,$2,$3,'Example User')`, userChannel, deviceChannel, name); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(f.ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,user_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex) VALUES($1,$2||':'||$3,$2,$3,'user',true,1,'topic','magic','bb')`, id, deviceChannel, userChannel); err != nil {
		t.Fatal(err)
	}
	return id
}

func userSettings() servicecert.Settings {
	settings := settings()
	settings.Channel = servicecert.ChannelUser
	settings.Subject = []servicecert.SubjectAttribute{{Type: "CN", Value: "{{user_short_name}}"}}
	settings.SubjectAltName = servicecert.SubjectAltName{DNSName: "{{user_short_name}}.users.example.test"}
	settings.SoleManagementRoute = false
	settings.VPN = nil
	return settings
}

func (f *fixture) queued(t *testing.T, enrolment uuid.UUID) int {
	t.Helper()
	var count int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='InstallProfile'`, enrolment).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

// #1601 AC1, AC4: a user-channel configuration delivered to a Mac goes to its
// user channel, with the user's values and into the user's keychain. A Mac
// with no user channel is refused with that reason; an iPhone, User
// Enrollment and a channel that does not match the configuration are not
// targets; a Mac with several user channels needs the one named.
func TestUserChannelDeliveryEligibility(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	mac := f.enrol(t, "mac-user-channel", "macos", "Mac", "macOS")
	user := f.enrolUser(t, "mac-user-channel", "user-alex", "alex")
	if _, err := f.service.Save(f.ctx, f.owner, "user-identity", servicecert.Input{Settings: userSettings(), Challenge: []byte(canary)}); err != nil {
		t.Fatal(err)
	}
	delivery, err := f.service.Deliver(f.ctx, f.owner, "user-identity", mac.String(), false)
	if err != nil || delivery.EnrolmentID != user.String() || delivery.Channel != servicecert.ChannelUser || delivery.DeviceEnrolmentID != mac.String() || delivery.State != servicecert.StateInstallPending {
		t.Fatalf("user-channel delivery = %+v, %v", delivery, err)
	}
	if f.queued(t, mac) != 0 || f.queued(t, user) != 1 {
		t.Fatalf("queued on device %d, on user %d", f.queued(t, mac), f.queued(t, user))
	}
	commandUUID, profile := f.deliver(t, user)
	scep := profile.payload(t, "com.apple.security.scep")["PayloadContent"].(map[string]any)
	if subject := scep["Subject"].([]any)[0].([]any)[0].([]any); subject[1] != "alex" {
		t.Fatalf("subject %v", subject)
	}
	reply, err := f.queue.ReportAndNext(f.ctx, user, resultFor(commandUUID, "Acknowledged"))
	if err != nil || reply.Command != nil {
		t.Fatalf("acknowledge = %+v, %v", reply, err)
	}
	if state := f.state(t, user); state.State != servicecert.StateInstalled || state.Channel != servicecert.ChannelUser {
		t.Fatalf("installed state = %+v", state)
	}

	// A Mac with no user channel is refused with that reason.
	lonely := f.enrol(t, "mac-no-user", "macos", "Mac", "macOS")
	if _, err := f.service.Deliver(f.ctx, f.owner, "user-identity", lonely.String(), false); !errors.Is(err, servicecert.ErrNoUserChannel) {
		t.Fatalf("Mac without a user channel = %v", err)
	}
	// A checked-out user channel is not current.
	gone := f.enrol(t, "mac-gone-user", "macos", "Mac", "macOS")
	goneUser := f.enrolUser(t, "mac-gone-user", "user-gone", "gone")
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_enrolments SET checked_out=true WHERE id=$1`, goneUser); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, "user-identity", gone.String(), false); !errors.Is(err, servicecert.ErrNoUserChannel) {
		t.Fatalf("Mac whose user checked out = %v", err)
	}
	// An iPhone and a User Enrollment device are never user-channel targets.
	phone := f.enrolDevice(t, "iphone-user", "ios", "iPhone", "device", true)
	byod := f.enrolDevice(t, "mac-byod", "macos", "Mac", "user-enrollment-device", nil)
	for name, id := range map[string]uuid.UUID{"iPhone": phone, "User Enrollment": byod} {
		if _, err := f.service.Deliver(f.ctx, f.owner, "user-identity", id.String(), false); !errors.Is(err, servicecert.ErrTarget) {
			t.Fatalf("%s = %v", name, err)
		}
	}
	// Several user channels: the request names one.
	shared := f.enrol(t, "mac-shared", "macos", "Mac", "macOS")
	first := f.enrolUser(t, "mac-shared", "user-one", "one")
	f.enrolUser(t, "mac-shared", "user-two", "two")
	if _, err := f.service.Deliver(f.ctx, f.owner, "user-identity", shared.String(), false); !errors.Is(err, servicecert.ErrUserChannelAmbiguous) {
		t.Fatalf("Mac with two users = %v", err)
	}
	if named, err := f.service.Deliver(f.ctx, f.owner, "user-identity", first.String(), false); err != nil || named.EnrolmentID != first.String() {
		t.Fatalf("named user channel = %+v, %v", named, err)
	}
	// A device-channel configuration never goes to a user channel.
	device := settings()
	if _, err := f.service.Save(f.ctx, f.owner, "lab-network", servicecert.Input{Settings: device, Challenge: []byte(canary), RecoveryBoundaryAcknowledged: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", user.String(), true); !errors.Is(err, servicecert.ErrTarget) {
		t.Fatalf("device-channel configuration to a user channel = %v", err)
	}
	f.assertNoCanary(t, "user channel")
	if strings.Contains(f.dump(t), canary) {
		t.Fatal("challenge stored")
	}
}

// #1601 AC2, AC4: a template naming a user value the user record does not
// hold is refused with the unresolved-template reason, never delivered.
func TestUserChannelTemplateWithAMissingUserValueIsRefused(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	mac := f.enrol(t, "mac-missing", "macos", "Mac", "macOS")
	user := f.enrolUser(t, "mac-missing", "user-nameless", "")
	if _, err := f.service.Save(f.ctx, f.owner, "user-identity", servicecert.Input{Settings: userSettings(), Challenge: []byte(canary)}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, "user-identity", mac.String(), false); !errors.Is(err, servicecert.ErrTemplateUnresolved) {
		t.Fatalf("user without a short name = %v", err)
	}
	email := userSettings()
	email.Subject = []servicecert.SubjectAttribute{{Type: "CN", Value: "Example user"}}
	email.SubjectAltName = servicecert.SubjectAltName{RFC822Name: "{{user_email}}"}
	if _, err := f.service.Save(f.ctx, f.owner, "user-mail", servicecert.Input{Settings: email, Challenge: []byte(canary)}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, "user-mail", user.String(), false); !errors.Is(err, servicecert.ErrTemplateUnresolved) {
		t.Fatalf("user without an email = %v", err)
	}
	if f.queued(t, user) != 0 || f.queued(t, mac) != 0 {
		t.Fatal("a refused delivery was queued")
	}
}

// #1601 AC3, AC4: renewal and revocation act on the user channel the
// certificate was installed on, and leave the Mac's device channel alone.
func TestUserChannelRenewalAndRevocation(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	mac := f.enrol(t, "mac-renew", "macos", "Mac", "macOS")
	user := f.enrolUser(t, "mac-renew", "user-renew", "renew")
	if _, err := f.service.Save(f.ctx, f.owner, "user-identity", servicecert.Input{Settings: userSettings(), Challenge: []byte(canary)}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, "user-identity", mac.String(), false); err != nil {
		t.Fatal(err)
	}
	commandUUID, _ := f.deliver(t, user)
	f.result(t, user, commandUUID, "Acknowledged")
	if queued := f.reconcile(t); queued != 0 {
		t.Fatalf("renewed before the window: %d", queued)
	}
	f.age(t, "77 days")
	if queued := f.reconcile(t); queued != 1 {
		t.Fatalf("user-channel renewal queued %d", queued)
	}
	if f.queued(t, user) != 2 || f.queued(t, mac) != 0 {
		t.Fatalf("renewal queued on device %d, on user %d", f.queued(t, mac), f.queued(t, user))
	}
	if state := f.state(t, user); state.State != servicecert.StateRenewalPending || state.Generation != 2 {
		t.Fatalf("renewal state = %+v", state)
	}
	renewal, profile := f.deliver(t, user)
	if profile.PayloadIdentifier != servicecert.ProfileIdentifier("user-identity") {
		t.Fatalf("renewal identifier %s", profile.PayloadIdentifier)
	}
	f.result(t, user, renewal, "Acknowledged")
	revoked, err := f.service.Revoke(f.ctx, f.owner, "user-identity", user.String())
	if err != nil || revoked.State != servicecert.StateRevoked || revoked.Channel != servicecert.ChannelUser {
		t.Fatalf("user-channel revocation = %+v, %v", revoked, err)
	}
	if _, err := f.service.Revoke(f.ctx, f.owner, "user-identity", mac.String()); !errors.Is(err, servicecert.ErrNotInstalled) {
		t.Fatalf("device channel holds no user-channel certificate: %v", err)
	}
	f.age(t, "400 days")
	if queued := f.reconcile(t); queued != 0 {
		t.Fatalf("revoked user-channel certificate renewed: %d", queued)
	}
}

func resultFor(commandUUID, status string) mdmResult {
	raw, _ := plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Status": status})
	return mdmResult{CommandUUID: commandUUID, Status: status, Raw: raw}
}
