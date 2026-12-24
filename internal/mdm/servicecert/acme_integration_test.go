package servicecert_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/micromdm/plist"

	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/servicecert"
)

func acmeConfiguration() servicecert.Settings {
	settings := settings()
	settings.Issuer = servicecert.IssuerACME
	settings.CAURL = "https://acme.example.test/directory"
	settings.KeySize = 384
	settings.KeyUsage = 1
	settings.ACME = &servicecert.ACME{KeyType: servicecert.ACMEKeyTypeEC, HardwareBound: true, Attest: true}
	return settings
}

// deliverACME runs one device connect and returns the ACME identity payload
// the device got.
func (f *fixture) deliverACME(t *testing.T, enrolment uuid.UUID) (string, map[string]any) {
	t.Helper()
	reply, err := f.queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil || reply.Command == nil || !bytes.Equal(reply.Command.Raw, servicecert.PlaceholderBody) {
		t.Fatalf("connect = %+v, %v", reply, err)
	}
	var command installCommand
	if err := plist.Unmarshal(reply.Body, &command); err != nil {
		t.Fatal(err)
	}
	var profile deliveredProfile
	if err := plist.Unmarshal(command.Command.Payload, &profile); err != nil {
		t.Fatal(err)
	}
	return command.CommandUUID, profile.payload(t, "com.apple.security.acme")
}

// #1599 AC1, AC3: an ACME configuration delivers one profile whose identity
// is the ACME payload, with the client identifier (held like the SCEP
// challenge: sealed, never stored or returned) resolved for the device.
func TestACMEDeliveryKeepsTheClientIdentifierSealed(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	mac := f.enrol(t, "mac-acme", "macos", "Mac", "macOS")
	if _, err := f.service.Save(f.ctx, f.owner, "lab-acme", servicecert.Input{Settings: acmeConfiguration(), Challenge: []byte(canary + "-{{serial_number}}"), RecoveryBoundaryAcknowledged: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-acme", mac.String(), false); err != nil {
		t.Fatal(err)
	}
	f.assertNoCanary(t, "queued ACME delivery")
	commandUUID, acme := f.deliverACME(t, mac)
	if acme["ClientIdentifier"] != canary+"-SERIALFIXTURE1" || acme["DirectoryURL"] != "https://acme.example.test/directory" || acme["HardwareBound"] != true || acme["Attest"] != true {
		t.Fatalf("delivered ACME payload %v", acme)
	}
	f.result(t, mac, commandUUID, "Acknowledged")
	f.assertNoCanary(t, "installed ACME delivery")
	if state := f.state(t, mac); state.State != servicecert.StateInstalled {
		t.Fatalf("state %+v", state)
	}
}

// #1599 AC4, AC6: renewal follows the validity the device reported for the
// installed ACME identity: a certificate the CA issued for less than the
// stated validity is renewed inside its own window, one issued for longer is
// not renewed at the stated time. Another certificate, a certificate that is
// not an identity, or one reported before the install changes nothing.
func TestRenewalFollowsTheObservedExpiry(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	short := f.enrol(t, "mac-short", "macos", "Mac", "macOS")
	long := f.enrol(t, "mac-long", "macos", "Mac", "macOS")
	if _, err := f.service.Save(f.ctx, f.owner, "lab-acme", servicecert.Input{Settings: acmeConfiguration(), Challenge: []byte("client-{{serial_number}}"), RecoveryBoundaryAcknowledged: true}); err != nil {
		t.Fatal(err)
	}
	for _, mac := range []uuid.UUID{short, long} {
		if _, err := f.service.Deliver(f.ctx, f.owner, "lab-acme", mac.String(), false); err != nil {
			t.Fatal(err)
		}
		commandUUID, _ := f.deliverACME(t, mac)
		f.result(t, mac, commandUUID, "Acknowledged")
	}
	if queued := f.reconcile(t); queued != 0 {
		t.Fatalf("renewed at once: %d", queued)
	}
	// 77 days on, the stated window (90 days, 14) is open for both.
	f.age(t, "77 days")
	now := time.Now().UTC()
	// Noise on the short-lived Mac: a different name and a non-identity.
	f.observe(t, short, "9", "another identity", true, now.Add(24*time.Hour))
	f.observe(t, short, "8", "mac-SERIALFIXTURE1", false, now.Add(24*time.Hour))
	// The CA issued 78 days: the window is open.
	f.observe(t, short, "0", "mac-SERIALFIXTURE1", true, now.Add(24*time.Hour))
	if state := f.state(t, short); state.State != servicecert.StateRenewalDue || state.ExpiresAt == nil || state.ExpiresAt.Sub(now) > 25*time.Hour {
		t.Fatalf("short-lived state %+v", state)
	}
	// The CA issued a year: at the stated renewal time nothing is due.
	f.observe(t, long, "0", "mac-SERIALFIXTURE1", true, f.installedAt(t, long).Add(365*24*time.Hour))
	if longState := f.state(t, long); longState.State != servicecert.StateInstalled || longState.ExpiresAt == nil || longState.ExpiresAt.Before(now.Add(280*24*time.Hour)) {
		t.Fatalf("long-lived state %+v", longState)
	}
	if queued := f.reconcile(t); queued != 1 {
		t.Fatalf("renewals queued %d, want the short-lived Mac only", queued)
	}
	if f.queued(t, short) != 2 || f.queued(t, long) != 1 {
		t.Fatalf("queued short %d long %d", f.queued(t, short), f.queued(t, long))
	}
	// A certificate reported for the previous generation does not count: the
	// renewal installs a new generation, and only its own certificate decides.
	renewal, _ := f.deliverACME(t, short)
	f.result(t, short, renewal, "Acknowledged")
	if queued := f.reconcile(t); queued != 0 {
		t.Fatalf("a stale observation renewed the new generation: %d", queued)
	}
}

// Codex review of #1599: an Owner delivery resolves the sealed ACME client
// identifier for the target before queuing. A user-channel identifier naming
// {{user_email}}, which no user record holds, is refused as an unresolved
// template instead of being queued and parked at fetch; one naming the
// user's short name is delivered.
func TestACMEDeliveryResolvesTheClientIdentifierBeforeQueuing(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	mac := f.enrol(t, "mac-acme-user", "macos", "Mac", "macOS")
	user := f.enrolUser(t, "mac-acme-user", "user-acme", "alex")
	settings := userSettings()
	settings.Issuer, settings.CAURL, settings.KeySize, settings.KeyUsage = servicecert.IssuerACME, "https://acme.example.test/directory", 256, 1
	settings.ACME = &servicecert.ACME{KeyType: servicecert.ACMEKeyTypeEC}
	if _, err := f.service.Save(f.ctx, f.owner, "user-acme", servicecert.Input{Settings: settings, Challenge: []byte(canary + "-{{user_email}}")}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, "user-acme", mac.String(), false); !errors.Is(err, servicecert.ErrTemplateUnresolved) {
		t.Fatalf("identifier naming a missing user email = %v", err)
	}
	if f.queued(t, user) != 0 || f.queued(t, mac) != 0 {
		t.Fatal("an undeliverable identifier was queued")
	}
	f.assertNoCanary(t, "refused ACME delivery")
	if _, err := f.service.Save(f.ctx, f.owner, "user-acme", servicecert.Input{Settings: settings, Challenge: []byte(canary + "-{{user_short_name}}")}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, "user-acme", mac.String(), false); err != nil {
		t.Fatalf("identifier naming the short name = %v", err)
	}
	_, acme := f.deliverACME(t, user)
	if acme["ClientIdentifier"] != canary+"-alex" {
		t.Fatalf("delivered identifier %v", acme["ClientIdentifier"])
	}
}
