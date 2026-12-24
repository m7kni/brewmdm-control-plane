package servicecert_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/servicecert"
)

// fixtureRoot is a self-signed CA certificate, public by construction.
func fixtureRoot(t *testing.T, name string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// enrolDevice seeds one enabled device-channel enrolment with every access
// right. A User Enrollment device row carries no serial number or UDID.
func (f *fixture) enrolDevice(t *testing.T, channel, platform, family, enrolmentType string, supervised any) uuid.UUID {
	t.Helper()
	id := uuid.New()
	pool := f.h.ApplicationPool()
	osName := map[string]string{"macos": "macOS", "ios": "iOS"}[platform]
	var serial, udid any = "SERIAL-" + channel, "UDID-" + channel
	if enrolmentType == "user-enrollment-device" {
		serial, udid = nil, nil
	}
	if _, err := pool.Exec(f.ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,serial_number,hardware_udid) VALUES($1,$2,$3,$4,'18.0',$5,$6)`, channel, platform, family, osName, serial, udid); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(f.ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,$3,true,1,'topic','magic','aa',$4)`, id, channel, enrolmentType, supervised); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(f.ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, id); err != nil {
		t.Fatal(err)
	}
	return id
}

func trustSettings(anchors ...[]byte) servicecert.Settings {
	settings := settings()
	settings.TrustAnchors = anchors
	settings.WiFi.TrustedServerNames = []string{"radius.example.test"}
	return settings
}

// anchorsPinned checks the trust chain of one delivered profile: the roots
// come first as data, then the identity, and the Wi-Fi pins exactly the roots
// and uses the identity, all inside this profile.
func anchorsPinned(t *testing.T, profile deliveredProfile, roots ...[]byte) {
	t.Helper()
	uuids := []any{}
	for index, root := range roots {
		payload := profile.PayloadContent[index]
		body, _ := payload["PayloadContent"].([]byte)
		if payload["PayloadType"] != "com.apple.security.root" || !bytes.Equal(body, root) {
			t.Fatalf("payload %d is not the configured root", index)
		}
		uuids = append(uuids, payload["PayloadUUID"])
	}
	if profile.PayloadContent[len(roots)]["PayloadType"] != "com.apple.security.scep" {
		t.Fatal("the identity does not follow the roots")
	}
	wifi := profile.payload(t, "com.apple.wifi.managed")
	eap, _ := wifi["EAPClientConfiguration"].(map[string]any)
	pinned, _ := eap["PayloadCertificateAnchorUUID"].([]any)
	names, _ := eap["TLSTrustedServerNames"].([]any)
	if wifi["PayloadCertificateUUID"] != profile.PayloadContent[len(roots)]["PayloadUUID"] || !slices.Equal(pinned, uuids) || len(names) != 1 {
		t.Fatalf("Wi-Fi trust = %#v", eap)
	}
}

// The iPhone chain: one profile carrying the trusted root, the identity and
// the Wi-Fi and VPN that use them, delivered with the challenge only in the
// device's body, renewed in place, and a trust anchor replaced in stages: the
// new root is added beside the old one without acknowledgement, and retiring
// the old root on the sole management route needs a fresh acknowledgement at
// delivery. The challenge never reaches a table, response or log line.
func TestIOSTrustChainDeliveryRenewalAndStagedAnchorReplacement(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	phone := f.enrolDevice(t, "phone-channel", "ios", "iPhone", "device", true)
	oldRoot, newRoot := fixtureRoot(t, "Lab Root 2026"), fixtureRoot(t, "Lab Root 2027")

	summary, err := f.service.Save(f.ctx, f.owner, "lab-network", servicecert.Input{Settings: trustSettings(oldRoot), Challenge: []byte(canary), RecoveryBoundaryAcknowledged: true})
	if err != nil || len(summary.Settings.TrustAnchors) != 1 {
		t.Fatalf("save = %+v, %v", summary, err)
	}
	f.assertNoCanary(t, "save", summary)
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", phone.String(), false); err != nil {
		t.Fatal(err)
	}
	first, profile := f.deliver(t, phone)
	if len(profile.PayloadContent) != 4 {
		t.Fatalf("payloads = %d", len(profile.PayloadContent))
	}
	anchorsPinned(t, profile, oldRoot)
	vpn := profile.payload(t, "com.apple.vpn.managed")["IKEv2"].(map[string]any)
	if vpn["PayloadCertificateUUID"] != profile.PayloadContent[1]["PayloadUUID"] || vpn["LocalIdentifier"] != "SERIAL-phone-channel" {
		t.Fatalf("VPN = %#v", vpn)
	}
	f.assertNoCanary(t, "delivered")
	f.result(t, phone, first, "Acknowledged")

	// Renewal: in place, same revision and trust, fresh payload UUIDs.
	if queued := f.reconcile(t); queued != 0 {
		t.Fatalf("renewal queued outside the window: %d", queued)
	}
	f.age(t, "77 days")
	if queued := f.reconcile(t); queued != 1 {
		t.Fatalf("renewals queued = %d", queued)
	}
	renewal, renewed := f.deliver(t, phone)
	if renewed.PayloadIdentifier != profile.PayloadIdentifier || renewed.PayloadContent[0]["PayloadUUID"] == profile.PayloadContent[0]["PayloadUUID"] {
		t.Fatal("renewal is not an in-place replacement with fresh payload UUIDs")
	}
	anchorsPinned(t, renewed, oldRoot)
	f.result(t, phone, renewal, "Acknowledged")
	f.reconcile(t)

	// Stage 1: add the new root beside the old one. Trust only widens, so the
	// delivery needs no acknowledgement.
	if _, err := f.service.Save(f.ctx, f.owner, "lab-network", servicecert.Input{Settings: trustSettings(oldRoot, newRoot), RecoveryBoundaryAcknowledged: true}); err != nil {
		t.Fatal(err)
	}
	if state := f.state(t, phone); state.AcknowledgementRequired {
		t.Fatalf("adding a root asked for acknowledgement: %+v", state)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", phone.String(), false); err != nil {
		t.Fatal(err)
	}
	staged, stagedProfile := f.deliver(t, phone)
	anchorsPinned(t, stagedProfile, oldRoot, newRoot)
	f.result(t, phone, staged, "Acknowledged")
	f.reconcile(t)

	// Stage 2: retire the old root. On the sole management route this narrows
	// the network's trust, so delivery needs a fresh acknowledgement.
	if _, err := f.service.Save(f.ctx, f.owner, "lab-network", servicecert.Input{Settings: trustSettings(newRoot), RecoveryBoundaryAcknowledged: true}); err != nil {
		t.Fatal(err)
	}
	if state := f.state(t, phone); !state.AcknowledgementRequired || state.InstalledRevision != 2 {
		t.Fatalf("retiring a root did not ask for acknowledgement: %+v", state)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", phone.String(), false); !errors.Is(err, servicecert.ErrAcknowledgementRequired) {
		t.Fatalf("unacknowledged narrowing delivery = %v", err)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", phone.String(), true); err != nil {
		t.Fatal(err)
	}
	retired, retiredProfile := f.deliver(t, phone)
	anchorsPinned(t, retiredProfile, newRoot)
	f.result(t, phone, retired, "Acknowledged")
	f.reconcile(t)
	if state := f.state(t, phone); state.State != servicecert.StateInstalled || state.InstalledRevision != 3 || state.AcknowledgementRequired {
		t.Fatalf("after staged replacement = %+v", state)
	}

	runCtx, stop := context.WithTimeout(f.ctx, 200*time.Millisecond)
	defer stop()
	if err := (servicecert.Runner{Service: f.service, Cadence: 50 * time.Millisecond, Logger: logger}).Run(runCtx); err != nil {
		t.Fatal(err)
	}
	f.assertNoCanary(t, "final")
	if containsCanary(logs.String()) {
		t.Fatal("the challenge reached a log line")
	}
}

// Supervision comes from the generated schema for each persisted target: a
// supervised iPad and an unsupervised iPhone take the full chain. A User
// Enrollment device channel is never a target, whatever the
// configuration holds: not with a VPN, and not with a Wi-Fi-only revision that
// names only the enrolment ID.
func TestIOSDeliveryFollowsSupervisionAndRefusesUserEnrollment(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ipad := f.enrolDevice(t, "ipad-channel", "ios", "iPad", "device", true)
	unsupervised := f.enrolDevice(t, "iphone-channel", "ios", "iPhone", "device", false)
	personal := f.enrolDevice(t, "personal-channel", "ios", "iPhone", "user-enrollment-device", nil)
	root := fixtureRoot(t, "Lab Root")

	full := trustSettings(root)
	full.SoleManagementRoute = false
	if _, err := f.service.Save(f.ctx, f.owner, "lab-network", servicecert.Input{Settings: full, Challenge: []byte(canary)}); err != nil {
		t.Fatal(err)
	}
	for name, enrolment := range map[string]uuid.UUID{"supervised iPad": ipad, "unsupervised iPhone": unsupervised} {
		if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", enrolment.String(), false); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		command, profile := f.deliver(t, enrolment)
		anchorsPinned(t, profile, root)
		f.result(t, enrolment, command, "Acknowledged")
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", personal.String(), false); !errors.Is(err, servicecert.ErrTarget) {
		t.Fatalf("User Enrollment delivery with a VPN = %v", err)
	}
	// A revision the User Enrollment schema would admit is still refused.
	enrolmentOnly := full
	enrolmentOnly.VPN = nil
	enrolmentOnly.Subject = []servicecert.SubjectAttribute{{Type: "CN", Value: "device-{{enrolment_id}}"}}
	if _, err := f.service.Save(f.ctx, f.owner, "lab-network", servicecert.Input{Settings: enrolmentOnly}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", personal.String(), false); !errors.Is(err, servicecert.ErrTarget) {
		t.Fatalf("User Enrollment Wi-Fi-only delivery = %v", err)
	}
	var queued int
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT COUNT(*) FROM mdm_service_certificate_deliveries WHERE enrolment_id=$1`, personal).Scan(&queued); err != nil || queued != 0 {
		t.Fatalf("User Enrollment deliveries recorded = %d, %v", queued, err)
	}
	f.assertNoCanary(t, "gating")
}

// Once the device acknowledges an install, the Owner can deliver again at once:
// the queue settles that pair's outcome itself instead of waiting for the next
// renewal sweep, so a settled install is never reported as already pending.
// A delivery still pending on the device is a conflict.
func TestDeliverAfterAnAcknowledgementNeedsNoSweep(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	mac := f.enrolDevice(t, "mac-channel", "macos", "Mac", "device", true)
	plain := settings()
	plain.SoleManagementRoute = false
	if _, err := f.service.Save(f.ctx, f.owner, "lab-network", servicecert.Input{Settings: plain, Challenge: []byte(canary)}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", mac.String(), false); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", mac.String(), false); !errors.Is(err, servicecert.ErrConflict) {
		t.Fatalf("delivery while one is queued = %v", err)
	}
	first, _ := f.deliver(t, mac)
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", mac.String(), false); !errors.Is(err, servicecert.ErrConflict) {
		t.Fatalf("delivery while the device holds one unanswered = %v", err)
	}
	f.result(t, mac, first, "Acknowledged")
	again, err := f.service.Deliver(f.ctx, f.owner, "lab-network", mac.String(), false)
	if err != nil || again.Generation != 2 || again.State != servicecert.StateInstallPending || again.InstalledRevision != 1 {
		t.Fatalf("delivery right after the acknowledgement = %+v, %v", again, err)
	}
	var outcome string
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT outcome FROM mdm_service_certificate_deliveries WHERE enrolment_id=$1 AND generation=1`, mac).Scan(&outcome); err != nil || outcome != "installed" {
		t.Fatalf("first generation outcome = %q, %v", outcome, err)
	}
	f.assertNoCanary(t, "redelivery")
}

// Only an Owner delivery is refused when the revision cannot
// render for the device. A renewal is queued anyway and parks at fetch, where
// it is recorded as a failed renewal with the retry interval, so pairs that
// cannot render never hold the renewal batch. Here more pairs than one batch
// holds, sorted first, cannot render (their devices no longer report the
// serial number the subject names); the eligible pair still renews on the next
// sweep, and a non-rendering pair shows "Renewal failed" with its installed
// certificate kept.
func TestRenewalBatchIsNotHeldByPairsThatCannotRender(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	limits, err := adminapi.ServiceCertificateLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	plain := settings()
	plain.SoleManagementRoute = false
	summary, err := f.service.Save(f.ctx, f.owner, "lab-network", servicecert.Input{Settings: plain, Challenge: []byte(canary)})
	if err != nil {
		t.Fatal(err)
	}
	pool := f.h.MigrationPool()
	seed := func(enrolment uuid.UUID, serial any) {
		channel := "channel-" + enrolment.String()
		if _, err := pool.Exec(f.ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,serial_number,hardware_udid) VALUES($1,'macos','Mac','macOS','15.0',$2,'UDIDFIXTURE')`, channel, serial); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(f.ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,'device',true,1,'topic','magic','aa',true)`, enrolment, channel); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(f.ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment); err != nil {
			t.Fatal(err)
		}
		// An installed first generation whose renewal window opened a day ago.
		if _, err := pool.Exec(f.ctx, `INSERT INTO mdm_service_certificate_deliveries(id,configuration_id,revision,enrolment_id,generation,reason,queue_id,command_uuid,requested_by_user_id,created_at,outcome,outcome_at)
VALUES($1,$2,1,$3,1,'install',$4,$5,$6,clock_timestamp()-interval '77 days','installed',clock_timestamp()-interval '77 days')`,
			uuid.New(), summary.ID, enrolment, uuid.New(), uuid.NewString(), f.owner.UserID); err != nil {
			t.Fatal(err)
		}
	}
	blocking := []uuid.UUID{}
	for index := range int(limits.RenewalBatchItems) + 1 { // #nosec G115 -- bounded below MaxInt32 by the limits reader.
		enrolment := uuid.MustParse(fmt.Sprintf("00000000-0000-4000-8000-%012x", index+1))
		seed(enrolment, nil)
		blocking = append(blocking, enrolment)
	}
	eligible := uuid.MustParse("ffffffff-ffff-4fff-8fff-ffffffffffff")
	seed(eligible, "SERIALFIXTURE")

	// An Owner delivery to a device that cannot render is refused with its reason.
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", blocking[0].String(), false); !errors.Is(err, servicecert.ErrTemplateUnresolved) {
		t.Fatalf("Owner delivery that cannot render = %v", err)
	}
	renewing := func() bool {
		var pending bool
		if err := pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_service_certificate_deliveries WHERE enrolment_id=$1 AND reason='renewal' AND outcome='pending')`, eligible).Scan(&pending); err != nil {
			t.Fatal(err)
		}
		return pending
	}
	for sweep := 0; sweep < 2 && !renewing(); sweep++ {
		f.reconcile(t)
	}
	if !renewing() {
		t.Fatal("the eligible pair was starved by pairs that cannot render")
	}

	// A non-rendering renewal parks at fetch and is then a failed renewal.
	reply, err := f.queue.ReportAndNext(f.ctx, blocking[0], mdmcommand.Result{Status: "Idle"})
	if err != nil {
		t.Fatal(err)
	}
	if reply.Command != nil && bytes.Contains(reply.Body, []byte(canary)) {
		t.Fatal("a non-rendering renewal reached the device")
	}
	f.reconcile(t)
	var state, outcome string
	var generation int
	if err := pool.QueryRow(f.ctx, `SELECT q.state,d.outcome,d.generation FROM mdm_service_certificate_deliveries d JOIN mdm_enrolment_queue q ON q.id=d.queue_id WHERE d.enrolment_id=$1 AND d.reason='renewal'`, blocking[0]).Scan(&state, &outcome, &generation); err != nil {
		t.Fatal(err)
	}
	if state != "parked" || outcome != "failed" || generation != 2 {
		t.Fatalf("non-rendering renewal = queue %s, outcome %s, generation %d", state, outcome, generation)
	}
	summaries, err := f.service.List(f.ctx, f.owner)
	if err != nil {
		t.Fatal(err)
	}
	for _, delivery := range summaries[0].Deliveries {
		if delivery.EnrolmentID == blocking[0].String() && (delivery.State != servicecert.StateRenewalFailed || delivery.InstalledRevision != 1) {
			t.Fatalf("non-rendering pair = %+v", delivery)
		}
	}
	f.assertNoCanary(t, "renewal batch")
}
