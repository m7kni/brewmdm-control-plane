package servicecert_test

import (
	"crypto/sha256"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/servicecert"
)

// installedAt is when the enrolment's newest installed generation was
// acknowledged, as the delivery records it.
func (f *fixture) installedAt(t *testing.T, enrolment uuid.UUID) time.Time {
	t.Helper()
	var at time.Time
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT max(COALESCE(d.outcome_at,q.updated_at)) FROM mdm_service_certificate_deliveries d JOIN mdm_enrolment_queue q ON q.id=d.queue_id
WHERE d.enrolment_id=$1 AND (d.outcome='installed' OR d.outcome='pending' AND q.state='acknowledged')`, enrolment).Scan(&at); err != nil {
		t.Fatal(err)
	}
	return at.UTC()
}

// observeIssued records a certificate the device reported, as certificate
// inventory does after a CertificateList reply; a later report of the same
// key replaces it.
func (f *fixture) observeIssued(t *testing.T, enrolment uuid.UUID, key, commonName string, identity bool, notBefore, notAfter time.Time) {
	t.Helper()
	f.observeIssuedBy(t, enrolment, key, commonName, "", identity, notBefore, notAfter)
}

func (f *fixture) observeIssuedBy(t *testing.T, enrolment uuid.UUID, key, commonName, issuer string, identity bool, notBefore, notAfter time.Time) {
	t.Helper()
	command := uuid.New()
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'CertificateList','command',clock_timestamp()+interval '1 hour')`, command, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	// The reply's command stays acknowledged on the enrolment's current queue.
	queue := uuid.New()
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,(SELECT COALESCE(max(queue_position),0)+1 FROM mdm_enrolment_queue WHERE enrolment_id=$2),'acknowledged')`, queue, enrolment, command); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload) VALUES($1,$2,$3,'Acknowledged','result')`, queue, enrolment, command); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `DELETE FROM mdm_device_certificates WHERE enrolment_id=$1 AND source='certificate-list' AND item_key=$2`, enrolment, key); err != nil {
		t.Fatal(err)
	}
	fingerprint := fmt.Sprintf("%x", sha256.Sum256([]byte(key)))
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_device_certificates(enrolment_id,source,item_key,state,common_name,serial_number,not_before,not_after,is_identity,sha256_fingerprint,command_id,observed_at,issuer)
VALUES($1,'certificate-list',$2,'parsed',$3,'01',$4,$5,$6,$7,$8,clock_timestamp(),NULLIF($9,''))`, enrolment, key, commonName, notBefore, notAfter, identity, fingerprint, command, issuer); err != nil {
		t.Fatal(err)
	}
}

// observe records the certificate the newest install issued: its not-before
// is that install's acknowledgement.
func (f *fixture) observe(t *testing.T, enrolment uuid.UUID, key, commonName string, identity bool, notAfter time.Time) {
	t.Helper()
	f.observeIssued(t, enrolment, key, commonName, identity, f.installedAt(t, enrolment), notAfter)
}

// #1599 AC4: a SCEP identity renews from the validity the device reported
// too, and falls back to the stated validity when the device reported none.
func TestSCEPRenewalFollowsTheObservedExpiry(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	reported := f.enrol(t, "mac-reported", "macos", "Mac", "macOS")
	silent := f.enrol(t, "mac-silent", "macos", "Mac", "macOS")
	if _, err := f.service.Save(f.ctx, f.owner, "lab-network", servicecert.Input{Settings: settings(), Challenge: []byte(canary), RecoveryBoundaryAcknowledged: true}); err != nil {
		t.Fatal(err)
	}
	for _, mac := range []uuid.UUID{reported, silent} {
		if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", mac.String(), false); err != nil {
			t.Fatal(err)
		}
		commandUUID, _ := f.deliver(t, mac)
		f.result(t, mac, commandUUID, "Acknowledged")
	}
	if queued := f.reconcile(t); queued != 0 {
		t.Fatalf("renewed at once: %d", queued)
	}
	// Five days on, the CA had issued six days, not the stated 90: the
	// window (14 days, capped at a third of the six-day lifetime) is open.
	f.age(t, "5 days")
	f.observe(t, reported, "0", "mac-SERIALFIXTURE1", true, time.Now().UTC().Add(24*time.Hour))
	if state := f.state(t, reported); state.State != servicecert.StateRenewalDue {
		t.Fatalf("reported state %+v", state)
	}
	if state := f.state(t, silent); state.State != servicecert.StateInstalled {
		t.Fatalf("silent state %+v", state)
	}
	if queued := f.reconcile(t); queued != 1 || f.queued(t, reported) != 2 || f.queued(t, silent) != 1 {
		t.Fatalf("renewals queued %d (reported %d, silent %d)", queued, f.queued(t, reported), f.queued(t, silent))
	}
}

// Review of #1599: renewal follows the certificate the install issued, never
// the latest expiry of any identity with the same common name. A VPN identity
// sharing the Wi-Fi identity's name, issued long before and valid far longer,
// does not hold off the Wi-Fi renewal.
func TestRenewalMatchesTheIdentityTheInstallIssued(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	mac := f.enrol(t, "mac-shared-name", "macos", "Mac", "macOS")
	if _, err := f.service.Save(f.ctx, f.owner, "lab-network", servicecert.Input{Settings: settings(), Challenge: []byte(canary), RecoveryBoundaryAcknowledged: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", mac.String(), false); err != nil {
		t.Fatal(err)
	}
	commandUUID, _ := f.deliver(t, mac)
	f.result(t, mac, commandUUID, "Acknowledged")
	if queued := f.reconcile(t); queued != 0 {
		t.Fatalf("renewed at once: %d", queued)
	}
	// 50 days on: the Wi-Fi identity this install issued has 60 days in all;
	// the older VPN identity of the same name runs for another year.
	f.age(t, "50 days")
	installed := f.installedAt(t, mac)
	f.observeIssued(t, mac, "0", "mac-SERIALFIXTURE1", true, installed, installed.Add(60*24*time.Hour))
	f.observeIssued(t, mac, "1", "mac-SERIALFIXTURE1", true, installed.Add(-200*24*time.Hour), installed.Add(400*24*time.Hour))
	state := f.state(t, mac)
	if state.State != servicecert.StateRenewalDue || state.ExpiresAt == nil || !state.ExpiresAt.Equal(installed.Add(60*24*time.Hour)) {
		t.Fatalf("state %+v", state)
	}
	if queued := f.reconcile(t); queued != 1 {
		t.Fatalf("Wi-Fi renewal held off by the VPN identity: %d", queued)
	}
}

// Review of #1599: a CA that issues less than the renewal window (7 days
// against 14) renews once per certificate lifetime, not on every sweep: the
// window is capped at a share of the observed lifetime and a generation never
// renews sooner than the minimum age after its install.
func TestShortLivedCertificateRenewsOncePerLifetime(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	mac := f.enrol(t, "mac-short-lived", "macos", "Mac", "macOS")
	if _, err := f.service.Save(f.ctx, f.owner, "lab-network", servicecert.Input{Settings: settings(), Challenge: []byte(canary), RecoveryBoundaryAcknowledged: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", mac.String(), false); err != nil {
		t.Fatal(err)
	}
	commandUUID, _ := f.deliver(t, mac)
	f.result(t, mac, commandUUID, "Acknowledged")
	week := 7 * 24 * time.Hour
	issue := func() {
		installed := f.installedAt(t, mac)
		f.observeIssued(t, mac, "0", "mac-SERIALFIXTURE1", true, installed, installed.Add(week))
	}
	issue()
	for sweep := range 3 {
		if queued := f.reconcile(t); queued != 0 {
			t.Fatalf("sweep %d right after the install renewed %d", sweep, queued)
		}
	}
	// Five days into the seven, the capped window is open: one renewal.
	f.age(t, "5 days")
	issue()
	if queued := f.reconcile(t); queued != 1 {
		t.Fatalf("renewal inside the lifetime queued %d", queued)
	}
	if queued := f.reconcile(t); queued != 0 {
		t.Fatalf("a pending renewal was queued again: %d", queued)
	}
	renewal, _ := f.deliver(t, mac)
	f.result(t, mac, renewal, "Acknowledged")
	issue()
	for sweep := range 3 {
		if queued := f.reconcile(t); queued != 0 {
			t.Fatalf("sweep %d after the renewal renewed %d", sweep, queued)
		}
	}
	if f.queued(t, mac) != 2 {
		t.Fatalf("installs queued %d, want the install and one renewal", f.queued(t, mac))
	}
}

// Round 2 review of #1599: a Wi-Fi and a VPN identity of the same name issued
// together (here two minutes apart, inside the issuance slack) are both
// candidates; the one that expires first decides, so the 60-day Wi-Fi
// identity renews before it expires instead of following the 400-day VPN.
func TestRenewalPrefersTheIdentityThatExpiresFirst(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	mac := f.enrol(t, "mac-paired", "macos", "Mac", "macOS")
	if _, err := f.service.Save(f.ctx, f.owner, "lab-network", servicecert.Input{Settings: settings(), Challenge: []byte(canary), RecoveryBoundaryAcknowledged: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", mac.String(), false); err != nil {
		t.Fatal(err)
	}
	commandUUID, _ := f.deliver(t, mac)
	f.result(t, mac, commandUUID, "Acknowledged")
	if queued := f.reconcile(t); queued != 0 {
		t.Fatalf("renewed at once: %d", queued)
	}
	f.age(t, "50 days")
	installed := f.installedAt(t, mac)
	wifiExpiry := installed.Add(60 * 24 * time.Hour)
	f.observeIssued(t, mac, "0", "mac-SERIALFIXTURE1", true, installed, wifiExpiry)
	f.observeIssued(t, mac, "1", "mac-SERIALFIXTURE1", true, installed.Add(2*time.Minute), installed.Add(400*24*time.Hour))
	state := f.state(t, mac)
	if state.State != servicecert.StateRenewalDue || state.ExpiresAt == nil || !state.ExpiresAt.Equal(wifiExpiry) || state.RenewalDueAt == nil || !state.RenewalDueAt.Before(wifiExpiry) {
		t.Fatalf("state %+v", state)
	}
	if queued := f.reconcile(t); queued != 1 {
		t.Fatalf("Wi-Fi renewal follows the VPN identity: %d", queued)
	}
	if !time.Now().Before(wifiExpiry) {
		t.Fatal("renewed only after the Wi-Fi identity expired")
	}
}

func TestRenewalPinsTheFirstMatchedIssuerPerGeneration(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	mac := f.enrol(t, "mac-two-issuers", "macos", "Mac", "macOS")
	install := func(slug, caURL string) {
		t.Helper()
		input := settings()
		input.CAURL = caURL
		if slug == "lab-wifi" {
			input.VPN = nil
		} else {
			input.WiFi, input.SoleManagementRoute = nil, false
		}
		if _, err := f.service.Save(f.ctx, f.owner, slug, servicecert.Input{Settings: input, Challenge: []byte(canary), RecoveryBoundaryAcknowledged: true}); err != nil {
			t.Fatal(err)
		}
		if _, err := f.service.Deliver(f.ctx, f.owner, slug, mac.String(), false); err != nil {
			t.Fatal(err)
		}
		command, _ := f.deliver(t, mac)
		f.result(t, mac, command, "Acknowledged")
	}
	const (
		name    = "mac-SERIALFIXTURE1"
		wifiCA  = "CN=Fixture Wi-Fi Issuing CA,O=Example Lab"
		vpnCA   = "CN=Fixture VPN Issuing CA,O=Example Lab"
		wifiKey = "0"
		vpnKey  = "1"
	)
	// The device first reports the identities separately, as the profiles
	// arrive. The first common name and issuance-time match for each delivery
	// is unambiguous; the later CertificateList reports both together.
	install("lab-wifi", "https://wifi-ca.example.test/scep")
	issued := f.installedAt(t, mac)
	wifiExpiry, vpnExpiry := issued.Add(60*24*time.Hour), issued.Add(120*24*time.Hour)
	f.observeIssuedBy(t, mac, wifiKey, name, wifiCA, true, issued, wifiExpiry)
	if queued := f.reconcile(t); queued != 0 {
		t.Fatalf("Wi-Fi renewed on first observation: %d", queued)
	}
	install("lab-vpn", "https://vpn-ca.example.test/scep")
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `DELETE FROM mdm_device_certificates WHERE enrolment_id=$1 AND source='certificate-list'`, mac); err != nil {
		t.Fatal(err)
	}
	f.observeIssuedBy(t, mac, vpnKey, name, vpnCA, true, issued, vpnExpiry)
	if queued := f.reconcile(t); queued != 0 {
		t.Fatalf("VPN renewed on first observation: %d", queued)
	}

	// Both certificates now pass the original matching predicates for both
	// deliveries. The shorter Wi-Fi lifetime must not pull VPN renewal forward.
	f.observeIssuedBy(t, mac, wifiKey, name, wifiCA, true, issued, wifiExpiry)
	f.age(t, "50 days")
	// Move the test clock relative to both deliveries and their certificates
	// together so the original issuance-time match remains ambiguous.
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_device_certificates SET not_before=not_before-interval '50 days',not_after=not_after-interval '50 days' WHERE enrolment_id=$1`, mac); err != nil {
		t.Fatal(err)
	}
	states, err := f.service.List(f.ctx, f.owner)
	if err != nil || len(states) != 2 {
		t.Fatalf("list = %v, %v", states, err)
	}
	for _, summary := range states {
		var wantState string
		var wantExpiry time.Time
		switch summary.Slug {
		case "lab-wifi":
			wantState, wantExpiry = servicecert.StateRenewalDue, wifiExpiry.Add(-50*24*time.Hour)
		case "lab-vpn":
			wantState, wantExpiry = servicecert.StateInstalled, vpnExpiry.Add(-50*24*time.Hour)
		default:
			t.Fatalf("unexpected configuration %q", summary.Slug)
		}
		if len(summary.Deliveries) != 1 {
			t.Fatalf("%s deliveries = %v", summary.Slug, summary.Deliveries)
		}
		state := summary.Deliveries[0]
		if state.State != wantState || state.ExpiresAt == nil || !state.ExpiresAt.Equal(wantExpiry) {
			t.Fatalf("%s expiry/state = %v/%s, want %v/%s", summary.Slug, state.ExpiresAt, state.State, wantExpiry, wantState)
		}
	}
	if queued := f.reconcile(t); queued != 1 {
		t.Fatalf("queued %d renewals, want one for Wi-Fi", queued)
	}
	var slug string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT c.slug FROM mdm_service_certificate_deliveries d JOIN mdm_service_certificate_configurations c ON c.id=d.configuration_id WHERE d.enrolment_id=$1 AND d.reason='renewal'`, mac).Scan(&slug); err != nil || slug != "lab-wifi" {
		t.Fatalf("renewal configuration = %q, %v", slug, err)
	}

	// A replacement generation can get a different issuer, for example
	// after a CA rollover. It must start without the previous pin.
	renewal, _ := f.deliver(t, mac)
	f.result(t, mac, renewal, "Acknowledged")
	replaced := f.installedAt(t, mac)
	replacementExpiry := replaced.Add(45 * 24 * time.Hour)
	f.observeIssuedBy(t, mac, "2", name, vpnCA, true, replaced, replacementExpiry)
	if queued := f.reconcile(t); queued != 0 {
		t.Fatalf("replacement renewed on first observation: %d", queued)
	}
	states, err = f.service.List(f.ctx, f.owner)
	if err != nil || len(states) != 2 || states[1].Slug != "lab-wifi" || len(states[1].Deliveries) != 1 {
		t.Fatalf("list after replacement = %v, %v", states, err)
	}
	state := states[1].Deliveries[0]
	if state.Generation != 2 || state.ExpiresAt == nil || !state.ExpiresAt.Equal(replacementExpiry) {
		t.Fatalf("replacement did not match the new issuer: %+v", state)
	}
}

// Codex review of #1599: a certificate valid for a day or less still renews
// before it expires: the minimum age never pushes renewal to the reported
// expiry. A reported not-after before its not-before is never matched, so the
// stated validity applies in the state and in the sweep alike.
func TestShortCertificateRenewsBeforeExpiryAndInvertedValidityIsIgnored(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	short := f.enrol(t, "mac-twenty-hours", "macos", "Mac", "macOS")
	inverted := f.enrol(t, "mac-inverted", "macos", "Mac", "macOS")
	if _, err := f.service.Save(f.ctx, f.owner, "lab-network", servicecert.Input{Settings: settings(), Challenge: []byte(canary), RecoveryBoundaryAcknowledged: true}); err != nil {
		t.Fatal(err)
	}
	for _, mac := range []uuid.UUID{short, inverted} {
		if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", mac.String(), false); err != nil {
			t.Fatal(err)
		}
		commandUUID, _ := f.deliver(t, mac)
		f.result(t, mac, commandUUID, "Acknowledged")
	}
	if queued := f.reconcile(t); queued != 0 {
		t.Fatalf("renewed at once: %d", queued)
	}
	// Fourteen hours into a twenty-hour certificate.
	f.age(t, "14 hours")
	installed := f.installedAt(t, short)
	expiry := installed.Add(20 * time.Hour)
	f.observeIssued(t, short, "0", "mac-SERIALFIXTURE1", true, installed, expiry)
	invertedAt := f.installedAt(t, inverted)
	f.observeIssued(t, inverted, "0", "mac-SERIALFIXTURE1", true, invertedAt, invertedAt.Add(-time.Hour))
	state := f.state(t, short)
	if state.State != servicecert.StateRenewalDue || state.RenewalDueAt == nil || !state.RenewalDueAt.Before(expiry) {
		t.Fatalf("twenty-hour state %+v", state)
	}
	if state := f.state(t, inverted); state.State != servicecert.StateInstalled || state.ExpiresAt == nil || !state.ExpiresAt.Equal(invertedAt.Add(90*24*time.Hour)) {
		t.Fatalf("inverted validity state %+v", state)
	}
	if queued := f.reconcile(t); queued != 1 || f.queued(t, short) != 2 || f.queued(t, inverted) != 1 {
		t.Fatalf("renewals queued %d (short %d, inverted %d)", queued, f.queued(t, short), f.queued(t, inverted))
	}
	if !time.Now().Before(expiry) {
		t.Fatal("renewed only after the certificate expired")
	}
}
