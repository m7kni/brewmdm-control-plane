package enrol

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/credentialalarm"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
	"github.com/smallstep/scep"
)

func TestIdentityRenewalInstallsAndSwitchesBothMacChannels(t *testing.T) {
	t.Parallel()
	f := newIdentityFixture(t)
	ctx := f.ctx
	service := renewalCheckin(t, f)
	authoritySigner := &issuerTestSigner{authority: f.authority}
	renewal := NewIdentityRenewal(f.pool, &f.authority, authoritySigner, nil)
	queue := command.NewPostgresQueue(f.pool).WithRequireIssuedIdentity(true).WithSecretMaterialiser(renewal)
	channel := mdm.Enrollment{UDID: "renew-test-device"}
	user := mdm.Enrollment{UDID: channel.UDID, UserID: "renew-test-user", UserShortName: "renew-test-user"}
	first, _ := issueRenewalTestProfile(t, f, shippedRenewalWindow()+24*time.Hour)
	authenticateRenewalTestIdentity(ctx, t, service, first, channel)
	tokenUpdateRenewalTestIdentity(ctx, t, service, first, channel)
	deviceID, err := queue.ResolveEnrolment(ctx, first, &channel)
	if err != nil {
		t.Fatal(err)
	}
	if err := renewal.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if got, err := queue.ReportAndNextWithCertificate(ctx, deviceID, first, &channel, command.Result{Status: "Idle"}); err != nil || got.Command != nil {
		t.Fatalf("before renewal window: command=%v err=%v", got.Command != nil, err)
	}

	// A separate enrolment whose actual certificate lifetime is inside the
	// window. Do not falsify DER or move the database clock to make it due.
	channel.UDID = "short-renew-test-device"
	user.UDID = channel.UDID
	first, installed := issueRenewalTestProfile(t, f, 2*time.Hour)
	authenticateRenewalTestIdentity(ctx, t, service, first, channel)
	tokenUpdateRenewalTestIdentity(ctx, t, service, first, channel)
	tokenUpdateRenewalTestIdentity(ctx, t, service, first, user)
	deviceID, err = queue.ResolveEnrolment(ctx, first, &channel)
	if err != nil {
		t.Fatal(err)
	}
	userID, err := queue.ResolveEnrolment(ctx, first, &user)
	if err != nil {
		t.Fatal(err)
	}
	var generation uuid.UUID
	if err := f.pool.QueryRow(ctx, `SELECT authentication_generation FROM mdm_devices WHERE device_channel_id=$1`, channel.UDID).Scan(&generation); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := renewal.Sweep(ctx); err != nil {
			t.Fatal(err)
		}
	}
	var pending int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1 AND state='queued'`, deviceID).Scan(&pending); err != nil || pending != 1 {
		t.Fatalf("inside renewal window: queued=%d err=%v, want a single replacement", pending, err)
	}
	got, err := queue.ReportAndNextWithCertificate(ctx, deviceID, first, &channel, command.Result{Status: "Idle"})
	if err != nil || got.Command == nil || got.Command.RequestType != "InstallProfile" {
		t.Fatalf("device did not receive InstallProfile: command=%v err=%v", got.Command != nil, err)
	}
	challenge := renewalOfferChallenge(t, f, got, installed)
	out := f.request(ctx, t, scep.PKCSReq, f.clientCert, f.clientKey, challenge)
	if out.Code != http.StatusOK {
		t.Fatalf("replacement SCEP status = %d", out.Code)
	}
	reply, err := scep.ParsePKIMessage(out.Body.Bytes(), scep.WithCACerts(f.authority.chain()))
	if err != nil {
		t.Fatal(err)
	}
	if err = reply.DecryptPKIEnvelope(f.clientCert, f.clientKey); err != nil || reply.Certificate == nil || !reply.Certificate.NotAfter.After(first.NotAfter) {
		t.Fatalf("replacement did not extend the identity: %v", err)
	}
	successor := reply.Certificate
	if replay := f.request(ctx, t, scep.PKCSReq, f.clientCert, f.clientKey, challenge); replay.Code != http.StatusForbidden {
		t.Fatalf("replacement challenge replay status = %d", replay.Code)
	}
	if err := service.AuthenticateWithCertificate(ctx, successor, &mdm.Authenticate{Enrollment: mdm.Enrollment{UDID: "wrong-renewal-channel"}}); !errors.Is(err, checkin.ErrUnauthenticated) {
		t.Fatalf("replacement accepted on unrelated open channel: %v", err)
	}
	if _, err := queue.ResolveEnrolment(ctx, first, &channel); err != nil {
		t.Fatalf("predecessor stopped working before the device adopted the replacement: %v", err)
	}
	authenticateRenewalTestIdentity(ctx, t, service, successor, channel)
	for _, target := range []struct {
		channel mdm.Enrollment
		id      uuid.UUID
	}{{channel, deviceID}, {user, userID}} {
		if id, err := queue.ResolveEnrolment(ctx, successor, &target.channel); err != nil || id != target.id {
			t.Fatalf("replacement lost its existing enrolment: %v", err)
		}
		if _, err := queue.ReportAndNextWithCertificate(ctx, target.id, successor, &target.channel, command.Result{Status: "Idle"}); err != nil {
			t.Fatalf("successor poll refused: %v", err)
		}
		if _, err := queue.ReportAndNextWithCertificate(ctx, target.id, first, &target.channel, command.Result{Status: "Idle"}); !errors.Is(err, command.ErrUnauthenticated) {
			t.Fatalf("predecessor poll still accepted: %v", err)
		}
	}
	var observed uuid.UUID
	if err := f.pool.QueryRow(ctx, `SELECT authentication_generation FROM mdm_devices WHERE device_channel_id=$1`, channel.UDID).Scan(&observed); err != nil || observed != generation {
		t.Fatalf("renewal reset the management session: %v", err)
	}
}

func TestNativeSCEPRenewalKeepsItsDeviceAndMacUserChannels(t *testing.T) {
	t.Parallel()
	f := newIdentityFixture(t)
	ctx := f.ctx
	service := renewalCheckin(t, f)
	queue := command.NewPostgresQueue(f.pool).WithRequireIssuedIdentity(true)
	device := mdm.Enrollment{UDID: "native-renewal-device"}
	user := mdm.Enrollment{UDID: device.UDID, UserID: "native-renewal-user", UserShortName: "native-renewal-user"}
	first, _ := issueRenewalTestProfile(t, f, 2*time.Hour)
	authenticateRenewalTestIdentity(ctx, t, service, first, device)
	tokenUpdateRenewalTestIdentity(ctx, t, service, first, device)
	tokenUpdateRenewalTestIdentity(ctx, t, service, first, user)
	deviceID, err := queue.ResolveEnrolment(ctx, first, &device)
	if err != nil {
		t.Fatal(err)
	}
	userID, err := queue.ResolveEnrolment(ctx, first, &user)
	if err != nil {
		t.Fatal(err)
	}
	var generation uuid.UUID
	if err := f.pool.QueryRow(ctx, `SELECT authentication_generation FROM mdm_devices WHERE device_channel_id=$1`, device.UDID).Scan(&generation); err != nil {
		t.Fatal(err)
	}

	// A native renewal has no InstallProfile command or delivery challenge.
	out := f.request(ctx, t, scep.RenewalReq, first, f.clientKey, "")
	if out.Code != http.StatusOK {
		t.Fatalf("native SCEP renewal status = %d", out.Code)
	}
	message, err := scep.ParsePKIMessage(out.Body.Bytes(), scep.WithCACerts(f.authority.chain()))
	if err != nil {
		t.Fatal(err)
	}
	if err = message.DecryptPKIEnvelope(first, f.clientKey); err != nil || message.Certificate == nil || !message.Certificate.NotAfter.After(first.NotAfter) {
		t.Fatalf("native SCEP renewal did not extend the identity: %v", err)
	}
	next := message.Certificate
	if _, err := queue.ReportAndNextWithCertificate(ctx, deviceID, first, &device, command.Result{Status: "Idle"}); err != nil {
		t.Fatalf("issuing the renewal displaced the current signer: %v", err)
	}
	if _, err := queue.ReportAndNextWithCertificate(ctx, deviceID, next, &device, command.Result{Status: "Idle"}); !errors.Is(err, command.ErrUnauthenticated) {
		t.Fatalf("native renewal became current before Authenticate: %v", err)
	}
	other := mdm.Enrollment{UDID: "unrelated-open-device"}
	if err := service.AuthenticateWithCertificate(ctx, next, &mdm.Authenticate{Enrollment: other}); !errors.Is(err, checkin.ErrUnauthenticated) {
		t.Fatalf("native renewal accepted off its device channel: %v", err)
	}
	for range 2 {
		authenticateRenewalTestIdentity(ctx, t, service, next, device)
	}
	for _, target := range []struct {
		enrolment mdm.Enrollment
		id        uuid.UUID
	}{{device, deviceID}, {user, userID}} {
		if _, err := queue.ReportAndNextWithCertificate(ctx, target.id, next, &target.enrolment, command.Result{Status: "Idle"}); err != nil {
			t.Fatalf("renewed signer poll refused on existing channel: %v", err)
		}
		if _, err := queue.ReportAndNextWithCertificate(ctx, target.id, first, &target.enrolment, command.Result{Status: "Idle"}); !errors.Is(err, command.ErrUnauthenticated) {
			t.Fatalf("superseded signer poll accepted: %v", err)
		}
	}
	var observed uuid.UUID
	if err := f.pool.QueryRow(ctx, `SELECT authentication_generation FROM mdm_devices WHERE device_channel_id=$1`, device.UDID).Scan(&observed); err != nil || observed != generation {
		t.Fatalf("native renewal reset the management session: %v", err)
	}
}

func TestIdentityRenewalRestoresOlderProfileOnHeldChannel(t *testing.T) {
	t.Parallel()
	f := newIdentityFixture(t)
	ctx := f.ctx
	service := renewalCheckin(t, f)
	renewal := NewIdentityRenewal(f.pool, &f.authority, &issuerTestSigner{authority: f.authority}, nil)
	queue := command.NewPostgresQueue(f.pool).WithRequireIssuedIdentity(true).WithSecretMaterialiser(renewal)
	channel := mdm.Enrollment{UDID: "archived-profile-device"}
	first, installed := issueRenewalFixtureProfile(t, f, 2*time.Hour, false)
	authenticateRenewalTestIdentity(ctx, t, service, first, channel)
	tokenUpdateRenewalTestIdentity(ctx, t, service, first, channel)
	deviceID, err := queue.ResolveEnrolment(ctx, first, &channel)
	if err != nil {
		t.Fatal(err)
	}
	if err := renewal.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if got, err := queue.ReportAndNextWithCertificate(ctx, deviceID, first, &channel, command.Result{Status: "Idle"}); err != nil || got.Command != nil {
		t.Fatalf("unknown profile shape: command=%v err=%v", got.Command != nil, err)
	}

	foreign, _ := issueRenewalFixtureProfile(t, f, 2*time.Hour, false)
	if err := service.AuthenticateWithCertificate(ctx, foreign, &mdm.Authenticate{Enrollment: channel}); !errors.Is(err, checkin.ErrUnauthenticated) {
		t.Fatalf("held channel accepted a different lineage: %v", err)
	}

	// A CMS modified after signing must not become a replacement template.
	tampered := bytes.Replace(installed.Signed, []byte("original-mdm.example.test"), []byte("modified-mdm.example.test"), 1)
	if bytes.Equal(tampered, installed.Signed) {
		t.Fatal("fixture archive did not contain the original origin")
	}
	if err := f.store.RestoreRenewalProfile(ctx, tampered); !errors.Is(err, ErrReplacementRefused) {
		t.Fatalf("tampered archive: err=%v, want refusal", err)
	}
	if err := f.store.RestoreRenewalProfile(ctx, installed.Signed); err != nil {
		t.Fatalf("restore original profile: %v", err)
	}
	if err := renewal.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := queue.ReportAndNextWithCertificate(ctx, deviceID, first, &channel, command.Result{Status: "Idle"})
	if err != nil || got.Command == nil || got.Command.RequestType != "InstallProfile" {
		t.Fatalf("restored older profile: command=%v err=%v, want InstallProfile", got.Command != nil, err)
	}
	challenge := renewalOfferChallenge(t, f, got, installed.Payload)
	out := f.request(ctx, t, scep.PKCSReq, f.clientCert, f.clientKey, challenge)
	if out.Code != http.StatusOK {
		t.Fatalf("replacement SCEP status = %d", out.Code)
	}
	message, err := scep.ParsePKIMessage(out.Body.Bytes(), scep.WithCACerts(f.authority.chain()))
	if err != nil {
		t.Fatal(err)
	}
	if err = message.DecryptPKIEnvelope(f.clientCert, f.clientKey); err != nil || message.Certificate == nil || !message.Certificate.NotAfter.After(first.NotAfter) {
		t.Fatalf("replacement did not extend the identity: %v", err)
	}
	// There was no release or CheckOut. A different lineage would hit the
	// channel hold; the replacement must keep both the lineage and enrolment.
	authenticateRenewalTestIdentity(ctx, t, service, message.Certificate, channel)
	firstDigest, nextDigest := sha256.Sum256(first.Raw), sha256.Sum256(message.Certificate.Raw)
	var sameLineage bool
	if err := f.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_issued_profile_identities a JOIN mdm_issued_profile_identities b USING(challenge_sha256) WHERE a.certificate_sha256=$1 AND b.certificate_sha256=$2)`, firstDigest[:], nextDigest[:]).Scan(&sameLineage); err != nil || !sameLineage {
		t.Fatalf("replacement lost the original lineage: %v", err)
	}
	if id, err := queue.ResolveEnrolment(ctx, message.Certificate, &channel); err != nil || id != deviceID {
		t.Fatalf("successor not accepted on the held enrolment: %v", err)
	}
}

func renewalCheckin(t *testing.T, f *identityFixture) *checkin.PostgresService {
	t.Helper()
	// Owned TokenUpdate opens the fixture's synthetic envelope and requires
	// the same bounded operation context through preparation and commit.
	escrow, err := checkin.NewEscrowPreparation(f.pool, f.factory, f.factory.InstanceID())
	if err != nil {
		t.Fatal(err)
	}
	service, err := checkin.NewADEPostgresService(f.pool, f.core, f.prep, escrow)
	if err != nil {
		t.Fatal(err)
	}
	service.RequireIssuedIdentity()
	return service
}

func issueRenewalTestProfile(t *testing.T, f *identityFixture, lifetime time.Duration) (*x509.Certificate, []byte) {
	t.Helper()
	certificate, profile := issueRenewalFixtureProfile(t, f, lifetime, true)
	return certificate, profile.Payload
}

func issueRenewalFixtureProfile(t *testing.T, f *identityFixture, lifetime time.Duration, retain bool) (*x509.Certificate, Profile) {
	t.Helper()
	return issueRenewalFixtureWithRights(t, f, lifetime, retain, 3)
}

func issueRenewalFixtureWithRights(t *testing.T, f *identityFixture, lifetime time.Duration, retain bool, rights int) (*x509.Certificate, Profile) {
	t.Helper()
	var installed Profile
	var challenge string
	err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		var now time.Time
		if err := tx.QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return err
		}
		issuance, digest, err := ReserveProfileIssuance(f.ctx, tx, rights, now)
		if err != nil {
			return err
		}
		challenge = issuance.challenge
		endpoint := func(path string) *url.URL {
			return &url.URL{Scheme: "https", Host: "original-mdm.example.test", Path: path}
		}
		config := Config{Variant: VariantOTAMacOS, Identifier: ProfileIdentifier, ProfileUUID: uuid.NewString(), MDMUUID: uuid.NewString(), SCEPUUID: uuid.NewString(), Issuance: issuance,
			CheckInURL: endpoint(checkInPath), ServerURL: endpoint(connectPath), SCEPURL: endpoint(scepPath), PushCertificate: fixturePushCertificate(t, "com.apple.mgmt.test")}
		installed, err = Generate(f.ctx, config, &issuerTestSigner{authority: f.authority})
		if err != nil || !retain {
			return err
		}
		return RetainRenewalProfile(f.ctx, tx, digest, config)
	})
	if err != nil {
		t.Fatal(err)
	}
	f.authority.CertificateLifetime = lifetime
	defer func() { f.authority.CertificateLifetime = 0 }()
	out := f.request(f.ctx, t, scep.PKCSReq, f.clientCert, f.clientKey, challenge)
	if out.Code != http.StatusOK {
		t.Fatalf("original SCEP status = %d", out.Code)
	}
	message, err := scep.ParsePKIMessage(out.Body.Bytes(), scep.WithCACerts(f.authority.chain()))
	if err != nil {
		t.Fatal(err)
	}
	if err = message.DecryptPKIEnvelope(f.clientCert, f.clientKey); err != nil || message.Certificate == nil {
		t.Fatalf("original certificate missing: %v", err)
	}
	return message.Certificate, installed
}

func renewalOfferChallenge(t *testing.T, f *identityFixture, got command.Reply, installed []byte) string {
	t.Helper()
	var wire struct {
		Command struct {
			Payload []byte `plist:"Payload"`
		} `plist:"Command"`
	}
	if err := plist.Unmarshal(got.Body, &wire); err != nil {
		t.Fatal(err)
	}
	signed, err := pkcs7.Parse(wire.Command.Payload)
	if err != nil || !VerifyProfile(Profile{Signed: wire.Command.Payload, Payload: signed.Content}, f.authority.chain(), time.Now()) {
		t.Fatalf("replacement profile not correctly signed: %v", err)
	}
	if err := CheckReplacement(installed, signed.Content); err != nil {
		t.Fatal(err)
	}
	var profile struct {
		PayloadContent []struct {
			PayloadType    string `plist:"PayloadType"`
			PayloadContent struct {
				Challenge string `plist:"Challenge"`
			} `plist:"PayloadContent"`
		} `plist:"PayloadContent"`
	}
	if err = plist.Unmarshal(signed.Content, &profile); err != nil {
		t.Fatal(err)
	}
	for _, item := range profile.PayloadContent {
		if item.PayloadType == "com.apple.security.scep" && len(item.PayloadContent.Challenge) == 43 {
			challenge := item.PayloadContent.Challenge
			if bytes.Contains(got.Command.Raw, []byte(challenge)) || bytes.Contains(installed, []byte(challenge)) {
				t.Fatal("replacement reused or persisted a clear challenge")
			}
			return challenge
		}
	}
	t.Fatal("replacement contained no fresh SCEP challenge")
	return ""
}

func TestIdentityRenewalAlarmUsesIssuedExpiryWithoutInventory(t *testing.T) {
	t.Parallel()
	f := newIdentityFixture(t)
	channel := mdm.Enrollment{UDID: "alarm-test-device"}
	certificate, _ := issueRenewalTestProfile(t, f, 2*time.Hour)
	service := renewalCheckin(t, f)
	authenticateRenewalTestIdentity(f.ctx, t, service, certificate, channel)
	tokenUpdateRenewalTestIdentity(f.ctx, t, service, certificate, channel)
	settings := runtimesettings.NewStore(f.pool, runtimesettings.Shipped)
	publisher := &renewalAlarmPublisher{t: t}
	for _, want := range []int{1, 0} {
		if count, err := credentialalarm.ReportIdentityCertificateExpiry(f.ctx, f.pool, settings, runtimesettings.CertificateExpiryThreshold, publisher); err != nil || count != want {
			t.Fatalf("certificate expiry alarm count=%d err=%v, want %d", count, err, want)
		}
	}
	digest := sha256.Sum256(certificate.Raw)
	var expiry time.Time
	var transition string
	if err := f.pool.QueryRow(f.ctx, `SELECT expires_at,transition FROM mdm_device_certificate_expiry_alarms WHERE fingerprint=encode($1::bytea,'hex')`, digest[:]).Scan(&expiry, &transition); err != nil || transition != "expiring" || !expiry.Equal(certificate.NotAfter) || len(publisher.ids) != 1 {
		t.Fatalf("alarm did not report issued expiry before lapse: transition=%s expiry=%v err=%v", transition, expiry, err)
	}
}

func TestIdentityRenewalFailureRaisesEarlyExpiryAlarm(t *testing.T) {
	t.Parallel()
	f := newIdentityFixture(t)
	const warningDays = 1
	// Fix the fleet warning to one day without relying on the shipped default.
	// The test supplies an ordinary saved setting; it does not exercise editing it.
	_, err := f.pool.Exec(f.ctx, `WITH actor AS (
 INSERT INTO users(id,state) VALUES(gen_random_uuid(),'active') RETURNING id), assigned AS (INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM actor
 ) INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at)
 SELECT 'mdm.inventory.certificateExpiryThresholdDays',to_jsonb($1::integer),1,id,gen_random_uuid(),clock_timestamp() FROM actor`, warningDays)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("device-error", func(t *testing.T) {
		assertEarlyRenewalAlarm(t, f, "device-error", "Error", command.StateFailed, warningDays)
	})
	t.Run("acknowledged-without-adoption", func(t *testing.T) {
		assertEarlyRenewalAlarm(t, f, "no-adoption", "Acknowledged", command.StateAcknowledged, warningDays)
	})
}

func assertEarlyRenewalAlarm(t *testing.T, f *identityFixture, device, status string, wantState command.State, warningDays int) {
	t.Helper()
	ctx := f.ctx
	certificate, _ := issueRenewalTestProfile(t, f, 2*24*time.Hour)
	var now time.Time
	if err := f.pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	if !certificate.NotAfter.After(now.Add(time.Duration(warningDays)*24*time.Hour)) || certificate.NotAfter.After(now.Add(shippedRenewalWindow())) {
		t.Fatal("fixture identity must be due for renewal but outside the configured certificate warning window")
	}
	channel := mdm.Enrollment{UDID: device}
	service := renewalCheckin(t, f)
	authenticateRenewalTestIdentity(ctx, t, service, certificate, channel)
	tokenUpdateRenewalTestIdentity(ctx, t, service, certificate, channel)
	renewal := NewIdentityRenewal(f.pool, &f.authority, &issuerTestSigner{authority: f.authority}, nil)
	queue := command.NewPostgresQueue(f.pool).WithRequireIssuedIdentity(true).WithSecretMaterialiser(renewal)
	target, err := queue.ResolveEnrolment(ctx, certificate, &channel)
	if err != nil {
		t.Fatal(err)
	}
	if err := renewal.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	offer, err := queue.ReportAndNextWithCertificate(ctx, target, certificate, &channel, command.Result{Status: "Idle"})
	if err != nil || offer.Command == nil || offer.Command.RequestType != "InstallProfile" {
		t.Fatalf("device did not receive the due renewal InstallProfile: %v", err)
	}
	settings := runtimesettings.NewStore(f.pool, runtimesettings.Shipped)
	publisher := &renewalAlarmPublisher{t: t}
	report := func(stage string, want int) {
		t.Helper()
		if count, err := credentialalarm.ReportIdentityCertificateExpiry(ctx, f.pool, settings, runtimesettings.CertificateExpiryThreshold, publisher); err != nil || count != want {
			t.Fatalf("%s: certificate expiry alarm count=%d err=%v, want %d", stage, count, err, want)
		}
	}
	report("pending renewal", 0)
	commandUUID := offer.Command.UUID
	raw, err := plist.Marshal(map[string]string{"UDID": channel.UDID, "CommandUUID": commandUUID, "Status": status})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := queue.ReportAndNextWithCertificate(ctx, target, certificate, &channel, command.Result{CommandUUID: commandUUID, Status: status, Raw: raw}); err != nil {
		t.Fatalf("device could not report the renewal result: %v", err)
	}
	var state string
	if err := f.pool.QueryRow(ctx, `SELECT q.state FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 WHERE q.enrolment_id=$1 AND c.command_uuid=$2`, target, commandUUID).Scan(&state); err != nil || state != string(wantState) {
		t.Fatalf("device result did not settle command: state=%s want=%s err=%v", state, wantState, err)
	}
	if wantState == command.StateAcknowledged {
		report("acknowledged before the adoption deadline", 0)
		// Age just the command deadline. The current certificate and enrolment
		// stay untouched; no successor has authenticated.
		if tag, err := f.h.MigrationPool().Exec(ctx, `UPDATE mdm_commands
 SET expires_at=clock_timestamp()-interval '1 second' WHERE command_uuid=$1`, commandUUID); err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("could not age the acknowledged renewal deadline: rows=%d err=%v", tag.RowsAffected(), err)
		}
	}
	report("failed renewal", 1)
	report("another maintenance pass", 0)

	digest := sha256.Sum256(certificate.Raw)
	var id string
	var expiry, raised time.Time
	var transition string
	if err := f.pool.QueryRow(ctx, `SELECT id::text,expires_at,recorded_at,transition FROM mdm_device_certificate_expiry_alarms
 WHERE enrolment_id=$1 AND fingerprint=encode($2::bytea,'hex')`, target, digest[:]).Scan(&id, &expiry, &raised, &transition); err != nil {
		t.Fatal(err)
	}
	if transition != "expiring" || !expiry.Equal(certificate.NotAfter) || !raised.Before(expiry.Add(-time.Duration(warningDays)*24*time.Hour)) || len(publisher.ids) != 1 || publisher.ids[0] != id {
		t.Fatal("failed renewal did not publish one early expiring alarm for the current certificate")
	}
}

type renewalAlarmPublisher struct {
	t   *testing.T
	ids []string
}

func (p *renewalAlarmPublisher) PublishInTx(_ context.Context, _ pgx.Tx, kind notification.EventType, id string) error {
	if kind != notification.MDMDeviceCertificateExpiry {
		p.t.Errorf("unexpected alarm event %q", kind)
	}
	p.ids = append(p.ids, id)
	return nil
}

// shippedRenewalWindow is the renewal window of an instance whose Owner has
// saved none.
func shippedRenewalWindow() time.Duration {
	return time.Duration(runtimesettings.MDMIdentityRenewalDays.Default()) * 24 * time.Hour
}

// enrolRenewalTestDevice enrols one device channel with a genuinely issued
// identity of the given lifetime. It never edits certificate bytes, stored
// expiry or the database clock to make an identity due.
func enrolRenewalTestDevice(t *testing.T, f *identityFixture, service *checkin.PostgresService, queue *command.PostgresQueue, udid string, lifetime time.Duration) uuid.UUID {
	t.Helper()
	channel := mdm.Enrollment{UDID: udid}
	certificate, _ := issueRenewalTestProfile(t, f, lifetime)
	authenticateRenewalTestIdentity(f.ctx, t, service, certificate, channel)
	tokenUpdateRenewalTestIdentity(f.ctx, t, service, certificate, channel)
	id, err := queue.ResolveEnrolment(f.ctx, certificate, &channel)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func renewalAttempts(t *testing.T, f *identityFixture, enrolment uuid.UUID) int {
	t.Helper()
	var count int
	if err := f.pool.QueryRow(f.ctx, `SELECT count(*) FROM mdm_identity_renewal_attempts WHERE enrolment_id=$1`, enrolment).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

// saveRenewalWindowDays stores the Owner's renewal window as an ordinary saved
// setting. It does not exercise editing the setting.
func saveRenewalWindowDays(t *testing.T, f *identityFixture, days int) {
	t.Helper()
	if _, err := f.pool.Exec(f.ctx, `WITH actor AS (
 INSERT INTO users(id,state) VALUES(gen_random_uuid(),'active') RETURNING id), assigned AS (INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM actor
 ) INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at)
 SELECT 'mdm.enrolment.identityRenewalDays',to_jsonb($1::integer),1,id,gen_random_uuid(),clock_timestamp() FROM actor
 ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value,revision=runtime_settings.revision+1,
 updated_by_user_id=EXCLUDED.updated_by_user_id,updated_by_session_id=EXCLUDED.updated_by_session_id,updated_at=EXCLUDED.updated_at`, days); err != nil {
		t.Fatal(err)
	}
}

// An identity two months from expiry is inside the shipped window: the server
// starts renewing about three months ahead, as established MDM products do.
func TestIdentityRenewalQueuesSixtyDayIdentityByDefault(t *testing.T) {
	t.Parallel()
	f := newIdentityFixture(t)
	service := renewalCheckin(t, f)
	renewal := NewIdentityRenewal(f.pool, &f.authority, &issuerTestSigner{authority: f.authority}, nil)
	queue := command.NewPostgresQueue(f.pool).WithRequireIssuedIdentity(true).WithSecretMaterialiser(renewal)
	target := enrolRenewalTestDevice(t, f, service, queue, "sixty-day-renewal-device", 60*24*time.Hour)
	if err := renewal.Sweep(f.ctx); err != nil {
		t.Fatal(err)
	}
	if got := renewalAttempts(t, f, target); got != 1 {
		t.Fatalf("sixty-day identity under the shipped window: queued=%d, want 1 replacement", got)
	}
}

// The Owner's saved window decides which identities are due, in both
// directions, at the next sweep.
func TestIdentityRenewalFollowsSavedWindow(t *testing.T) {
	t.Parallel()
	f := newIdentityFixture(t)
	service := renewalCheckin(t, f)
	renewal := NewIdentityRenewal(f.pool, &f.authority, &issuerTestSigner{authority: f.authority}, nil)
	queue := command.NewPostgresQueue(f.pool).WithRequireIssuedIdentity(true).WithSecretMaterialiser(renewal)

	saveRenewalWindowDays(t, f, 180)
	early := enrolRenewalTestDevice(t, f, service, queue, "long-window-renewal-device", 120*24*time.Hour)
	if err := renewal.Sweep(f.ctx); err != nil {
		t.Fatal(err)
	}
	if got := renewalAttempts(t, f, early); got != 1 {
		t.Fatalf("120-day identity under a saved 180-day window: queued=%d, want 1 replacement", got)
	}

	saveRenewalWindowDays(t, f, 30)
	late := enrolRenewalTestDevice(t, f, service, queue, "short-window-renewal-device", 60*24*time.Hour)
	if err := renewal.Sweep(f.ctx); err != nil {
		t.Fatal(err)
	}
	if got := renewalAttempts(t, f, late); got != 0 {
		t.Fatalf("60-day identity under a saved 30-day window: queued=%d, want none", got)
	}
	if got := renewalAttempts(t, f, early); got != 1 {
		t.Fatalf("narrowing the window queued or dropped the earlier replacement: attempts=%d, want 1", got)
	}
}
