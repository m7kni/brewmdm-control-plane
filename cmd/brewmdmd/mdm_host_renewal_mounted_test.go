package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
	"github.com/smallstep/scep"
	"github.com/smallstep/scep/x509util"
)

func TestMDMHostIssuedProfileMountedRenewal(t *testing.T) {
	mountedHostRenewal(t, 2*time.Hour, 0)
}

// The Owner's saved window, not the shipped one, decides when the mounted
// sweep offers the replacement: a 120-day identity is outside the shipped
// 90-day window and inside a saved 180-day one.
func TestMDMHostIssuedProfileMountedRenewalFollowsSavedWindow(t *testing.T) {
	mountedHostRenewal(t, 120*24*time.Hour, 180)
}

// mountedHostRenewal issues the predecessor with the given lifetime. A non-zero
// savedDays is saved as the Owner's renewal window only after the sweep has
// shown, with the same committed template, that the shipped window leaves the
// identity alone.
func mountedHostRenewal(t *testing.T, lifetime time.Duration, savedDays int) {
	t.Helper()
	h, directory, _, certificatePath := hostRenewalFixture(t)
	ctx := t.Context()
	output := filepath.Join(directory, "mounted.mobileconfig")
	if err := issueHostRenewalFixtureProfile(t, certificatePath, output); err != nil {
		t.Fatalf("host profile issuance: %v", err)
	}
	raw, err := os.ReadFile(output) // #nosec G304 -- private synthetic CLI output in the test's temporary directory.
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	installed, err := pkcs7.Parse(raw)
	if err != nil {
		t.Fatal("CLI output was not a signed profile")
	}
	defer clear(installed.Content)
	firstChallenge, firstIdentityUUID := hostRenewalFixtureProfileIdentity(t, installed.Content)
	lineage := sha256.Sum256([]byte(firstChallenge))
	var profile struct {
		PayloadContent []struct {
			PayloadType    string
			ServerURL      string
			CheckInURL     string
			Topic          string
			PayloadContent struct{ URL string }
		}
	}
	if plist.Unmarshal(installed.Content, &profile) != nil {
		t.Fatal("could not decode the CLI profile")
	}
	var connectURL, checkinURL, scepURL, topic string
	for _, item := range profile.PayloadContent {
		switch item.PayloadType {
		case "com.apple.mdm":
			connectURL, checkinURL, topic = item.ServerURL, item.CheckInURL, item.Topic
		case "com.apple.security.scep":
			scepURL = item.PayloadContent.URL
		}
	}

	// Same sandbox database and fixture inputs as the dispatcher, with the
	// normal serving handlers mounted only on an in-process transport.
	process, err := config.LoadOperational(os.LookupEnv)
	if err != nil {
		t.Fatal(err)
	}
	origin := process.MDMDeviceOrigin()
	if origin == "" || connectURL != origin+"/mdm/v1/connect" || checkinURL != origin+"/mdm/v1/checkin" || scepURL != origin+"/mdm/v1/scep" || topic != "com.apple.mgmt.fixture" {
		t.Fatal("signed profile did not carry the fixture's mounted coordinates")
	}
	pool := h.ApplicationPool()
	manager, factory, err := mdmImportCrypto(ctx, process, pool)
	if err != nil {
		t.Fatal(err)
	}
	prep, err := newMDMPreparations(process, pool, factory)
	if err != nil {
		t.Fatal(err)
	}
	routes, err := newMDMRuntime(process, pool, manager, prep.core, prep.credentials, prep.escrow, prep.verifier, nil)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := httpapi.MountMDMRoutes(router, *routes); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: lifecycleTransportFixture(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme+"://"+r.URL.Host != origin {
			return nil, errors.New("unexpected mounted fixture origin")
		}
		out := httptest.NewRecorder()
		router.ServeHTTP(out, r)
		return out.Result(), nil
	})}
	mounted := routes.SCEP.(*mdmSCEPHandler)
	chain := []*x509.Certificate{mounted.authority.Certificate, mounted.authority.Root}
	if !enrol.VerifyProfile(enrol.Profile{Signed: raw, Payload: installed.Content}, chain, time.Now()) {
		t.Fatal("CLI profile was not signed by the mounted fixture authority")
	}

	// Issue a genuinely short-lived predecessor with the fixture's supported
	// lifetime input. Then restore the default; do not change stored expiry,
	// certificate bytes or the database clock to make the sweep due.
	mounted.authority.CertificateLifetime = lifetime
	first, firstKey := redeemMountedHostChallenge(t, client, scepURL, chain, firstChallenge, firstIdentityUUID)
	mounted.authority.CertificateLifetime = 0
	var dbNow time.Time
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&dbNow); err != nil {
		t.Fatal(err)
	}
	shippedWindow := time.Duration(runtimesettings.MDMIdentityRenewalDays.Default()) * 24 * time.Hour
	if savedDays > 0 {
		// Outside the shipped window now; the saved window is applied later.
		if !first.NotAfter.After(dbNow.Add(shippedWindow)) || first.NotAfter.After(dbNow.Add(time.Duration(savedDays)*24*time.Hour)) {
			t.Fatal("the actual predecessor certificate is not between the shipped and the saved renewal window")
		}
	} else if !first.NotAfter.After(dbNow) || first.NotAfter.After(dbNow.Add(runtimesettings.MDMIdentityRenewalWindow(ctx, runtimesettings.NewStore(pool, runtimesettings.Shipped)))) {
		t.Fatal("the actual predecessor certificate is not in the renewal window")
	}
	firstDigest := sha256.Sum256(first.Raw)
	transport := func(cert *x509.Certificate, key crypto.PrivateKey) *protocol.Transport {
		return protocol.NewTransport(protocol.WithClient(client), protocol.WithSignMessage(), protocol.WithMDMURLs(connectURL, checkinURL),
			protocol.WithIdentityProvider(func(context.Context) (*x509.Certificate, crypto.PrivateKey, error) { return cert, key, nil }))
	}
	predecessor := transport(first, firstKey)
	const device = "host-profile-renewal-fixture"
	encode := func(message map[string]any) *bytes.Reader {
		t.Helper()
		body, err := plist.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		return bytes.NewReader(body)
	}
	checkIn := func(sender *protocol.Transport, message map[string]any, stage string) {
		t.Helper()
		response, err := sender.DoCheckIn(ctx, encode(message))
		if err != nil {
			t.Fatal("mounted host renewal request failed")
		}
		defer func() { _ = response.Body.Close() }()
		status, body := mountedHostResponse(t, response)
		defer clear(body)
		if status != http.StatusOK || len(body) != 0 {
			t.Fatalf("mounted %s: status=%d bytes=%d", stage, status, len(body))
		}
	}
	poll := func(sender *protocol.Transport) (int, []byte) {
		t.Helper()
		response, err := sender.DoReportResultsAndFetchNext(ctx, encode(map[string]any{"UDID": device, "Status": "Idle"}))
		if err != nil {
			t.Fatal("mounted host renewal request failed")
		}
		defer func() { _ = response.Body.Close() }()
		return mountedHostResponse(t, response)
	}
	idle := func(sender *protocol.Transport, want int, stage string) {
		t.Helper()
		status, body := poll(sender)
		defer clear(body)
		if status != want || len(body) != 0 {
			t.Fatalf("%s: mounted Connect status=%d bytes=%d, want %d empty", stage, status, len(body), want)
		}
	}
	authenticate := map[string]any{"MessageType": "Authenticate", "UDID": device, "Topic": topic}
	checkIn(predecessor, authenticate, "predecessor Authenticate")
	checkIn(predecessor, map[string]any{"MessageType": "TokenUpdate", "UDID": device, "Topic": topic,
		"PushMagic": "synthetic-host-renewal", "Token": []byte{1, 2, 3}}, "predecessor TokenUpdate")
	var enrolmentID, generation uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT e.id,d.authentication_generation
 FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id)
 JOIN mdm_certificate_auth_associations a USING(device_channel_id)
 JOIN mdm_issued_profile_identities p USING(certificate_sha256)
 JOIN mdm_scep_challenges c ON c.digest=p.challenge_sha256
 JOIN mdm_issued_access_rights r ON r.enrolment_id=e.id
 WHERE e.device_channel_id=$1 AND e.enabled AND NOT e.checked_out AND e.topic=$2 AND e.token_hex='010203'
 AND a.certificate_sha256=$3 AND p.challenge_sha256=$4 AND c.consumed_at IS NOT NULL AND r.rights_mask=$5`,
		device, topic, firstDigest[:], lineage[:], hostRenewalFixtureRights).Scan(&enrolmentID, &generation); err != nil {
		t.Fatalf("mounted enrolment did not commit the CLI challenge lineage and issued rights: %v", err)
	}

	// Same held channel, signer, due time and issued rights on both arms.
	// Remove only the exact committed template, then restore the same row.
	var template []byte
	migration := h.MigrationPool()
	if err := migration.QueryRow(ctx, `DELETE FROM mdm_identity_renewal_profiles WHERE lineage_sha256=$1 RETURNING template`, lineage[:]).Scan(&template); err != nil {
		t.Fatalf("CLI did not leave a committed template on the redeemed lineage: %v", err)
	}
	defer clear(template)
	if err := mounted.renewal.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	idle(predecessor, http.StatusOK, "due predecessor without committed template")
	var attempted bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_identity_renewal_attempts WHERE enrolment_id=$1)`, enrolmentID).Scan(&attempted); err != nil || attempted {
		t.Fatalf("missing template did not suppress scheduling: attempt=%t err=%v", attempted, err)
	}
	t.Log("missing-template control: due predecessor received no command and no renewal was scheduled")
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_identity_renewal_profiles(lineage_sha256,template) VALUES($1,$2)`, lineage[:], template); err != nil {
		t.Fatal(err)
	}
	if savedDays > 0 {
		if err := mounted.renewal.Sweep(ctx); err != nil {
			t.Fatal(err)
		}
		idle(predecessor, http.StatusOK, "predecessor outside the shipped window")
		if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_identity_renewal_attempts WHERE enrolment_id=$1)`, enrolmentID).Scan(&attempted); err != nil || attempted {
			t.Fatalf("shipped window scheduled an identity outside it: attempt=%t err=%v", attempted, err)
		}
		// The same Owner-saved setting the settings route stores.
		if _, err := pool.Exec(ctx, `WITH person AS (
 INSERT INTO users(state) VALUES('active') RETURNING id
 ), actor AS (
 INSERT INTO access_assignments(user_id,role,role_source,limited)
 SELECT id,'owner','local',false FROM person RETURNING user_id AS id
 ) INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at)
 SELECT 'mdm.enrolment.identityRenewalDays',to_jsonb($1::integer),1,id,gen_random_uuid(),clock_timestamp() FROM actor`, savedDays); err != nil {
			t.Fatal(err)
		}
	}
	if err := mounted.renewal.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	status, body := poll(predecessor)
	defer clear(body)
	var offer struct {
		CommandUUID string
		Command     struct {
			RequestType string
			Payload     []byte
		}
	}
	if status != http.StatusOK || plist.Unmarshal(body, &offer) != nil || offer.CommandUUID == "" || offer.Command.RequestType != "InstallProfile" {
		t.Fatalf("due predecessor did not receive mounted InstallProfile: status=%d bytes=%d", status, len(body))
	}
	defer clear(offer.Command.Payload)
	replacement, err := pkcs7.Parse(offer.Command.Payload)
	if err != nil || !enrol.VerifyProfile(enrol.Profile{Signed: offer.Command.Payload, Payload: replacement.Content}, chain, time.Now()) {
		t.Fatal("mounted replacement was not signed by the fixture authority")
	}
	defer clear(replacement.Content)
	nextChallenge, nextIdentityUUID := hostRenewalFixtureProfileIdentity(t, replacement.Content)
	if nextChallenge == firstChallenge || nextIdentityUUID == firstIdentityUUID {
		t.Fatal("mounted replacement reused the original challenge or identity UUID")
	}
	oldUUID := bytes.ReplaceAll(replacement.Content, []byte(nextIdentityUUID), []byte(firstIdentityUUID))
	defer clear(oldUUID)
	normalised := bytes.Replace(oldUUID, []byte(nextChallenge), []byte(firstChallenge), 1)
	defer clear(normalised)
	if !bytes.Equal(normalised, installed.Content) {
		t.Fatal("mounted replacement changed other bytes of the exact CLI profile")
	}

	next, nextKey := redeemMountedHostChallenge(t, client, scepURL, chain, nextChallenge, nextIdentityUUID)
	if !next.NotAfter.After(first.NotAfter) {
		t.Fatal("mounted replacement did not extend certificate validity")
	}
	successor := transport(next, nextKey)
	checkIn(successor, authenticate, "successor Authenticate on the held channel")
	idle(successor, http.StatusOK, "adopted successor")
	idle(predecessor, http.StatusBadRequest, "superseded predecessor")
	nextDigest, offerDigest := sha256.Sum256(next.Raw), sha256.Sum256([]byte(nextChallenge))
	var adopted bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolments e
 JOIN mdm_devices d USING(device_channel_id)
 JOIN mdm_certificate_auth_associations a USING(device_channel_id)
 JOIN mdm_issued_profile_identities p USING(certificate_sha256)
 JOIN mdm_identity_renewal_attempts renewal ON renewal.enrolment_id=e.id AND renewal.successor_sha256=a.certificate_sha256
 JOIN mdm_commands c ON c.id=renewal.command_id
 WHERE e.id=$1 AND e.device_channel_id=$2 AND e.enabled AND NOT e.checked_out AND d.authentication_generation=$3
 AND a.certificate_sha256=$4 AND p.challenge_sha256=$5 AND renewal.predecessor_sha256=$6
 AND renewal.challenge_sha256=$7 AND c.command_uuid=$8)`, enrolmentID, device, generation, nextDigest[:], lineage[:], firstDigest[:], offerDigest[:], offer.CommandUUID).Scan(&adopted); err != nil || !adopted {
		t.Fatalf("mounted adoption did not preserve the exact CLI lineage and held enrolment: %v", err)
	}
	t.Log("mounted readback: exact CLI lineage renewed on the same enrolment; successor accepted and predecessor refused")
}

func redeemMountedHostChallenge(t *testing.T, client *http.Client, endpoint string, chain []*x509.Certificate, challenge, identityUUID string) (*x509.Certificate, crypto.PrivateKey) {
	t.Helper()
	selfSigned, key := runtimeUserTokenSigner(t)
	csrDER, err := x509util.CreateCertificateRequest(rand.Reader, &x509util.CertificateRequest{
		CertificateRequest: x509.CertificateRequest{Subject: pkix.Name{CommonName: identityUUID}}, ChallengePassword: challenge,
	}, key)
	if err != nil {
		t.Fatal("could not make synthetic challenge CSR")
	}
	defer clear(csrDER)
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatal("could not parse synthetic challenge CSR")
	}
	message, err := scep.NewCSRRequest(csr, &scep.PKIMessage{MessageType: scep.PKCSReq, Recipients: chain[:1], SignerCert: selfSigned, SignerKey: key})
	if err != nil {
		t.Fatal("could not build synthetic SCEP request")
	}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, endpoint+"?operation=PKIOperation", bytes.NewReader(message.Raw))
	if err != nil {
		t.Fatal("could not build mounted SCEP request")
	}
	request.Header.Set("Content-Type", "application/x-pki-message")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal("mounted host renewal request failed")
	}
	defer func() { _ = response.Body.Close() }()
	status, body := mountedHostResponse(t, response)
	defer clear(body)
	if status != http.StatusOK {
		t.Fatalf("mounted challenge redemption status=%d", status)
	}
	reply, err := scep.ParsePKIMessage(body, scep.WithCACerts(chain))
	if err != nil || reply.DecryptPKIEnvelope(selfSigned, key) != nil || reply.Certificate == nil {
		t.Fatal("mounted SCEP reply did not carry an issued identity")
	}
	return reply.Certificate, key
}

func mountedHostResponse(t *testing.T, response *http.Response) (int, []byte) {
	t.Helper()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal("could not read mounted host renewal response")
	}
	return response.StatusCode, body
}
