package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/capture"
	checkinpkg "github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
	"github.com/smallstep/scep"
	"github.com/smallstep/scep/x509util"
)

type degradedCheckIn struct{}

func (degradedCheckIn) AuthorizeCertificate(context.Context, *x509.Certificate, *mdm.Enrollment) error {
	return nil
}

func (degradedCheckIn) DeclarativeManagementWithCertificate(context.Context, *x509.Certificate, *mdm.Enrollment, string, []byte) ([]byte, string, error) {
	return nil, "", declarative.ErrDeclarationNotFound
}

func (degradedCheckIn) TokenUpdate(context.Context, *mdm.TokenUpdate) error {
	return io.ErrUnexpectedEOF
}

func TestMDMProductionCompositionSCEPAndCommandLoop(t *testing.T) {
	testMDMCompositionSCEPAndCommandLoop(t, nil)
}

type captureCompositionFixture func(t *testing.T, target uuid.UUID, directory, material string, compose func(config.Config) *httpapi.MDMRoutesConfig, transportFor func(string) *protocol.Transport, renewSigner func(), pool *pgxpool.Pool)

func testMDMCompositionSCEPAndCommandLoop(t *testing.T, fixture captureCompositionFixture) {
	t.Helper()
	ctx := context.Background()
	// Production poll guards use assignment ownership from the full schema.
	// A truncated pre-layering fixture cannot exercise this runtime contract.
	harness := startFragmentSchemaHarness(t)
	poolConfig := harness.ApplicationPool().Config().Copy()
	poolConfig.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	keyCustody, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x42}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	var instanceID string
	if err := harness.ApplicationPool().QueryRow(ctx, "SELECT instance_id FROM brewmdm_instance_identity WHERE singleton").Scan(&instanceID); err != nil {
		t.Fatal(err)
	}
	custody, err := brewcrypto.NewInstanceDEKManager(instanceID, brewcrypto.NewEnvelopeStore(pool), keyCustody, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := custody.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(t.TempDir(), "hierarchy")
	if err := enrol.BootstrapHierarchy(directory); err != nil {
		t.Fatal(err)
	}
	if err := enrol.BootstrapHierarchy(directory); err == nil {
		t.Fatal("bootstrap replaced existing custody")
	}
	process := config.Config{MDM: &config.MDMConfig{SCEPCASecretReference: filepath.Join(directory, "runtime.json"), SCEPCASecretVersion: "1"}}
	factory, err := brewcrypto.NewTxCipherFactory(instanceID, keyCustody)
	if err != nil {
		t.Fatal(err)
	}
	preparation, err := newMDMPreparations(process, pool, factory)
	if err != nil {
		t.Fatal(err)
	}
	// The managed administrator stands in as whatever builds
	// AccountConfiguration: the composition must hand it to the check-in.
	accountConfiguration := &accountConfigurationRecorder{}
	// Bypass environment ingestion to verify that the ordinary serving
	// composition itself cannot reserve a lab evidence window.
	captureDirectory := t.TempDir()
	if err := os.Chmod(captureDirectory, 0700); err != nil { // #nosec G302 -- Private test evidence directory.
		t.Fatal(err)
	}
	previousSHA := capture.BuildSourceSHA
	capture.BuildSourceSHA = strings.Repeat("a", 40)
	t.Cleanup(func() { capture.BuildSourceSHA = previousSHA })
	servingConfig := process
	servingMDM := *process.MDM
	servingConfig.MDM = &servingMDM
	if fixture == nil {
		servingMDM.Capture = capture.Settings{Until: time.Now().Add(30 * time.Minute), Directory: captureDirectory}
	}
	compose := func(process config.Config) *httpapi.MDMRoutesConfig {
		t.Helper()
		routes, err := newMDMRuntime(process, pool, custody, preparation.core, preparation.credentials, preparation.escrow, preparation.verifier, nil,
			mdmcommand.SecretMaterialiserRoute{ByRequest: map[string]mdmcommand.SecretMaterialiser{"AccountConfiguration": accountConfiguration, "SetAutoAdminPassword": accountConfiguration}})
		if err != nil {
			t.Fatal(err)
		}
		return routes
	}
	routes := compose(servingConfig)
	entries, err := os.ReadDir(captureDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatal("ordinary MDM serving composition reserved an evidence window")
	}
	router := chi.NewRouter()
	if err := httpapi.MountMDMRoutes(router, *routes); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(router)
	defer server.Close()
	response, err := http.Get(server.URL + "/mdm/v1/scep?operation=GetCACert")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil || response.StatusCode != 200 {
		t.Fatalf("GetCACert status=%d error=%v", response.StatusCode, err)
	}
	chain, err := pkcs7.Parse(raw)
	if err != nil || len(chain.Certificates) != 2 {
		t.Fatalf("GetCACert chain error=%v", err)
	}
	var issuer *x509.Certificate
	for _, cert := range chain.Certificates {
		if cert.CheckSignatureFrom(cert) != nil {
			issuer = cert
		}
	}
	if issuer == nil {
		t.Fatal("issuer absent")
	}
	// Fixture-only manual issuance/duplicate persistence controls. The mounted
	// runtime retains its ADE-aware identity store and SAME loaded authority.
	identities := enrol.NewPostgresIdentityStore(pool)
	authority := routes.SCEP.(*mdmSCEPHandler).authority
	newChallenge := func() string {
		t.Helper()
		issuance, err := identities.NewProfileIssuance(ctx, 7167)
		if err != nil {
			t.Fatal(err)
		}
		profile, err := enrol.Generate(ctx, enrol.Config{
			Variant:         enrol.VariantOTAMacOS,
			CheckInURL:      &url.URL{Scheme: "https", Host: "mdm.example.test", Path: "/mdm/v1/checkin"},
			ServerURL:       &url.URL{Scheme: "https", Host: "mdm.example.test", Path: "/mdm/v1/connect"},
			SCEPURL:         &url.URL{Scheme: "https", Host: "mdm.example.test", Path: "/mdm/v1/scep"},
			PushCertificate: &x509.Certificate{Subject: pkix.Name{Names: []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}, Value: "com.apple.mgmt.test"}}}},
			Issuance:        issuance, Identifier: "app.brewmdm.enrollment", ProfileUUID: uuid.NewString(), MDMUUID: uuid.NewString(), SCEPUUID: uuid.NewString(),
		}, mdmEnrollmentSigner{authority})
		if err != nil {
			t.Fatal(err)
		}
		var document struct {
			PayloadContent []struct {
				PayloadType    string
				PayloadContent struct{ Challenge string }
			}
		}
		if err := plist.Unmarshal(profile.Payload, &document); err != nil {
			t.Fatal(err)
		}
		for _, payload := range document.PayloadContent {
			if payload.PayloadType == "com.apple.security.scep" && payload.PayloadContent.Challenge != "" {
				return payload.PayloadContent.Challenge
			}
		}
		t.Fatal("generated profile has no SCEP challenge")
		return ""
	}
	challenge := newChallenge()
	// A duplicate certificate forces persistence failure after consumption.
	if err := identities.RecordCertificate(ctx, issuer); err != nil {
		t.Fatal(err)
	}
	if _, err := identities.ConsumeAndRecord(ctx, challenge, issuer); err == nil {
		t.Fatal("duplicate identity accepted")
	}
	accepted, err := identities.Consume(ctx, challenge)
	if err != nil || !accepted {
		t.Fatalf("failed persistence burned challenge: accepted=%v err=%v", accepted, err)
	}
	challenge = newChallenge()
	var successes atomic.Int32
	var group sync.WaitGroup
	for range 8 {
		group.Add(1)
		go func() {
			defer group.Done()
			accepted, err := identities.Consume(ctx, challenge)
			if err != nil {
				t.Error(err)
			}
			if accepted {
				successes.Add(1)
			}
		}()
	}
	group.Wait()
	if successes.Load() != 1 {
		t.Fatalf("challenge successes=%d", successes.Load())
	}
	challenge = newChallenge()
	deviceKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lab-device"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &deviceKey.PublicKey, deviceKey)
	if err != nil {
		t.Fatal(err)
	}
	selfSigned, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	signer := selfSigned
	transportFor := func(base string) *protocol.Transport {
		return protocol.NewTransport(protocol.WithSignMessage(), protocol.WithIdentityProvider(func(context.Context) (*x509.Certificate, crypto.PrivateKey, error) { return signer, deviceKey, nil }), protocol.WithMDMURLs(base+"/mdm/v1/connect", base+"/mdm/v1/checkin"))
	}
	transport := transportFor(server.URL)
	send := func(message any) (int, []byte) {
		t.Helper()
		body, err := plist.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		response, err := transport.DoCheckIn(ctx, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = response.Body.Close() }()
		raw, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, raw
	}
	authenticate := &mdm.Authenticate{Enrollment: mdm.Enrollment{UDID: "lab-device"}, MessageType: mdm.MessageType{MessageType: "Authenticate"}, Topic: "com.apple.mgmt.test"}
	if status, _ := send(authenticate); status != 400 {
		t.Fatalf("unissued identity status=%d", status)
	}
	issueCertificate := func(challenge string) *x509.Certificate {
		t.Helper()
		csrDER, err := x509util.CreateCertificateRequest(rand.Reader, &x509util.CertificateRequest{CertificateRequest: x509.CertificateRequest{Subject: template.Subject}, ChallengePassword: challenge}, deviceKey)
		if err != nil {
			t.Fatal(err)
		}
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil {
			t.Fatal(err)
		}
		request, err := scep.NewCSRRequest(csr, &scep.PKIMessage{MessageType: scep.PKCSReq, Recipients: []*x509.Certificate{issuer}, SignerCert: selfSigned, SignerKey: deviceKey})
		if err != nil {
			t.Fatal(err)
		}
		response, err := http.Post(server.URL+"/mdm/v1/scep?operation=PKIOperation", "application/x-pki-message", bytes.NewReader(request.Raw))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if err != nil || response.StatusCode != 200 {
			t.Fatalf("SCEP issuance status=%d error=%v", response.StatusCode, err)
		}
		reply, err := scep.ParsePKIMessage(raw, scep.WithCACerts(chain.Certificates))
		if err != nil {
			t.Fatal(err)
		}
		if err := reply.DecryptPKIEnvelope(selfSigned, deviceKey); err != nil {
			t.Fatal(err)
		}
		return reply.Certificate
	}
	signer = issueCertificate(challenge)
	if status, _ := send(authenticate); status != 200 {
		t.Fatalf("issued Authenticate status=%d", status)
	}
	stolen := *authenticate
	stolen.UDID = "different-device"
	if status, _ := send(&stolen); status != 400 {
		t.Fatalf("identity rebound to other device status=%d", status)
	}
	token := &mdm.TokenUpdate{Enrollment: authenticate.Enrollment, MessageType: mdm.MessageType{MessageType: "TokenUpdate"}, Push: mdm.Push{Topic: authenticate.Topic, PushMagic: "generated-test-push", Token: []byte{1, 2, 3}}, UnlockToken: []byte("synthetic-runtime-unlock")}
	if status, _ := send(token); status != 200 {
		t.Fatalf("first TokenUpdate status=%d", status)
	}
	if got := accountConfiguration.seen(); len(got) != 0 {
		t.Fatalf("a TokenUpdate not awaiting configuration consulted the managed administrator: %v", got)
	}
	var escrowID string
	var sealedUnlock brewcrypto.SealedEndpointSecret
	if err := pool.QueryRow(ctx, `SELECT id,dek_generation,aad_version,nonce,ciphertext,tag FROM mdm_device_escrow WHERE device_channel_id='lab-device' AND token_kind='unlock'`).Scan(&escrowID, &sealedUnlock.DEKGeneration, &sealedUnlock.AADVersion, &sealedUnlock.Nonce, &sealedUnlock.Ciphertext, &sealedUnlock.Tag); err != nil {
		t.Fatal(err)
	}
	openedUnlock, err := custody.OpenEndpointSecret(ctx, escrowID, sealedUnlock)
	if err != nil || !bytes.Equal(openedUnlock, token.UnlockToken) || bytes.Equal(sealedUnlock.Ciphertext, token.UnlockToken) {
		t.Fatalf("persisted unlock did not independently decrypt: %v", err)
	}
	clear(openedUnlock)
	var enrolmentID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, "SELECT id FROM mdm_enrolments WHERE device_channel_id='lab-device' AND enabled").Scan(&enrolmentID); err != nil {
		t.Fatal(err)
	}
	var issuedRights int64
	if err := harness.ApplicationPool().QueryRow(ctx, "SELECT rights_mask FROM mdm_issued_access_rights WHERE enrolment_id=$1", enrolmentID).Scan(&issuedRights); err != nil || issuedRights != 7167 {
		t.Fatalf("composed SCEP and TokenUpdate rights=%d error=%v, want issued7167", issuedRights, err)
	}
	consumeRuntimeEnrolmentInformation(ctx, t, harness.ApplicationPool(), transport, authenticate.UDID, enrolmentID)
	if fixture != nil {
		renewSigner := func() {
			t.Helper()
			previous := signer
			signer = issueCertificate(newChallenge())
			if bytes.Equal(signer.Raw, previous.Raw) {
				t.Fatal("fresh profile returned checked-out identity")
			}
		}
		fixture(t, enrolmentID, captureDirectory, process.MDM.SCEPCASecretReference, compose, transportFor, renewSigner, harness.ApplicationPool())
		return
	}
	t.Run("only verified senders can raise or clear a device warning", func(t *testing.T) {
		// Exercise both mounted handlers. A separate pool reads the result.
		var target http.Handler = router
		sendRequest := func(path string, body []byte, signature string, client *x509.Certificate, want int) {
			t.Helper()
			r := httptest.NewRequest(http.MethodPut, path, bytes.NewReader(body))
			if signature != "" {
				r.Header.Set("Mdm-Signature", signature)
			}
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{signer}}
			if client != nil {
				r.TLS.VerifiedChains = [][]*x509.Certificate{{client}}
			}
			out := httptest.NewRecorder()
			target.ServeHTTP(out, r)
			if out.Code != want {
				t.Fatalf("%s returned %d, want %d", path, out.Code, want)
			}
		}
		assertState := func(rows int, warning string) {
			t.Helper()
			var count int
			var reason string
			err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_enrolment_refusals),
				COALESCE((SELECT reason FROM mdm_checkin_warnings WHERE enrolment_id=$1),'')`, enrolmentID).Scan(&count, &reason)
			if err != nil || count != rows || reason != warning {
				t.Fatalf("got %d rows and warning %q, want %d and %q: %v", count, reason, rows, warning, err)
			}
		}
		sign := func(body []byte) string {
			t.Helper()
			signature, err := transport.SignMessage(ctx, body)
			if err != nil {
				t.Fatal(err)
			}
			return signature
		}
		good, err := plist.Marshal(token)
		if err != nil {
			t.Fatal(err)
		}
		const checkin, connect = "/mdm/v1/checkin", "/mdm/v1/connect"
		for range 3 {
			sendRequest(checkin, nil, "", nil, 400)
			sendRequest(checkin, good, sign([]byte("other content")), nil, 400)
			sendRequest(connect, good, "invalid", selfSigned, 400)
		}
		assertState(0, "")

		sendRequest(checkin, nil, "", signer, 400)
		assertState(0, "")
		sendRequest(checkin, good, "invalid", signer, 400)
		assertState(0, "")

		exec := func(query string, args ...any) {
			t.Helper()
			tag, err := harness.MigrationPool().Exec(ctx, query, args...)
			if err != nil || tag.RowsAffected() != 1 {
				t.Fatalf("fixture affected %d rows: %v", tag.RowsAffected(), err)
			}
		}
		digest := sha256.Sum256(signer.Raw)
		actor, receipt := uuid.New(), uuid.New()
		exec(`INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor)
		exec(`INSERT INTO mdm_enrolment_retirement_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,target_enrolment_id,device_channel_id,retired_at,enrolment_count,identity_count,lineage_count,parked_command_count)
 VALUES($1,$2,$3,$2,$4,$5,clock_timestamp(),1,1,1,0)`, receipt, digest[:], actor, enrolmentID, authenticate.UDID)
		// Keep the association intact and vary only one exclusion at a time.
		exec(`UPDATE mdm_scep_identities SET revoked_at=now() WHERE certificate_sha256=$1`, digest[:])
		sendRequest(checkin, good, sign(good), nil, 400)
		assertState(0, "")
		exec(`UPDATE mdm_scep_identities SET revoked_at=NULL WHERE certificate_sha256=$1`, digest[:])
		exec(`INSERT INTO mdm_retired_device_channels VALUES($1,$2,now())`, authenticate.UDID, receipt)
		sendRequest(checkin, []byte("bad"), sign([]byte("bad")), nil, 400)
		assertState(0, "")
		exec(`DELETE FROM mdm_retired_device_channels WHERE retirement_id=$1`, receipt)
		exec(`INSERT INTO mdm_retired_profile_lineages SELECT challenge_sha256,$1,now() FROM mdm_issued_profile_identities WHERE certificate_sha256=$2`, receipt, digest[:])
		sendRequest(checkin, []byte("bad"), sign([]byte("bad")), nil, 400)
		assertState(0, "")
		exec(`DELETE FROM mdm_retired_profile_lineages WHERE retirement_id=$1`, receipt)

		for _, offset := range []time.Duration{-24 * time.Hour, 24 * time.Hour} {
			leaf := *template
			leaf.NotBefore, leaf.NotAfter = time.Now().Add(offset), time.Now().Add(offset+time.Hour)
			raw, err := x509.CreateCertificate(rand.Reader, &leaf, &leaf, &deviceKey.PublicKey, deviceKey)
			if err != nil {
				t.Fatal(err)
			}
			issued := signer
			signer, err = x509.ParseCertificate(raw)
			if err != nil {
				t.Fatal(err)
			}
			signature := sign(good)
			signer = issued
			// The same key with a different certificate is not the enrolled leaf.
			sendRequest(checkin, good, signature, nil, 400)
			assertState(0, "")
			hash := sha256.Sum256(raw)
			exec(`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,device_channel_id) VALUES($1,$2,$3,$4)`, hash[:], raw, leaf.NotAfter, authenticate.UDID)
			exec(`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, authenticate.UDID, hash[:])
			sendRequest(checkin, []byte("changed"), signature, nil, 400)
			assertState(0, "")
			sendRequest(checkin, good, signature, nil, 400)
			assertState(1, "certificate")
			sendRequest(checkin, good, sign(good), nil, 200)
			assertState(0, "")
			exec(`DELETE FROM mdm_certificate_auth_associations WHERE certificate_sha256=$1`, hash[:])
			exec(`DELETE FROM mdm_scep_identities WHERE certificate_sha256=$1`, hash[:])
		}
		verifier, err := mdmboundary.NewSignatureVerifier(0)
		if err != nil {
			t.Fatal(err)
		}
		serviceErrors := mdmboundary.WatchCheckIns(pool, checkinpkg.NewHandler(checkinpkg.HandlerConfig{Verifier: verifier, Service: degradedCheckIn{}}))
		for _, tc := range []struct {
			handler http.Handler
			message any
			status  int
		}{
			{serviceErrors, &mdm.DeclarativeManagement{Enrollment: authenticate.Enrollment, MessageType: mdm.MessageType{MessageType: "DeclarativeManagement"}, Endpoint: "declaration/configuration/missing"}, 404},
			{router, &mdm.GetToken{Enrollment: authenticate.Enrollment, MessageType: mdm.MessageType{MessageType: "GetToken"}, TokenServiceType: "unsupported"}, 400},
			{router, &mdm.GetToken{Enrollment: authenticate.Enrollment, MessageType: mdm.MessageType{MessageType: "GetToken"}, TokenServiceType: "com.apple.watch.pairing", TokenParameters: &mdm.TokenParameters{}}, 400},
		} {
			body, err := plist.Marshal(tc.message)
			if err != nil {
				t.Fatal(err)
			}
			target = tc.handler
			sendRequest(checkin, body, sign(body), nil, tc.status)
		}
		target = router
		assertState(0, "")
		// The initial network login precedes any user TokenUpdate.
		login := &mdm.UserAuthenticate{Enrollment: mdm.Enrollment{UDID: authenticate.UDID, UserID: uuid.NewString()}, MessageType: mdm.MessageType{MessageType: "UserAuthenticate"}}
		for range 2 {
			if code, body := send(login); code != http.StatusGone || len(body) != 0 {
				t.Errorf("UserAuthenticate returned %d with %d bytes, want empty 410", code, len(body))
			}
		}
		assertState(0, "")
		for _, invalid := range []mdm.Enrollment{
			{UDID: "different-device", UserID: login.UserID},
			{UDID: authenticate.UDID},
			{UDID: authenticate.UDID, UserID: login.UserID, EnrollmentID: "mixed"},
		} {
			other := *login
			other.Enrollment = invalid
			if code, _ := send(&other); code != 400 {
				t.Fatalf("invalid UserAuthenticate returned %d", code)
			}
		}
		unsolicited := *login
		unsolicited.DigestResponse = "unsolicited"
		if code, _ := send(&unsolicited); code != 400 {
			t.Fatalf("unsolicited digest returned %d", code)
		}
		assertState(0, "")
		bad := []byte("not a property list")
		sendRequest(checkin, bad, sign(bad), nil, 400)
		assertState(1, "")
		for range 3 {
			sendRequest(connect, bad, sign(bad), nil, 400)
		}
		assertState(1, "request")
		if code, _ := send(login); code != http.StatusGone {
			t.Fatalf("UserAuthenticate returned %d", code)
		}
		assertState(1, "request")
		target = serviceErrors
		sendRequest(checkin, good, sign(good), nil, 200)
		assertState(1, "request")
		target = router
		sendRequest(checkin, nil, "", nil, 400)
		assertState(1, "request")
		sendRequest(checkin, good, sign(good), nil, 200)
		assertState(0, "")
		// The signer still proves possession when the issued identity expires.
		if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_scep_identities SET expires_at=clock_timestamp() WHERE device_channel_id=$1`, authenticate.UDID); err != nil {
			t.Fatal(err)
		}
		sendRequest(checkin, good, sign(good), nil, 400)
		assertState(1, "certificate")
		if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_scep_identities SET expires_at=$2 WHERE device_channel_id=$1`, authenticate.UDID, signer.NotAfter); err != nil {
			t.Fatal(err)
		}
		idle, err := plist.Marshal(map[string]any{"UDID": authenticate.UDID, "Status": "Idle"})
		if err != nil {
			t.Fatal(err)
		}
		sendRequest(connect, idle, sign(idle), nil, 200)
		assertState(0, "")
	})
	commandUUID := uuid.NewString()
	commandRaw, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Command": map[string]any{"RequestType": "DeviceInformation", "Queries": []string{"DeviceName"}}})
	if err != nil {
		t.Fatal(err)
	}
	queue := mdmcommand.NewPostgresQueue(harness.ApplicationPool())
	if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), mdmcommand.QueueCommand{EnrolmentID: enrolmentID, UUID: commandUUID, RequestType: "DeviceInformation", Raw: commandRaw, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	// Real transport and SQL, with the device-side simulator only producing messages.
	connectBody, err := plist.Marshal(map[string]any{"UDID": "lab-device", "Status": "Idle"})
	if err != nil {
		t.Fatal(err)
	}
	response, err = transport.DoReportResultsAndFetchNext(ctx, bytes.NewReader(connectBody))
	if err != nil {
		t.Fatal(err)
	}
	raw, err = io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil || !bytes.Equal(raw, commandRaw) {
		t.Fatalf("command delivery differs, status=%d error=%v", response.StatusCode, err)
	}
	connectBody, err = plist.Marshal(map[string]any{"UDID": "lab-device", "Status": "Acknowledged", "CommandUUID": commandUUID})
	if err != nil {
		t.Fatal(err)
	}
	response, err = transport.DoReportResultsAndFetchNext(ctx, bytes.NewReader(connectBody))
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	var status string
	if err := harness.ApplicationPool().QueryRow(ctx, "SELECT r.status FROM mdm_command_results r JOIN mdm_commands c ON c.id=r.command_id WHERE r.enrolment_id=$1 AND c.command_uuid=$2", enrolmentID, commandUUID).Scan(&status); err != nil || status != "Acknowledged" {
		t.Fatalf("persisted command status=%s error=%v", status, err)
	}
	set := &mdm.SetBootstrapToken{Enrollment: authenticate.Enrollment, MessageType: mdm.MessageType{MessageType: "SetBootstrapToken"}, BootstrapToken: mdm.BootstrapToken{BootstrapToken: []byte("generated-test-bootstrap")}}
	if status, _ := send(set); status != 200 {
		t.Fatalf("escrow status=%d", status)
	}
	get := &mdm.GetBootstrapToken{Enrollment: authenticate.Enrollment, MessageType: mdm.MessageType{MessageType: "GetBootstrapToken"}}
	responseStatus, raw := send(get)
	if responseStatus != 200 || len(raw) == 0 {
		t.Fatalf("bootstrap roundtrip status=%d bytes=%d", responseStatus, len(raw))
	}
	var decoded struct {
		BootstrapToken []byte `plist:"BootstrapToken"`
	}
	if err := plist.Unmarshal(raw, &decoded); err != nil || !bytes.Equal(decoded.BootstrapToken, set.BootstrapToken.BootstrapToken) {
		t.Fatalf("bootstrap exact roundtrip error=%v", err)
	}
	// BMC-0206.06: a TokenUpdate from Setup Assistant reaches the managed
	// administrator through the production check-in, before its transaction.
	awaiting := map[string]any{"MessageType": "TokenUpdate", "UDID": "lab-device", "Topic": authenticate.Topic, "PushMagic": "generated-test-push", "Token": []byte{1, 2, 3}, "AwaitingConfiguration": true}
	if status, _ := send(awaiting); status != 200 {
		t.Fatalf("awaiting TokenUpdate status=%d", status)
	}
	if got := accountConfiguration.seen(); len(got) != 1 || got[0] != "lab-device" {
		t.Fatalf("the production check-in never consulted the managed administrator on an awaiting TokenUpdate: %v", got)
	}
	for _, lostACK := range []bool{false, true} {
		t.Run(fmt.Sprintf("bootstrap-commit-lostACK=%t", lostACK), func(t *testing.T) {
			cfg := pool.Config().Copy()
			var observed atomic.Bool
			dial := cfg.ConnConfig.DialFunc
			cfg.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
				conn, err := dial(ctx, network, address)
				if err != nil {
					return nil, err
				}
				return &runtimeCommitSocket{Conn: conn, reader: bufio.NewReader(conn), lostACK: lostACK, observed: &observed}, nil
			}
			faultPool, err := pgxpool.NewWithConfig(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer faultPool.Close()
			prep, err := newMDMPreparations(process, faultPool, factory)
			if err != nil {
				t.Fatal(err)
			}
			faultRuntime, err := newMDMRuntime(process, faultPool, custody, prep.core, prep.credentials, prep.escrow, prep.verifier, nil)
			if err != nil {
				t.Fatal(err)
			}
			faultRouter := chi.NewRouter()
			if err := httpapi.MountMDMRoutes(faultRouter, *faultRuntime); err != nil {
				t.Fatal(err)
			}
			faultServer := httptest.NewServer(faultRouter)
			defer faultServer.Close()
			faultTransport := protocol.NewTransport(protocol.WithSignMessage(), protocol.WithIdentityProvider(func(context.Context) (*x509.Certificate, crypto.PrivateKey, error) { return signer, deviceKey, nil }), protocol.WithMDMURLs(faultServer.URL+"/mdm/v1/connect", faultServer.URL+"/mdm/v1/checkin"))
			body, err := plist.Marshal(get)
			if err != nil {
				t.Fatal(err)
			}
			response, err := faultTransport.DoCheckIn(ctx, bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = response.Body.Close() }()
			raw, err := io.ReadAll(response.Body)
			if err != nil || response.StatusCode != 200 || len(raw) != 0 || !observed.Load() {
				t.Fatalf("production COMMIT suppression: observed=%t status=%d bytes=%d err=%v", observed.Load(), response.StatusCode, len(raw), err)
			}
			t.Logf("real production HTTP: owned outer COMMIT lostACK=%t observed; zero plaintext bytes", lostACK)
		})
	}
	// An earlier original caller deadline must interrupt an actual held channel
	// wait in the mounted production handler, not a test-server-added deadline.
	blocker, err := harness.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(ctx) }()
	if err := mdmboundary.LockDeviceChannel(ctx, blocker, "lab-device"); err != nil {
		t.Fatal(err)
	}
	body, err := plist.Marshal(get)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := transport.SignMessage(ctx, body)
	if err != nil {
		t.Fatal(err)
	}
	earlier, cancelEarlier := context.WithTimeout(ctx, 2*time.Second)
	defer cancelEarlier()
	request := httptest.NewRequest(http.MethodPut, "/mdm/v1/checkin", bytes.NewReader(body)).WithContext(earlier)
	request.Header.Set("Mdm-Signature", signature)
	result := make(chan *httptest.ResponseRecorder, 1)
	go func() { out := httptest.NewRecorder(); router.ServeHTTP(out, request); result <- out }()
	observedWait := false
	observeUntil := time.NewTimer(time.Second)
	poll := time.NewTicker(10 * time.Millisecond)
waitForPG:
	for {
		select {
		case <-poll.C:
			// Observe the actual PostgreSQL wait using the local harness admin role.
			if err := harness.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event='advisory')`).Scan(&observedWait); err != nil {
				t.Fatal(err)
			}
			if observedWait {
				break waitForPG
			}
		case <-observeUntil.C:
			break waitForPG
		}
	}
	poll.Stop()
	observeUntil.Stop()
	if !observedWait {
		t.Fatal("production request never reached held PostgreSQL channel wait")
	}
	select {
	case out := <-result:
		if earlier.Err() != context.DeadlineExceeded || out.Code != http.StatusOK || out.Body.Len() != 0 {
			t.Fatalf("earlier-deadline output status=%d ctx=%v", out.Code, earlier.Err())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("production operation reset or lost the original deadline")
	}
	if err := blocker.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if status, raw := send(get); status != 200 || len(raw) == 0 {
		t.Fatalf("deadline poisoned later operation status=%d", status)
	}
	// Changing a ciphertext's immutable identity is tampering, not a repair
	// opportunity. The plaintext-producing read must refuse; do not overwrite
	// the corrupted row with fresh fixture input and call that a successful open.
	if _, err := harness.MigrationPool().Exec(ctx, "UPDATE mdm_device_escrow SET id=$1 WHERE device_channel_id='lab-device' AND token_kind='bootstrap'", uuid.New()); err != nil {
		t.Fatal(err)
	}
	if status, raw := send(get); status != http.StatusOK || len(raw) != 0 {
		t.Fatalf("tampered escrow read status=%d", status)
	}
	checkout := &mdm.CheckOut{Enrollment: authenticate.Enrollment, MessageType: mdm.MessageType{MessageType: "CheckOut"}}
	if status, _ := send(checkout); status != 200 {
		t.Fatalf("checkout status=%d", status)
	}
	response, err = transport.DoReportResultsAndFetchNext(ctx, bytes.NewReader(connectBody))
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("disabled enrolment connect status=%d", response.StatusCode)
	}
	if status, _ := send(token); status != 400 {
		t.Fatalf("checked-out token update status=%d", status)
	}
	checkedOutSigner := signer
	if status, _ := send(authenticate); status != 400 {
		t.Fatalf("checked-out identity authenticate status=%d", status)
	}
	freshSigner := issueCertificate(newChallenge())
	if bytes.Equal(freshSigner.Raw, checkedOutSigner.Raw) {
		t.Fatal("fresh profile returned checked-out identity")
	}
	signer = freshSigner
	if status, _ := send(authenticate); status != 200 {
		t.Fatalf("fresh authenticate status=%d", status)
	}
	if status, _ := send(token); status != 200 {
		t.Fatalf("token update after fresh authenticate status=%d", status)
	}
	lastLabSigner := signer
	testRuntimeAutomaticDDM(t, harness.ApplicationPool(), transport, func() {
		signer = issueCertificate(newChallenge())
	})
	signer = lastLabSigner
	pool.Close()
	if status, _ := send(authenticate); status != http.StatusServiceUnavailable {
		t.Fatalf("database outage checkin status=%d", status)
	}
	response, err = transport.DoReportResultsAndFetchNext(ctx, bytes.NewReader(connectBody))
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("database outage connect status=%d", response.StatusCode)
	}
	t.Log("production composition: public hierarchy, SCEP issuance, initial checkin, command delivery/ack and encrypted bootstrap roundtrip proven over HTTP and PostgreSQL; no lab Mac proof")
}

// accountConfigurationRecorder records which device channels the check-in
// asked to prepare an AccountConfiguration for; it never prepares one.
type accountConfigurationRecorder struct {
	mu       sync.Mutex
	channels []string
}

func (r *accountConfigurationRecorder) PrepareAccountConfiguration(_ context.Context, channel string) (func(context.Context, pgx.Tx, uuid.UUID) (bool, error), error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.channels = append(r.channels, channel)
	return nil, nil
}

func (r *accountConfigurationRecorder) Materialise(context.Context, pgx.Tx, mdmcommand.SecretDelivery) ([]byte, error) {
	return nil, mdmcommand.ErrSecretUnavailable
}

func (r *accountConfigurationRecorder) seen() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.channels...)
}
