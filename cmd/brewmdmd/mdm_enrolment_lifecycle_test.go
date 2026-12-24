package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/credentialalarm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	wire "github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
)

type fixtureMDMSigningBearer struct{}

func (fixtureMDMSigningBearer) Bearer(context.Context) (string, error) {
	return "bmv1." + uuid.NewString() + "." + base64.RawURLEncoding.EncodeToString(make([]byte, 32)), nil
}

func TestMDMEnrolmentLifecycleRuntimeRequiresEnabledDependencies(t *testing.T) {
	if runtime, err := newMDMEnrolmentLifecycleRuntime(config.Config{}, nil, nil, nil, nil, nil); err != nil || runtime != nil {
		t.Fatal("disabled lifecycle was composed")
	}
	if runtime, err := newMDMEnrolmentLifecycleRuntime(config.Config{MDM: &config.MDMConfig{}}, nil, nil, nil, nil, nil); err == nil || runtime != nil {
		t.Fatal("missing lifecycle dependencies accepted")
	}
}

func TestMDMEnrolmentLifecycleProductionComposition(t *testing.T) {
	runMDMEnrolmentLifecycleProductionComposition(t, "")
}

// With BREWMDM_MDM_DEVICE_ORIGIN set, the rendered profile's check-in, server
// and SCEP URLs move to the device origin while the browser origin check
// stays on the public origin.
func TestMDMEnrolmentLifecycleProductionCompositionUsesDeviceOrigin(t *testing.T) {
	runMDMEnrolmentLifecycleProductionComposition(t, "https://devices.synthetic.invalid")
}

func runMDMEnrolmentLifecycleProductionComposition(t *testing.T, deviceOrigin string) {
	t.Helper()
	ctx := context.Background()
	h := startLedgerSchemaHarness(t)
	wrapping, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x43}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	var instance string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	envelope, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(h.ApplicationPool()), wrapping, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := envelope.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(t.TempDir(), "hierarchy")
	if err := enrol.BootstrapHierarchy(directory); err != nil {
		t.Fatal(err)
	}
	const origin = "https://control.synthetic.invalid"
	const topic = "com.apple.mgmt.synthetic-lifecycle-runtime"
	process := config.Config{PublicOrigin: origin, MDM: &config.MDMConfig{AssetOrigin: "https://assets.example.test", SCEPCASecretReference: filepath.Join(directory, "runtime.json"), SCEPCASecretVersion: "1", DeviceOrigin: deviceOrigin}}
	endpointOrigin := origin
	if deviceOrigin != "" {
		endpointOrigin = deviceOrigin
	}
	factory, err := brewcrypto.NewTxCipherFactory(instance, wrapping)
	if err != nil {
		t.Fatal(err)
	}
	preparation, err := newMDMPreparations(process, h.ApplicationPool(), factory)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	custody, err := onboarding.NewPostgresCustody(h.ApplicationPool(), envelope)
	if err != nil {
		t.Fatal(err)
	}
	// Substitute only the external signing service. The route, CSR custody,
	// response validation and certificate import are the production code.
	signingFixture := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		csr, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		artifact, err := plist.Marshal(map[string]string{
			"PushCertRequestCSR":       base64.StdEncoding.EncodeToString(csr),
			"PushCertSignature":        base64.StdEncoding.EncodeToString([]byte("fixture signature")),
			"PushCertCertificateChain": "fixture certificate chain",
		})
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, base64.StdEncoding.EncodeToString(artifact))
	}))
	defer signingFixture.Close()
	signer, err := onboarding.NewSigningClient(signingFixture.URL+"/sign", signingFixture.Client(), fixtureMDMSigningBearer{})
	if err != nil {
		t.Fatal(err)
	}
	compose := func() (*httpapi.MDMRoutesConfig, http.Handler) {
		t.Helper()
		if !mdmDeviceInfrastructureConfigured(process.MDM) {
			t.Fatal("the fixture would not enable the daemon's device runtime")
		}
		mdmRoutes, err := newMDMRuntime(process, h.ApplicationPool(), envelope, preparation.core, preparation.credentials, preparation.escrow, preparation.verifier, nil)
		if err != nil {
			t.Fatal(err)
		}
		sessions := auth.NewStore(h.ApplicationPool())
		lifecycle, err := newMDMEnrolmentLifecycleRuntime(process, h.ApplicationPool(), envelope, sessions, mdmRoutes, preparation.core)
		if err != nil {
			t.Fatal(err)
		}
		_, wizard, err := newMDMConsoleRuntime(process, h.ApplicationPool(), envelope, sessions, nil)
		if err != nil {
			t.Fatal(err)
		}
		wizard.Service, err = httpapi.NewMDMPushOnboardingService(h.ApplicationPool(), custody, signer)
		if err != nil {
			t.Fatal(err)
		}
		router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "test", Ready: databaseReadiness{pool: h.ApplicationPool()}, MDM: mdmRoutes, MDMEnrolmentLifecycle: lifecycle, MDMOnboarding: wizard})
		if err != nil {
			t.Fatal(err)
		}
		return mdmRoutes, router
	}
	mdmRoutes, router := compose()
	authority := mdmRoutes.SCEP.(*mdmSCEPHandler).authority
	user, session := uuid.New(), uuid.New()
	token := bytes.Repeat([]byte{0x12}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrf := bytes.Repeat([]byte{0x23}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	tokenDigest := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), token...))
	csrfDigest := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), csrf...))
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, []any{user}},
		{`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, []any{session, user, tokenDigest[:], csrfDigest[:]}},
	} {
		if _, err := h.ApplicationPool().Exec(ctx, stmt.sql, stmt.args...); err != nil {
			t.Fatal(err)
		}
	}
	testdb.SignIn(ctx, t, h.ApplicationPool(), session)
	request := func(path, body, key string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Mode", "cors")
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		csrfText := base64.RawURLEncoding.EncodeToString(csrf)
		r.Header.Set("X-CSRF-Token", csrfText)
		r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(token), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrfText, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		response := httptest.NewRecorder()
		router.ServeHTTP(response, r)
		return response
	}
	if before := request("/api/v1/mdm/enrolment-profiles", `{"platform":"macOS"}`, "synthetic-before-commissioning"); before.Code != http.StatusServiceUnavailable {
		t.Fatalf("enrolment before push setup: %d", before.Code)
	}
	beginPush := func(key string) (string, *x509.CertificateRequest) {
		t.Helper()
		start := request("/api/v1/mdm/onboarding/start", "{}", key)
		var response struct {
			ID            string `json:"id"`
			SignedRequest string `json:"signedRequest"`
		}
		if start.Code != http.StatusOK || json.Unmarshal(start.Body.Bytes(), &response) != nil || response.SignedRequest == "" {
			t.Fatalf("start did not return a portal upload artifact: %d", start.Code)
		}
		var csrDER []byte
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT csr_der FROM mdm_push_onboarding_sessions WHERE onboarding_id=$1`, response.ID).Scan(&csrDER); err != nil {
			t.Fatal(err)
		}
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil || csr.CheckSignature() != nil {
			t.Fatal("invalid pending CSR")
		}
		return response.ID, csr
	}
	uploadPush := func(id string, csr *x509.CertificateRequest, pushTopic string, serial int64, expiresAt time.Time, want int) []byte {
		t.Helper()
		template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "synthetic push", ExtraNames: []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}, Value: pushTopic}}}, NotBefore: now.Add(-time.Hour), NotAfter: expiresAt, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		der, err := x509.CreateCertificate(rand.Reader, template, authority.Certificate, csr.PublicKey, authority.Key)
		if err != nil {
			t.Fatal(err)
		}
		body := `{"certificate":"` + base64.StdEncoding.EncodeToString(der) + `","accountHint":"synthetic account"}`
		if result := request("/api/v1/mdm/onboarding/"+id+"/certificate", body, ""); result.Code != want {
			t.Fatalf("upload push certificate: %d, want %d", result.Code, want)
		}
		return der
	}
	// Use X.509's second precision so the fixture can assert the stored expiry
	// exactly. Only the accepted renewal falls within the alarm schedule.
	originalExpiry := now.Truncate(time.Second).Add(90 * 24 * time.Hour)
	renewalExpiry := now.Truncate(time.Second).Add(24 * time.Hour)
	id, csr := beginPush("synthetic-original-push-request")
	uploadPush(id, csr, topic, 1, originalExpiry, http.StatusNoContent)
	issuedResponse := request("/api/v1/mdm/enrolment-profiles", `{"platform":"macOS"}`, "synthetic-runtime-issue-key")
	defer clear(issuedResponse.Body.Bytes())
	if issuedResponse.Code != 201 {
		t.Fatalf("production issue status=%d", issuedResponse.Code)
	}
	var issued enrolmentlife.IssueResult
	if err := json.Unmarshal(issuedResponse.Body.Bytes(), &issued); err != nil {
		t.Fatal(err)
	}
	defer clear(issued.Profile)
	if !issued.Valid() || issued.Receipt.IssuedByOwnerUserID != user {
		t.Fatal("invalid production receipt")
	}
	cms, err := pkcs7.Parse(issued.Profile)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(cms.Content)
	roots := x509.NewCertPool()
	roots.AddCert(authority.Root)
	if err := cms.VerifyWithChainAtTime(roots, issued.Receipt.IssuedAt); err != nil {
		t.Fatal(err)
	}
	if !cms.GetOnlySigner().Equal(authority.Certificate) {
		t.Fatal("runtime did not reuse SCEP signer")
	}
	var payload struct {
		PayloadContent []struct {
			PayloadType    string
			CheckInURL     string
			ServerURL      string
			Topic          string
			PayloadContent struct {
				Challenge string
				URL       string
			}
		}
	}
	if err := plist.Unmarshal(cms.Content, &payload); err != nil {
		t.Fatal(err)
	}
	var challenge string
	for _, p := range payload.PayloadContent {
		switch p.PayloadType {
		case "com.apple.security.scep":
			challenge = p.PayloadContent.Challenge
			if p.PayloadContent.URL != endpointOrigin+"/mdm/v1/scep" {
				t.Fatal("wrong SCEP URL")
			}
		case "com.apple.mdm":
			if p.CheckInURL != endpointOrigin+"/mdm/v1/checkin" || p.ServerURL != endpointOrigin+"/mdm/v1/connect" || p.Topic != topic {
				t.Fatal("wrong MDM endpoints/topic")
			}
		}
	}
	if challenge == "" {
		t.Fatal("missing request-time challenge")
	}
	replayResponse := request("/api/v1/mdm/enrolment-profiles", `{"platform":"macOS"}`, "synthetic-runtime-issue-key")
	var replay enrolmentlife.IssueResult
	if err := json.Unmarshal(replayResponse.Body.Bytes(), &replay); err != nil {
		t.Fatal(err)
	}
	if replayResponse.Code != 200 || replay.Profile != nil || !reflect.DeepEqual(replay.Receipt, issued.Receipt) {
		t.Fatal("production replay reissued or changed receipt")
	}
	deviceKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	deviceTemplate := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "synthetic lifecycle device"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, deviceTemplate, authority.Certificate, &deviceKey.PublicKey, authority.Key)
	if err != nil {
		t.Fatal(err)
	}
	deviceCertificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	identities := enrol.NewPostgresIdentityStore(h.ApplicationPool())
	accepted, err := identities.ConsumeAndRecord(ctx, challenge, deviceCertificate)
	if err != nil || !accepted {
		t.Fatalf("production challenge acceptance=%t err=%v", accepted, err)
	}
	// Drive the mounted production signed HTTP path, not a separate legacy
	// check-in service that bypasses the runtime under qualification.
	server := httptest.NewServer(router)
	defer server.Close()
	transport := protocol.NewTransport(protocol.WithSignMessage(), protocol.WithIdentityProvider(func(context.Context) (*x509.Certificate, crypto.PrivateKey, error) {
		return deviceCertificate, deviceKey, nil
	}), protocol.WithMDMURLs(server.URL+"/mdm/v1/connect", server.URL+"/mdm/v1/checkin"))
	send := func(message any) int {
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
		if _, err := io.Copy(io.Discard, response.Body); err != nil {
			t.Fatal(err)
		}
		return response.StatusCode
	}
	enrollment := wire.Enrollment{UDID: "synthetic-runtime-channel"}
	authenticate := &wire.Authenticate{Enrollment: enrollment, MessageType: wire.MessageType{MessageType: "Authenticate"}, Topic: topic}
	if status := send(authenticate); status != 200 {
		t.Fatalf("production Authenticate status=%d", status)
	}
	if status := send(&wire.TokenUpdate{Enrollment: enrollment, MessageType: wire.MessageType{MessageType: "TokenUpdate"}, Topic: topic, PushMagic: "synthetic", Token: []byte{0}}); status != 200 {
		t.Fatalf("production TokenUpdate status=%d", status)
	}
	var target, generation uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT e.id,d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.device_channel_id=$1`, enrollment.UDID).Scan(&target, &generation); err != nil {
		t.Fatal(err)
	}
	initialCommand := consumeRuntimeEnrolmentInformation(ctx, t, h.ApplicationPool(), transport, enrollment.UDID, target)
	id, csr = beginPush("synthetic-renewal-push-request")
	uploadPush(id, csr, "com.apple.mgmt.different-identity", 3, originalExpiry, http.StatusConflict)
	renewed := uploadPush(id, csr, topic, 4, renewalExpiry, http.StatusNoContent)
	_, router = compose()
	restarted := httptest.NewServer(router)
	defer restarted.Close()
	transport = protocol.NewTransport(protocol.WithSignMessage(), protocol.WithIdentityProvider(func(context.Context) (*x509.Certificate, crypto.PrivateKey, error) {
		return deviceCertificate, deviceKey, nil
	}), protocol.WithMDMURLs(restarted.URL+"/mdm/v1/connect", restarted.URL+"/mdm/v1/checkin"))
	active, err := custody.Load(ctx)
	if err != nil || !bytes.Equal(active.Certificate.Leaf.Raw, renewed) {
		t.Fatal("runtime did not select the renewed credential")
	}
	// An enrolled signer retains its existing session authority, not the
	// right to Authenticate again and reset the device's generation.
	if status := send(authenticate); status != http.StatusBadRequest {
		t.Fatalf("already-enrolled Authenticate after renewal and restart: %d, want 400", status)
	}
	idle, err := plist.Marshal(map[string]any{"UDID": enrollment.UDID, "Status": "Idle"})
	if err != nil {
		t.Fatal(err)
	}
	connected, err := transport.DoReportResultsAndFetchNext(ctx, bytes.NewReader(idle))
	if err != nil {
		t.Fatal(err)
	}
	connectBytes, err := io.Copy(io.Discard, connected.Body)
	_ = connected.Body.Close()
	if err != nil || connected.StatusCode != http.StatusOK || connectBytes != 0 {
		t.Fatalf("retained signer Connect after renewal and restart: status=%d bytes=%d err=%v", connected.StatusCode, connectBytes, err)
	}
	if status := send(&wire.TokenUpdate{Enrollment: enrollment, MessageType: wire.MessageType{MessageType: "TokenUpdate"}, Topic: topic, PushMagic: "synthetic", Token: []byte{1}}); status != http.StatusOK {
		t.Fatalf("retained signer TokenUpdate after renewal and restart: %d", status)
	}
	var retained, retainedGeneration uuid.UUID
	var retainedTopic, retainedToken string
	var tally int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT e.id,d.authentication_generation,e.topic,e.token_hex,e.token_update_tally FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.device_channel_id=$1`, enrollment.UDID).Scan(&retained, &retainedGeneration, &retainedTopic, &retainedToken, &tally); err != nil {
		t.Fatal(err)
	}
	if retained != target || retainedGeneration != generation || retainedTopic != topic || retainedToken != "01" || tally != 2 {
		t.Fatal("same-topic renewal did not preserve the enrolment, generation and topic with the updated token")
	}
	pending := seedRuntimePendingRetirement(ctx, t, h.ApplicationPool(), enrollment.UDID)
	retired := request("/api/v1/mdm/enrolment-retirements", `{"enrolmentId":"`+target.String()+`"}`, "synthetic-runtime-retire-key")
	if retired.Code != 200 {
		t.Fatalf("production retirement status=%d", retired.Code)
	}
	var retiredEnvelope struct {
		Receipt enrolmentlife.RetirementReceipt `json:"receipt"`
	}
	if err := json.Unmarshal(retired.Body.Bytes(), &retiredEnvelope); err != nil {
		t.Fatal(err)
	}
	retirement := retiredEnvelope.Receipt
	if retirement.LineageCount != 2 {
		t.Fatalf("production retirement omitted pending ADE lineage: %d", retirement.LineageCount)
	}
	var pendingState string
	var pendingEvents int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT state,(SELECT count(*) FROM mdm_ade_bridge_events WHERE challenge_sha256=$1 AND kind='retired' AND retirement_id=$2) FROM mdm_ade_enrolment_bridges WHERE challenge_sha256=$1`, pending[:], retirement.RetirementID).Scan(&pendingState, &pendingEvents); err != nil || pendingState != "retired" || pendingEvents != 1 {
		t.Fatalf("production ADE retirement state=%s events=%d err=%v", pendingState, pendingEvents, err)
	}
	if status := send(authenticate); status != http.StatusBadRequest {
		t.Fatalf("production retirement resurrected status=%d", status)
	}
	var receipts, audits, outbox, commands, revoked int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_profile_issuance_receipts)+(SELECT count(*) FROM mdm_enrolment_retirement_receipts),(SELECT count(*) FROM audit_events),(SELECT count(*) FROM outbox_events),(SELECT count(*) FROM mdm_commands WHERE command_uuid<>$1),(SELECT count(*) FROM mdm_scep_identities WHERE revoked_at IS NOT NULL)`, initialCommand).Scan(&receipts, &audits, &outbox, &commands, &revoked); err != nil || receipts != 2 || audits != 2 || outbox != 2 || commands != 0 || revoked != 0 {
		t.Fatalf("production effects=%d/%d/%d commands=%d revoked=%d err=%v", receipts, audits, outbox, commands, revoked, err)
	}

	// Run after the original retirement checks so maintenance cannot affect
	// their exact audit and queue counts. If the expiry projection still
	// points to the original certificate, the sweep cannot raise this alarm.
	publisher, err := notification.NewPublisher(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	maintenance, err := newMDMMaintenanceRuntime(process, h.ApplicationPool(), audit.NewPostgresAppender(), preparation.credentials, publisher, nil)
	if err != nil {
		t.Fatal(err)
	}
	runner, ok := maintenance.(*periodicMDMMaintenanceRunner)
	if !ok {
		t.Fatal("MDM maintenance was not composed after restart")
	}
	// No ADE token is stored. Leave that custody intact and suppress only
	// the unrelated outbound TLS probe, as the scheduled ADE fixture does.
	runner.tlsExpiry = nil
	workerCtx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	done := make(chan error, 1)
	go func() { done <- runner.Run(workerCtx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("MDM maintenance stopped with an error: %v", err)
		}
	}()
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		// As in the notification reader, expiry and recording time identify
		// the audit for this window, not an audit for the same expiry in another window.
		var recorded bool
		err := h.ApplicationPool().QueryRow(workerCtx, `
			SELECT EXISTS (
				SELECT 1 FROM mdm_credential_expiry_alarms alarm
				JOIN audit_events a ON (a.data->>'expiresAt')::timestamptz=alarm.expires_at
				AND alarm.recorded_at=a.occurred_at
				JOIN outbox_events o ON o.topic='audit.event-recorded' AND o.payload->>'auditEventId'=a.id::text
				WHERE alarm.credential_kind=$1 AND alarm.expires_at=$2 AND alarm.alarm_window=$3
				AND a.event_type=$4 AND a.data->>'cause'='renewal-window'
			)`, credentialalarm.KindPushCertificate, renewalExpiry, credentialalarm.Window7, audit.MDMPushCertificateExpiring).Scan(&recorded)
		if workerCtx.Err() != nil {
			t.Fatal("MDM maintenance did not record the renewal's 7-day expiry alarm and audit outbox event")
		}
		if err != nil {
			t.Fatal(err)
		}
		if recorded {
			break
		}
		select {
		case <-tick.C:
		case <-workerCtx.Done():
			t.Fatal("MDM maintenance did not record the renewal's 7-day expiry alarm and audit outbox event")
		}
	}
}
