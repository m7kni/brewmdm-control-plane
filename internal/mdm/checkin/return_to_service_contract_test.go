package checkin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/capture"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkinlimits"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
)

type policyRecorder struct {
	*PostgresService
	calls            atomic.Int32
	allowed          atomic.Bool
	consumers        atomic.Int32
	bootstrapRefused atomic.Bool
}

func (s *policyRecorder) AuthorizeCertificate(ctx context.Context, cert *x509.Certificate, e *mdm.Enrollment) error {
	s.calls.Add(1)
	err := s.PostgresService.AuthorizeCertificate(ctx, cert, e)
	s.allowed.Store(err == nil)
	return err
}
func (s *policyRecorder) ReturnToServiceWithCertificate(ctx context.Context, cert *x509.Certificate, request *ReturnToServiceRequest) ([]byte, error) {
	s.consumers.Add(1)
	return s.PostgresService.ReturnToServiceWithCertificate(ctx, cert, request)
}

// Observe the concrete owner's actual error without changing its result or
// authorization. Empty200 alone cannot prove stale-bootstrap refusal because
// the native transport deliberately hides non-auth service errors.
func (s *policyRecorder) GetBootstrapTokenWithCertificate(ctx context.Context, cert *x509.Certificate, message *mdm.GetBootstrapToken) ([]byte, error) {
	body, err := s.PostgresService.GetBootstrapTokenWithCertificate(ctx, cert, message)
	s.bootstrapRefused.Store(err != nil)
	return body, err
}

type policyVerifier struct {
	SignatureVerifier
	calls atomic.Int32
}

func (v *policyVerifier) VerifyRequest(request *http.Request, body []byte) (*x509.Certificate, error) {
	v.calls.Add(1)
	return v.SignatureVerifier.VerifyRequest(request, body)
}
func (*policyRecorder) GetToken(context.Context, *mdm.GetToken) ([]byte, error) {
	panic("OD1 invoked legacy GetToken issuer")
}

type policyLog struct {
	sync.Mutex
	bytes.Buffer
}

func (b *policyLog) Write(p []byte) (int, error) {
	b.Lock()
	defer b.Unlock()
	return b.Buffer.Write(p)
}
func (b *policyLog) text() string { b.Lock(); defer b.Unlock(); return b.String() }

type policyFixture struct {
	h                *testdb.Harness
	ctx              context.Context
	service          *PostgresService
	recorder         *policyRecorder
	server           *httptest.Server
	custody          *brewcrypto.InstanceDEKManager
	factory          *brewcrypto.TxCipherFactory
	logs             *policyLog
	verifier         *policyVerifier
	captureDirectory string
	queries          *queryHook
}

func newPolicyFixture(t *testing.T) *policyFixture {
	t.Helper()
	// The policy assertions now use the same real static-crypto/MaxConns1
	// owner graph as signed check-in, not local fake AEAD or unsigned escrow.
	return policyFixtureOn(t, newOwnedCheckinGraph(t))
}

func policyFixtureOn(t *testing.T, graph *ownedCheckinGraph) *policyFixture {
	t.Helper()
	h := graph.f.h
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	t.Cleanup(cancel)
	custody, service := graph.f.manager, graph.service
	recorder := &policyRecorder{PostgresService: service}
	verifier, err := mdmboundary.NewSignatureVerifier(0)
	if err != nil {
		t.Fatal(err)
	}
	logs := &policyLog{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	counted := &policyVerifier{SignatureVerifier: verifier}
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil { // #nosec G302 -- Private capture test directory requires owner traversal, unlike a regular file.
		t.Fatal(err)
	}
	oldSource := capture.BuildSourceSHA
	capture.BuildSourceSHA = "be62c627643cf88c62c069a35f41659086e71a19"
	t.Cleanup(func() { capture.BuildSourceSHA = oldSource })
	captured, err := capture.New(capture.Settings{Until: time.Now().Add(30 * time.Minute).Truncate(time.Second), Directory: directory}, h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := captured.Close(); err != nil {
			t.Error(err)
		}
	})
	handler := NewHandler(HandlerConfig{Verifier: counted, Service: recorder, Capture: captured})
	deadline, _ := ctx.Deadline()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestContext, cancel := context.WithDeadline(r.Context(), deadline)
		defer cancel()
		handler.ServeHTTP(w, r.WithContext(requestContext))
	}))
	t.Cleanup(server.Close)
	return &policyFixture{h: h, ctx: ctx, service: service, recorder: recorder, server: server, custody: custody, factory: graph.f.p.factory, logs: logs, verifier: counted, captureDirectory: directory, queries: graph.f.queries}
}
func (f *policyFixture) device(t *testing.T, channel string) (*protocol.Transport, *x509.Certificate, uuid.UUID) {
	t.Helper()
	transport, cert := issuedSignerTransport(t, f.h, f.server)
	requireSignedStatus(f.ctx, t, transport, raceAuthenticate(channel), 200)
	requireSignedStatus(f.ctx, t, transport, raceToken(t, channel, "policy"), 200)
	var id uuid.UUID
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1`, channel).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return transport, cert, id
}
func (f *policyFixture) eligible(t *testing.T, channel string) {
	t.Helper()
	// Synthetic owner-seeded ADE=true: unreachable production state until the
	// separate authoritative ADE writer and owner authoring exist.
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_devices SET platform='ios',model_family='iPhone',operating_system='iOS',os_version='27.0' WHERE device_channel_id=$1;`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_enrolments SET ade=true,supervised=true WHERE device_channel_id=$1`, channel); err != nil {
		t.Fatal(err)
	}
}

var wifiCanary = []byte("synthetic-WiFi-canary-credential")
var bootstrapCanary = []byte("synthetic-bootstrap-canary-token")

func (f *policyFixture) plan(t *testing.T, id uuid.UUID, channel string, cert *x509.Certificate, withSecrets bool) uuid.UUID {
	t.Helper()
	actor, err := rolefixture.Create(f.ctx, f.h.MigrationPool(), rolefixture.RoleSpec{Role: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	return f.planForActor(t, id, channel, cert, withSecrets, actor)
}

func (f *policyFixture) planForActor(t *testing.T, id uuid.UUID, channel string, cert *x509.Certificate, withSecrets bool, actor uuid.UUID) uuid.UUID {
	t.Helper()
	plan, session := uuid.New(), uuid.New()
	digest := sha256.Sum256(cert.Raw)
	var wifiDigest []byte
	if withSecrets {
		d := sha256.Sum256(wifiCanary)
		wifiDigest = d[:]
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_return_to_service_plans(id,enrolment_id,device_channel_id,approved_certificate_sha256,approved_by,approved_session_id,approved_at,expires_at,app_preservation,preserve_data_plan,should_retry_enrollment,wifi_sha256) VALUES($1,$2,$3,$4,$5,$6,clock_timestamp()-interval '1 second',clock_timestamp()+interval '1 hour',$7,true,true,$8)`, plan, id, channel, digest[:], actor, session, withSecrets, wifiDigest); err != nil {
		t.Fatal(err)
	}
	if withSecrets {
		record := rtsWiFiRecordID(plan)
		sealed, err := mdmboundary.SealEscrow(f.ctx, f.custody, record.String(), wifiCanary)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_return_to_service_wifi(plan_id,record_id,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,$2,$3,$4,$5,$6,$7)`, plan, record, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag); err != nil {
			t.Fatal(err)
		}
		// This is already a migration-role approval/custody STORAGE fixture.
		// Its approved signer may intentionally be stale, so it must not be
		// used to impersonate a current signed SetBootstrap actor. Seed actual
		// production-format ciphertext; signed setter proof is separate.
		bootstrapID := escrowRecordID("bootstrap", channel)
		bootstrap, sealErr := mdmboundary.SealEscrow(f.ctx, f.custody, bootstrapID.String(), bootstrapCanary)
		if sealErr != nil {
			t.Fatal(sealErr)
		}
		params, paramErr := escrowParams(bootstrapID, channel, "bootstrap", bootstrap, pgconv.Timestamptz(time.Now().UTC()))
		if paramErr != nil {
			t.Fatal(paramErr)
		}
		if err = mdmdb.New(f.h.MigrationPool()).UpsertMDMDeviceEscrow(f.ctx, params); err != nil {
			t.Fatal(err)
		}
	}
	t.Log("synthetic; owner-seeded ADE and approved plan; unreachable production state; consumer proof only")
	return plan
}
func (f *policyFixture) snapshot(t *testing.T, plan uuid.UUID) []byte {
	t.Helper()
	var b []byte
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT jsonb_build_object('plan',(SELECT to_jsonb(p) FROM mdm_return_to_service_plans p WHERE id=$1),'wifi',(SELECT to_jsonb(w) FROM mdm_return_to_service_wifi w WHERE plan_id=$1),'bootstrap',(SELECT to_jsonb(e) FROM mdm_device_escrow e JOIN mdm_return_to_service_plans p USING(device_channel_id) WHERE p.id=$1 AND token_kind='bootstrap'),'audits',(SELECT jsonb_agg(to_jsonb(a) ORDER BY a.id) FROM audit_events a WHERE data->>'planId'=$1::text))`, plan).Scan(&b); err != nil {
		t.Fatal(err)
	}
	return b
}

func (f *policyFixture) custodySnapshot(t *testing.T, plan uuid.UUID) []byte {
	t.Helper()
	var b []byte
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT jsonb_build_object('plan',(SELECT to_jsonb(p) FROM mdm_return_to_service_plans p WHERE id=$1),'wifi',(SELECT to_jsonb(w) FROM mdm_return_to_service_wifi w WHERE plan_id=$1),'bootstrap',(SELECT to_jsonb(e) FROM mdm_device_escrow e JOIN mdm_return_to_service_plans p USING(device_channel_id) WHERE p.id=$1 AND token_kind='bootstrap'))`, plan).Scan(&b); err != nil {
		t.Fatal(err)
	}
	return b
}
func (f *policyFixture) scanPolicyOutputs(t *testing.T, extra ...[]byte) {
	t.Helper()
	var audits []byte
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT jsonb_agg(data) FROM audit_events`).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	outputs := append([][]byte{[]byte(f.logs.text()), audits}, extra...)
	// Root-scoped reads keep the walk inside this test's private capture directory.
	root, err := os.OpenRoot(f.captureDirectory)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	err = fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		raw, err := fs.ReadFile(root.FS(), name)
		if err != nil {
			return err
		}
		outputs = append(outputs, raw)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, output := range outputs {
		for _, forbidden := range [][]byte{wifiCanary, bootstrapCanary, []byte(base64.StdEncoding.EncodeToString(wifiCanary)), []byte(base64.StdEncoding.EncodeToString(bootstrapCanary)), []byte("TokenParameters"), []byte("Mdm-Signature"), []byte("<key>MessageType</key>"), syntheticRTSRequest, syntheticGetTokenRequest} {
			if bytes.Contains(output, forbidden) {
				t.Fatal("R13 secret/request material in telemetry/audit/error/capture")
			}
		}
	}
}

//go:embed testdata/policy/return-to-service.plist
var syntheticRTSRequest []byte

//go:embed testdata/policy/get-token.plist
var syntheticGetTokenRequest []byte

func syntheticPolicyRequest(raw []byte, channel string) map[string]any {
	var fields map[string]any
	if err := plist.Unmarshal(raw, &fields); err != nil {
		panic("invalid embedded synthetic schema fixture")
	}
	fields["UDID"] = channel
	return fields
}
func rtsRequest(channel string) map[string]any {
	return syntheticPolicyRequest(syntheticRTSRequest, channel)
}
func tokenRequest(channel string) map[string]any {
	return syntheticPolicyRequest(syntheticGetTokenRequest, channel)
}
func requirePolicyEmpty(t *testing.T, reply signedReply, status int) {
	t.Helper()
	if reply.err != nil || reply.status != status || len(reply.body) != 0 || reply.contentType != "" {
		t.Fatalf("policy response status=%d bytes=%d err=%v want=%d empty", reply.status, len(reply.body), reply.err, status)
	}
}
func requireRTS(t *testing.T, reply signedReply, enabled bool) map[string]any {
	t.Helper()
	if reply.err != nil || reply.status != 200 || reply.contentType != "application/x-apple-aspen-mdm" {
		t.Fatalf("RTS status=%d bytes=%d err=%v want200", reply.status, len(reply.body), reply.err)
	}
	var envelope map[string]any
	if err := plist.Unmarshal(reply.body, &envelope); err != nil {
		t.Fatal(err)
	}
	dictionary, ok := envelope["ReturnToService"].(map[string]any)
	if !ok || dictionary["Enabled"] != enabled {
		t.Fatalf("RTS enabled mismatch (want=%v)", enabled)
	}
	if !enabled && (len(envelope) != 1 || len(dictionary) != 1) {
		t.Fatal("disabled response leaked extra keys")
	}
	if _, ok := dictionary["MDMProfileData"]; ok {
		t.Fatal("MDMProfileData emitted")
	}
	return envelope
}
func (f *policyFixture) reason(t *testing.T, id uuid.UUID, want string) {
	t.Helper()
	var got string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT data->>'reason' FROM audit_events WHERE event_type='mdm.return-to-service.answered' AND subject_id=$1 ORDER BY occurred_at DESC LIMIT 1`, id).Scan(&got); err != nil || got != want {
		t.Fatalf("audit reason=%q want=%q err=%v", got, want, err)
	}
}
func (f *policyFixture) direct(t *testing.T, body []byte, signature string) signedReply {
	t.Helper()
	req, err := http.NewRequestWithContext(f.ctx, http.MethodPut, f.server.URL+"/mdm/v1/checkin", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if signature != "" {
		req.Header.Set("Mdm-Signature", signature)
	}
	response, err := f.server.Client().Do(req)
	if err != nil {
		return signedReply{err: err}
	}
	defer func() { _ = response.Body.Close() }()
	raw, err := io.ReadAll(response.Body)
	if response.StatusCode == 400 && response.Header.Get("Content-Type") != "" {
		t.Fatal("refusal has Content-Type")
	}
	return signedReply{status: response.StatusCode, body: raw, err: err, contentType: response.Header.Get("Content-Type")}
}

func TestGetTokenPolicyAuthenticationGuards(t *testing.T) {
	f := newPolicyFixture(t)
	a, certA, _ := f.device(t, "token-A")
	b, _, idB := f.device(t, "token-B")
	check := func(name string, transport *protocol.Transport, channel string, allowed bool) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			before := lifecycleSnapshot(t, f.h, channel)
			requirePolicyEmpty(t, runSignedCheckin(f.ctx, transport, tokenRequest(channel)), 400)
			if f.recorder.allowed.Load() != allowed {
				t.Fatalf("%s authorization boundary: allowed=%v want=%v (400 alone is insufficient)", name, f.recorder.allowed.Load(), allowed)
			}
			if !bytes.Equal(before, lifecycleSnapshot(t, f.h, channel)) {
				t.Fatal("token changed lifecycle")
			}
		})
	}
	check("G5-positive", b, "token-B", true)
	check("G5-wrong-enrolment", a, "token-B", false)
	for _, fields := range []map[string]any{{"MessageType": "GetToken", "UDID": "token-A", "TokenServiceType": ""}, {"MessageType": "GetToken", "UDID": "token-A", "TokenServiceType": "com.apple.watch.pairing"}} {
		calls := f.recorder.calls.Load()
		requirePolicyEmpty(t, runSignedCheckin(f.ctx, a, fields), 400)
		if f.recorder.calls.Load() != calls {
			t.Fatal("G4 Validate refusal reached authorizer")
		}
	}
	// Independent unsigned and authentic CMS tamper vectors. No request/signature
	// is persisted in receipts; only result/count witnesses are logged.
	body, err := plist.Marshal(tokenRequest("token-A"))
	if err != nil {
		t.Fatal(err)
	}
	signature, err := a.SignMessage(f.ctx, body)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []struct {
		name      string
		body      []byte
		signature string
	}{{"G6-unsigned", body, ""}, {"G6-tampered", append(append([]byte(nil), body...), []byte(" \n")...), signature}} {
		t.Run(invalid.name, func(t *testing.T) {
			calls := f.recorder.calls.Load()
			requirePolicyEmpty(t, f.direct(t, invalid.body, invalid.signature), 400)
			if f.recorder.calls.Load() != calls {
				t.Fatal("signature refusal reached authorizer")
			}
		})
	}
	replacement, _ := issuedSuccessorTransport(t, f.h, f.server, certA)
	requireSignedStatus(f.ctx, t, replacement, raceAuthenticate("token-A"), 200)
	requireSignedStatus(f.ctx, t, replacement, raceToken(t, "token-A", "replacement"), 200)
	check("G6-superseded", a, "token-A", false)
	if _, err = f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_enrolments SET enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, idB); err != nil {
		t.Fatal(err)
	}
	check("G9-disabled", b, "token-B", false)
	// Restored enabled positive, then an actual retired-channel barrier.
	if _, err = f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_enrolments SET enabled=true,token_update_tally=1,topic='synthetic-topic',push_magic='synthetic-magic',token_hex='aabb' WHERE id=$1`, idB); err != nil {
		t.Fatal(err)
	}
	check("G9-enabled-control", b, "token-B", true)
	retirement := uuid.New()
	actor := uuid.New()
	d := sha256.Sum256([]byte(retirement.String()))
	if _, err = rolefixture.Create(f.ctx, f.h.MigrationPool(), rolefixture.RoleSpec{UserID: actor, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	if _, err = f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_enrolment_retirement_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,target_enrolment_id,device_channel_id,retired_at,enrolment_count,identity_count,lineage_count,parked_command_count) VALUES($1,$2,$3,$2,$4,'token-B',clock_timestamp(),1,1,1,0)`, retirement, d[:], actor, idB); err != nil {
		t.Fatal(err)
	}
	if _, err = f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_retired_device_channels(device_channel_id,retirement_id,retired_at) VALUES('token-B',$1,clock_timestamp())`, retirement); err != nil {
		t.Fatal(err)
	}
	check("G9-retired", b, "token-B", false)
	// G12 genuine query failure DURING auth, not a nonexistent post-auth issuer.
	if _, err = f.h.MigrationPool().Exec(f.ctx, `REVOKE SELECT ON mdm_certificate_auth_associations FROM brewmdm_app`); err != nil {
		t.Fatal(err)
	}
	requirePolicyEmpty(t, runSignedCheckin(f.ctx, replacement, tokenRequest("token-A")), 503)
	if _, err = f.h.MigrationPool().Exec(f.ctx, `GRANT SELECT ON mdm_certificate_auth_associations TO brewmdm_app`); err != nil {
		t.Fatal(err)
	}
	check("G12-restored-control", replacement, "token-A", true)
	logs := f.logs.text()
	if !strings.Contains(logs, "authorization-refused") || !strings.Contains(logs, "policy-refused") || !strings.Contains(logs, "unavailable") {
		t.Fatal("missing closed refusal witnesses")
	}
	if strings.Contains(logs, fmt.Sprintf("%x", sha256.Sum256(certA.Raw))) || strings.Contains(logs, "token-A") || strings.Contains(logs, "TokenParameters") {
		t.Fatal("token telemetry disclosed request identity")
	}
}

func TestReturnToServiceVictimAndDecodeGuards(t *testing.T) {
	f := newPolicyFixture(t)
	a, _, _ := f.device(t, "victim-A")
	b, certB, idB := f.device(t, "victim-B")
	f.eligible(t, "victim-B")
	plan := f.plan(t, idB, "victim-B", certB, true)
	before := f.snapshot(t, plan)
	consumerEntries := f.recorder.consumers.Load()
	negative := runSignedCheckin(f.ctx, a, rtsRequest("victim-B"))
	// Record what a missing refusal would release before asserting the refusal.
	// Failure output holds only booleans and counts, never the synthetic secrets.
	var observed map[string]any
	_ = plist.Unmarshal(negative.body, &observed)
	wifiReleased, bootstrapReleased := false, false
	if dictionary, ok := observed["ReturnToService"].(map[string]any); ok {
		wifiBytes, _ := dictionary["WiFiProfileData"].([]byte)
		bootstrapBytes, _ := dictionary["BootstrapToken"].([]byte)
		wifiReleased = bytes.Equal(wifiBytes, wifiCanary)
		bootstrapReleased = bytes.Equal(bootstrapBytes, bootstrapCanary)
	}
	var observedState string
	var observedWiFiRows int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT state,(SELECT count(*) FROM mdm_return_to_service_wifi WHERE plan_id=$1) FROM mdm_return_to_service_plans WHERE id=$1`, plan).Scan(&observedState, &observedWiFiRows); err != nil {
		t.Fatal(err)
	}
	t.Logf("R9 witness: status=%d state=%s wifiRows=%d wifiCanaryReleased=%v bootstrapCanaryReleased=%v", negative.status, observedState, observedWiFiRows, wifiReleased, bootstrapReleased)
	requirePolicyEmpty(t, negative, 400)
	if f.recorder.consumers.Load() != consumerEntries {
		t.Fatal("R9 wrong signer reached locked consumer")
	}
	if !bytes.Equal(before, f.snapshot(t, plan)) {
		t.Fatal("R9 wrong signer consumed victim plan/custody/audit")
	}
	t.Log("R9 negative victim: approved plan, Wi-Fi and bootstrap untouched; empty400")
	for _, fields := range []map[string]any{{"MessageType": "ReturnToService"}, {"MessageType": "ReturnToService", "UDID": ""}, {"MessageType": "ReturnToService", "UDID": 42}, {"MessageType": "returntoservice", "UDID": "victim-B"}, {"MessageType": "ReturnToService", "UDID": "victim-B", "EnrollmentID": ""}, {"MessageType": "ReturnToService", "UDID": "victim-B", "EnrollmentUserID": "user"}, {"MessageType": "ReturnToService", "UDID": "victim-B", "UserID": ""}, {"MessageType": "ReturnToService", "UDID": "victim-B", "UserShortName": ""}} {
		calls := f.recorder.calls.Load()
		consumers := f.recorder.consumers.Load()
		requirePolicyEmpty(t, runSignedCheckin(f.ctx, b, fields), 400)
		if f.recorder.calls.Load() != calls || f.recorder.consumers.Load() != consumers {
			t.Fatal("R10 malformed/user identity reached authorizer")
		}
		if !bytes.Equal(before, f.snapshot(t, plan)) {
			t.Fatal("R10 changed victim state")
		}
	}
	raw, err := plist.Marshal(rtsRequest("victim-B"))
	if err != nil {
		t.Fatal(err)
	}
	calls := f.recorder.calls.Load()
	requirePolicyEmpty(t, f.direct(t, raw, ""), 400)
	if f.recorder.calls.Load() != calls {
		t.Fatal("R9 unsigned reached authorizer")
	}
	verifierCalls := f.verifier.calls.Load()
	requirePolicyEmpty(t, f.direct(t, bytes.Repeat([]byte("x"), checkinlimits.MaximumMessageBytes()+1), ""), 400)
	if f.verifier.calls.Load() != verifierCalls {
		t.Fatal("R9 oversized body reached verifier")
	}
	if f.recorder.calls.Load() != calls {
		t.Fatal("R9 oversized body reached authorizer")
	}
	if !bytes.Equal(before, f.snapshot(t, plan)) {
		t.Fatal("R9 malformed transport changed victim state")
	}
	positive := runSignedCheckin(f.ctx, b, rtsRequest("victim-B"))
	envelope := requireRTS(t, positive, true)
	dictionary := envelope["ReturnToService"].(map[string]any)
	if !bytes.Equal(dictionary["WiFiProfileData"].([]byte), wifiCanary) || !bytes.Equal(dictionary["BootstrapToken"].([]byte), bootstrapCanary) {
		t.Fatal("R9 victim control did not deliver canary secrets")
	}
	if envelope["PreserveDataPlan"] != true || dictionary["ShouldRetryEnrollment"] != true {
		t.Fatal("R11 versioned keys absent or PreserveDataPlan not top-level")
	}
	if _, ok := dictionary["PreserveDataPlan"]; ok {
		t.Fatal("PreserveDataPlan incorrectly nested")
	}
	f.reason(t, idB, "consumed")
	requireRTS(t, runSignedCheckin(f.ctx, b, rtsRequest("victim-B")), false)
	f.reason(t, idB, "already-consumed")
	var state string
	var wifiCount int
	var bodyDigest []byte
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT state,consumed_body_sha256,(SELECT count(*) FROM mdm_return_to_service_wifi WHERE plan_id=$1) FROM mdm_return_to_service_plans WHERE id=$1`, plan).Scan(&state, &bodyDigest, &wifiCount); err != nil || state != "consumed" || len(bodyDigest) != 32 || wifiCount != 0 {
		t.Fatalf("single-use terminal state=%s digestlen=%d wifi=%d err=%v", state, len(bodyDigest), wifiCount, err)
	}
	f.scanPolicyOutputs(t)
	t.Log("R9 positive real-route control consumed approval and released only planned canaries; replay exact false")
}

func TestReturnToServiceEligibilityOptionsAndFaults(t *testing.T) {
	f := newPolicyFixture(t)
	transport, cert, id := f.device(t, "options")
	plan := f.plan(t, id, "options", cert, true)
	requireRTS(t, runSignedCheckin(f.ctx, transport, rtsRequest("options")), false)
	f.reason(t, id, "ineligible")
	var disabledAudits int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.return-to-service.answered' AND subject_id=$1`, id).Scan(&disabledAudits); err != nil {
		t.Fatal(err)
	}
	requireRTS(t, runSignedCheckin(f.ctx, transport, rtsRequest("options")), false)
	var repeatedAudits int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.return-to-service.answered' AND subject_id=$1`, id).Scan(&repeatedAudits); err != nil || repeatedAudits != disabledAudits+1 {
		t.Fatal("authenticated disabled repeat was not individually audited")
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_enrolments SET ade=true WHERE id=$1`, id); err == nil {
		t.Fatal("application promoted ADE")
	}
	f.eligible(t, "options")
	for _, step := range []struct {
		name, sql string
		args      []any
	}{{"unknown-supervision", `UPDATE mdm_enrolments SET supervised=NULL WHERE id=$1`, []any{id}}, {"unsupervised", `UPDATE mdm_enrolments SET supervised=false WHERE id=$1`, []any{id}}, {"non-ADE", `UPDATE mdm_enrolments SET ade=false WHERE id=$1`, []any{id}}, {"old-version", `UPDATE mdm_devices SET os_version='25.0' WHERE device_channel_id='options'`, nil}, {"unknown-version", `UPDATE mdm_devices SET os_version=NULL WHERE device_channel_id='options'`, nil}, {"Mac", `UPDATE mdm_devices SET platform='macos',model_family='Mac',operating_system='macOS',os_version='27.0' WHERE device_channel_id='options'`, nil}, {"unknown-platform", `UPDATE mdm_devices SET platform=NULL,model_family=NULL WHERE device_channel_id='options'`, nil}, {"Shared-iPad", `UPDATE mdm_devices SET model_family='iPad',shared_ipad=true WHERE device_channel_id='options'`, nil}} {
		t.Run(step.name, func(t *testing.T) {
			if _, err := f.h.MigrationPool().Exec(f.ctx, step.sql, step.args...); err != nil {
				t.Fatal(err)
			}
			requireRTS(t, runSignedCheckin(f.ctx, transport, rtsRequest("options")), false)
			f.reason(t, id, "ineligible")
		})
		if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_devices SET shared_ipad=false WHERE device_channel_id='options'; UPDATE mdm_enrolments SET enrolment_type='device' WHERE device_channel_id='options'`); err != nil {
			t.Fatal(err)
		}
		f.eligible(t, "options")
	}
	// BMC-0330: the database refuses ADE eligibility on a user-enrollment
	// enrolment, so that state can no longer be seeded; RTS still refuses a
	// user-enrollment target that carries no ADE claim.
	t.Run("UserEnrollment", func(t *testing.T) {
		_, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_enrolments SET enrolment_type='user-enrollment-device' WHERE id=$1`, id)
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "23514" || pg.ConstraintName != "mdm_enrolments_ade_device_check" {
			t.Fatalf("ade=true user enrolment: want mdm_enrolments_ade_device_check violation, got %v", err)
		}
		if _, err = f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_enrolments SET ade=false,enrolment_type='user-enrollment-device' WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
		requireRTS(t, runSignedCheckin(f.ctx, transport, rtsRequest("options")), false)
		f.reason(t, id, "ineligible")
	})
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_enrolments SET enrolment_type='device' WHERE device_channel_id='options'`); err != nil {
		t.Fatal(err)
	}
	f.eligible(t, "options")
	// DER is not inferred from the pre-handler digest lookup. Corrupt stored
	// issued DER (without changing the current association) must refuse400.
	digest := sha256.Sum256(cert.Raw)
	before := f.snapshot(t, plan)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_scep_identities SET certificate_der=$2 WHERE certificate_sha256=$1`, digest[:], []byte("synthetic-wrong-DER")); err != nil {
		t.Fatal(err)
	}
	requirePolicyEmpty(t, runSignedCheckin(f.ctx, transport, rtsRequest("options")), 400)
	if !bytes.Equal(before, f.snapshot(t, plan)) {
		t.Fatal("wrong stored DER changed approval")
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_scep_identities SET certificate_der=$2 WHERE certificate_sha256=$1`, digest[:], cert.Raw); err != nil {
		t.Fatal(err)
	}
	// Errors from the direct real consumer and HTTP transport are scanned as well.
	// Failure text must remain generic and contain no approved bytes.
	restoreCustody := f.corruptCustody(t)
	_, custodyErr := f.service.ReturnToServiceWithCertificate(f.ctx, cert, &ReturnToServiceRequest{UDID: "options"})
	restoreCustody()
	if custodyErr == nil {
		t.Fatal("real custody error not observed")
	}
	f.scanPolicyOutputs(t, []byte(custodyErr.Error()))
	// A real custody error must not consume or emit even an empty200.
	before = f.snapshot(t, plan)
	restoreCustody = f.corruptCustody(t)
	requirePolicyEmpty(t, runSignedCheckin(f.ctx, transport, rtsRequest("options")), 503)
	restoreCustody()
	if !bytes.Equal(before, f.snapshot(t, plan)) {
		t.Fatal("custody fault changed plan")
	}
	// Real audit trigger failure occurs after conditional consume/delete and must
	// rollback both, not just return503 over partial effects.
	if _, err := f.h.MigrationPool().Exec(f.ctx, `CREATE FUNCTION rts_fail_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type='mdm.return-to-service.answered' THEN RAISE EXCEPTION 'synthetic audit fault'; END IF; RETURN NEW; END $$; CREATE TRIGGER rts_fail_audit BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION rts_fail_audit()`); err != nil {
		t.Fatal(err)
	}
	requirePolicyEmpty(t, runSignedCheckin(f.ctx, transport, rtsRequest("options")), 503)
	if !bytes.Equal(before, f.snapshot(t, plan)) {
		t.Fatal("audit failure did not rollback consume/Wi-Fi")
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `DROP TRIGGER rts_fail_audit ON audit_events`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `CREATE CONSTRAINT TRIGGER rts_fail_commit AFTER INSERT ON audit_events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION rts_fail_audit()`); err != nil {
		t.Fatal(err)
	}
	requirePolicyEmpty(t, runSignedCheckin(f.ctx, transport, rtsRequest("options")), 503)
	if !bytes.Equal(before, f.snapshot(t, plan)) {
		t.Fatal("deferred commit failure did not rollback consume/Wi-Fi")
	}
	_, commitErr := f.service.ReturnToServiceWithCertificate(f.ctx, cert, &ReturnToServiceRequest{UDID: "options"})
	if commitErr == nil {
		t.Fatal("real commit error not observed")
	}
	f.scanPolicyOutputs(t, []byte(commitErr.Error()))
	if _, err := f.h.MigrationPool().Exec(f.ctx, `DROP TRIGGER rts_fail_commit ON audit_events`); err != nil {
		t.Fatal(err)
	}
	// The fallback flag describes this signed answer to the seeded plan, not
	// an operator request or the delivery or execution of a remote command.
	if _, err := f.h.MigrationPool().Exec(f.ctx, `DELETE FROM mdm_device_escrow WHERE device_channel_id='options' AND token_kind='bootstrap'; UPDATE mdm_devices SET os_version='26.0' WHERE device_channel_id='options'`); err != nil {
		t.Fatal(err)
	}
	envelope := requireRTS(t, runSignedCheckin(f.ctx, transport, rtsRequest("options")), true)
	var exact bool
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `
		SELECT actor_user_id IS NULL AND actor_device_id IS NULL AND data = jsonb_build_object(
			'schemaVersion', 1, 'actorKind', 'mdm-enrolment', 'planId', $2::text,
			'enabled', true, 'reason', 'consumed', 'bootstrapIncluded', false, 'fullEraseFallback', true)
		FROM audit_events
		WHERE event_type='mdm.return-to-service.answered' AND subject_id=$1
		ORDER BY occurred_at DESC LIMIT 1`, id, plan.String()).Scan(&exact); err != nil || !exact {
		t.Fatalf("signed Return to Service answer: want exact consumed audit without bootstrap and with fallback; match=%v err=%v", exact, err)
	}
	dictionary := envelope["ReturnToService"].(map[string]any)
	for _, key := range []string{"BootstrapToken", "ShouldRetryEnrollment", "MDMProfileData"} {
		if _, ok := dictionary[key]; ok {
			t.Fatalf("unexpected26.0 key %s", key)
		}
	}
	if _, ok := envelope["PreserveDataPlan"]; ok {
		t.Fatal("PreserveDataPlan below26.4")
	}
	//26.4 includes only top-level PreserveDataPlan; no bootstrap without opt-in.
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_devices SET os_version='26.4' WHERE device_channel_id='options'`); err != nil {
		t.Fatal(err)
	}
	next := f.plan(t, id, "options", cert, false)
	lastEnvelope := requireRTS(t, runSignedCheckin(f.ctx, transport, rtsRequest("options")), true)
	lastDictionary := lastEnvelope["ReturnToService"].(map[string]any)
	if lastEnvelope["PreserveDataPlan"] != true {
		t.Fatal("26.4 top-level data-plan key absent")
	}
	if _, ok := lastDictionary["ShouldRetryEnrollment"]; ok {
		t.Fatal("27-only retry key emitted on26.4")
	}
	if _, ok := lastDictionary["BootstrapToken"]; ok {
		t.Fatal("bootstrap emitted without opt-in")
	}
	var count int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_return_to_service_plans WHERE id=$1 AND state='consumed'`, next).Scan(&count); err != nil || count != 1 {
		t.Fatal("26.4 plan not consumed")
	}
	// The consumed no-secret plan isolates the state gate from missing Wi-Fi;
	// a removed state gate must not turn replay into an internal empty reply.
	requireRTS(t, runSignedCheckin(f.ctx, transport, rtsRequest("options")), false)
	f.reason(t, id, "already-consumed")
}

type passthroughProfileSigner struct{}

func (passthroughProfileSigner) Sign(_ context.Context, b []byte) ([]byte, error) {
	return append([]byte(nil), b...), nil
}
func TestGetTokenCapabilityGeneratedProfile(t *testing.T) {
	f := newPolicyFixture(t)
	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	issuance, _, err := enrol.ReserveProfileIssuance(f.ctx, tx, enrol.AccessRights, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	parseURL := func(path string) *url.URL {
		u, err := url.Parse("https://synthetic.example.invalid" + path)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	config := enrol.Config{Variant: enrol.VariantOTAIOS, CheckInURL: parseURL("/mdm/v1/checkin"), ServerURL: parseURL("/mdm/v1/connect"), SCEPURL: parseURL("/mdm/v1/scep"), PushCertificate: &x509.Certificate{Subject: pkix.Name{Names: []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}, Value: "com.apple.mgmt.synthetic"}}}}, Issuance: issuance, Identifier: "synthetic", ProfileUUID: uuid.NewString(), MDMUUID: uuid.NewString(), SCEPUUID: uuid.NewString()}
	profile, err := enrol.Generate(f.ctx, config, passthroughProfileSigner{})
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err = plist.Unmarshal(profile.Payload, &root); err != nil {
		t.Fatal(err)
	}
	for _, item := range root["PayloadContent"].([]any) {
		payload := item.(map[string]any)
		if payload["PayloadType"] != "com.apple.mdm" {
			continue
		}
		capabilities, _ := payload["ServerCapabilities"].([]any)
		for _, capability := range capabilities {
			if capability == "com.apple.mdm.token" {
				return
			}
		}
		t.Fatal("G11 iOS device profile omits the Watch pairing GetToken capability")
	}
	t.Fatal("MDM payload not generated")
}

// Independent consumer eligibility rows pin each policy requirement. Some rows
// cannot currently arise from the constrained target view (platform also derives
// OS; device channel also derives system scope). These are boundary logic proofs,
// not claims that those independent database states are reachable.
func TestReturnToServiceEligibilityPredicates(t *testing.T) {
	positive := mdmdb.GetMDMReturnToServiceSignerRow{Platform: pgtype.Text{String: "ios", Valid: true}, ModelFamily: pgtype.Text{String: "iPhone", Valid: true}, OperatingSystem: "iOS", OsVersion: "26.0", SupervisionKnown: true, Supervised: true, Ade: true, Channel: "device", Scope: "system", Enrollment: "supervised"}
	if !rtsEligible(positive) {
		t.Fatal("eligible synthetic iPhone refused")
	}
	ipad := positive
	ipad.ModelFamily.String = "iPad"
	if !rtsEligible(ipad) {
		t.Fatal("eligible synthetic iPad refused")
	}
	for _, tc := range []struct {
		name   string
		change func(*mdmdb.GetMDMReturnToServiceSignerRow)
	}{
		{"platform-known", func(r *mdmdb.GetMDMReturnToServiceSignerRow) { r.Platform.Valid = false }},
		{"platform-ios", func(r *mdmdb.GetMDMReturnToServiceSignerRow) { r.Platform.String = "macos" }},
		{"model-known", func(r *mdmdb.GetMDMReturnToServiceSignerRow) { r.ModelFamily.Valid = false }},
		{"model-iphone-ipad", func(r *mdmdb.GetMDMReturnToServiceSignerRow) { r.ModelFamily.String = "Mac" }},
		{"OS-ios", func(r *mdmdb.GetMDMReturnToServiceSignerRow) { r.OperatingSystem = "macOS" }},
		{"supervision-known", func(r *mdmdb.GetMDMReturnToServiceSignerRow) { r.SupervisionKnown = false }},
		{"supervised", func(r *mdmdb.GetMDMReturnToServiceSignerRow) { r.Supervised = false }},
		{"ADE", func(r *mdmdb.GetMDMReturnToServiceSignerRow) { r.Ade = false }},
		{"shared-ipad", func(r *mdmdb.GetMDMReturnToServiceSignerRow) { r.SharedIpad = true }},
		{"channel-device", func(r *mdmdb.GetMDMReturnToServiceSignerRow) { r.Channel = "user" }},
		{"scope-system", func(r *mdmdb.GetMDMReturnToServiceSignerRow) { r.Scope = "user" }},
		{"enrollment-not-user", func(r *mdmdb.GetMDMReturnToServiceSignerRow) { r.Enrollment = "user" }},
		{"version26", func(r *mdmdb.GetMDMReturnToServiceSignerRow) { r.OsVersion = "25.9" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := positive
			tc.change(&row)
			if rtsEligible(row) {
				t.Fatalf("eligibility predicate %s admitted ineligible consumer row", tc.name)
			}
		})
	}
}
