package checkin

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"io/fs"
	"math/big"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
)

func currentCheckinFragments(t *testing.T) fstest.MapFS {
	t.Helper()
	files := fstest.MapFS{}
	names, err := fs.Glob(os.DirFS("../../../db/schema"), "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		raw, err := fs.ReadFile(os.DirFS("../../../db/schema"), name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: raw}
	}
	return files
}
func signerHarness(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := appschema.Build(currentCheckinFragments(t))
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

// Locally constructed issued identity/provenance and a real detached CMS signer.
// No live signing, SCEP endpoint, escrow or custody service is called.
func issuedSignerTransport(t *testing.T, h *testdb.Harness, server *httptest.Server) (*protocol.Transport, *x509.Certificate) {
	t.Helper()
	return issuedLineageSignerTransport(t, h, server, nil)
}

// issuedSuccessorTransport seeds a fresh signer in predecessor's profile
// lineage, as SCEP renewal does. Such a signer may replace predecessor on an
// enabled channel; one from another lineage is refused (BMC-0323).
func issuedSuccessorTransport(t *testing.T, h *testdb.Harness, server *httptest.Server, predecessor *x509.Certificate) (*protocol.Transport, *x509.Certificate) {
	t.Helper()
	digest := sha256.Sum256(predecessor.Raw)
	var challenge []byte
	if err := h.MigrationPool().QueryRow(t.Context(), `SELECT challenge_sha256 FROM mdm_issued_profile_identities WHERE certificate_sha256=$1`, digest[:]).Scan(&challenge); err != nil {
		t.Fatal(err)
	}
	return issuedLineageSignerTransport(t, h, server, challenge)
}

func issuedLineageSignerTransport(t *testing.T, h *testdb.Harness, server *httptest.Server, lineage []byte) (*protocol.Transport, *x509.Certificate) {
	t.Helper()
	return issuedLineageSignerWithRights(t, h, server, lineage, 8191)
}

func issuedLineageSignerWithRights(t *testing.T, h *testdb.Harness, server *httptest.Server, lineage []byte, rights int64) (*protocol.Transport, *x509.Certificate) {
	t.Helper()
	return issuedLineageSignerWithRightsKind(t, h, server, lineage, "declared-mask", rights)
}

func issuedLineageSignerWithRightsKind(t *testing.T, h *testdb.Harness, server *httptest.Server, lineage []byte, kind string, rights int64) (*protocol.Transport, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "constructed race signer"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(der)
	challenge := sha256.Sum256([]byte(uuid.NewString()))
	steps := []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_scep_challenges(digest,expires_at,consumed_at) VALUES($1,clock_timestamp()+interval '1 hour',clock_timestamp())`, []any{challenge[:]}},
		{`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_kind,rights_mask) VALUES($1,$2,$3)`, []any{challenge[:], kind, rights}},
	}
	if lineage != nil {
		copy(challenge[:], lineage)
		steps = nil
	}
	ctx := t.Context()
	for _, step := range append(steps, []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at) VALUES($1,$2,$3)`, []any{digest[:], der, certificate.NotAfter}},
		{`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, []any{digest[:], challenge[:]}},
	}...) {
		if _, err := h.ApplicationPool().Exec(ctx, step.sql, step.args...); err != nil {
			t.Fatal(err)
		}
	}
	transport := protocol.NewTransport(protocol.WithSignMessage(), protocol.WithIdentityProvider(func(context.Context) (*x509.Certificate, crypto.PrivateKey, error) { return certificate, key, nil }), protocol.WithMDMURLs(server.URL+"/mdm/v1/connect", server.URL+"/mdm/v1/checkin"), protocol.WithClient(server.Client()))
	return transport, certificate
}

func localCheckinCertificate(t *testing.T) *x509.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

type pauseSignerService struct {
	*PostgresService
	digest     [32]byte
	armed      atomic.Bool
	authorized chan struct{}
	resume     chan struct{}
}

func (s *pauseSignerService) AuthorizeCertificate(ctx context.Context, certificate *x509.Certificate, enrolment *mdm.Enrollment) error {
	if err := s.PostgresService.AuthorizeCertificate(ctx, certificate, enrolment); err != nil {
		return err
	}
	if certificate != nil && sha256.Sum256(certificate.Raw) == s.digest && s.armed.CompareAndSwap(true, false) {
		close(s.authorized)
		select {
		case <-s.resume:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

type signedReply struct {
	status      int
	body        []byte
	err         error
	contentType string
}

func runSignedCheckin(ctx context.Context, transport *protocol.Transport, message any) signedReply {
	raw, err := plist.Marshal(message)
	if err != nil {
		return signedReply{err: err}
	}
	response, err := transport.DoCheckIn(ctx, bytes.NewReader(raw))
	if err != nil {
		return signedReply{err: err}
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	return signedReply{status: response.StatusCode, body: body, err: err, contentType: response.Header.Get("Content-Type")}
}
func requireSignedStatus(ctx context.Context, t *testing.T, transport *protocol.Transport, message any, want int) {
	t.Helper()
	reply := runSignedCheckin(ctx, transport, message)
	if reply.err != nil || reply.status != want || len(reply.body) != 0 {
		t.Fatalf("signed check-in=%+v want status=%d empty body", reply, want)
	}
}
func raceAuthenticate(channel string) *mdm.Authenticate {
	return &mdm.Authenticate{Enrollment: mdm.Enrollment{UDID: channel}, MessageType: mdm.MessageType{MessageType: "Authenticate"}, Topic: "com.apple.mgmt.test", SerialNumber: "constructed-race-serial"}
}
func raceToken(t *testing.T, channel, marker string) *mdm.TokenUpdate {
	t.Helper()
	token := tokenUpdate(t, channel)
	token.MessageType = mdm.MessageType{MessageType: "TokenUpdate"}
	token.Topic = "com.apple.mgmt." + marker
	token.PushMagic = marker
	if err := token.SetTokenString("aabbcc"); err != nil {
		t.Fatal(err)
	}
	return token
}
func lifecycleSnapshot(t *testing.T, h *testdb.Harness, channel string) []byte {
	t.Helper()
	var snapshot []byte
	err := h.MigrationPool().QueryRow(t.Context(), `SELECT jsonb_build_object('authentication_generation',(SELECT authentication_generation FROM mdm_devices WHERE device_channel_id=$1),'enrolments',(SELECT jsonb_agg(to_jsonb(e) ORDER BY e.id) FROM mdm_enrolments e WHERE device_channel_id=$1),'associations',(SELECT jsonb_agg(to_jsonb(a) ORDER BY a.certificate_sha256) FROM mdm_certificate_auth_associations a WHERE device_channel_id=$1),'rights',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.enrolment_id) FROM mdm_issued_access_rights r JOIN mdm_enrolments e ON e.id=r.enrolment_id WHERE e.device_channel_id=$1),'queue',(SELECT jsonb_agg(to_jsonb(q) ORDER BY q.id) FROM mdm_enrolment_queue q JOIN mdm_enrolments e ON e.id=q.enrolment_id WHERE e.device_channel_id=$1))`, channel).Scan(&snapshot)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}
func statusStateSnapshot(t *testing.T, h *testdb.Harness, id uuid.UUID, channel string) []byte {
	t.Helper()
	var raw []byte
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT jsonb_build_object('reports',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.id) FROM mdm_declaration_status_reports r WHERE enrolment_id=$1),'ingest',(SELECT to_jsonb(i) FROM mdm_declaration_status_ingest i WHERE enrolment_id=$1),'facts',(SELECT jsonb_agg(to_jsonb(f) ORDER BY f.path) FROM mdm_declaration_status_facts f WHERE enrolment_id=$1),'typed',(SELECT to_jsonb(f) FROM mdm_enrolment_device_facts f WHERE enrolment_id=$1),'physical',(SELECT to_jsonb(d) FROM mdm_devices d WHERE device_channel_id=$2))`, id, channel).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	return raw
}

// waitChannelWait returns once a request is blocked on the device-channel advisory lock.
// early names the contender's result channel(s) so a request that returns first fails
// at once; the wait has no fixed window (see awaitLockState).
func waitChannelWait(t *testing.T, h *testdb.Harness, early ...func() string) {
	t.Helper()
	awaitLockState(t.Context(), t, "a request waiting at the real channel prefix", early, func(ctx context.Context) (bool, error) {
		var waiting bool
		err := h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event='advisory' AND query LIKE '%pg_advisory_xact_lock%')`).Scan(&waiting)
		return waiting, err
	})
}

func TestAuthenticatePrefixSerializesStatusAndRequiresDeviceRetry(t *testing.T) {
	t.Parallel()
	h := signerHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	service := NewPostgresService(h.ApplicationPool(), nil)
	service.RequireIssuedIdentity()
	service.WithDeclarativeEngine(declarative.NewPostgresEngine(h.ApplicationPool(), false))
	verifier, err := mdmboundary.NewSignatureVerifier(0)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(NewHandler(HandlerConfig{Verifier: verifier, Service: service}))
	defer server.Close()
	a, certA := issuedSignerTransport(t, h, server)
	b, _ := issuedSuccessorTransport(t, h, server, certA)
	const channel = "authenticate-status-prefix"
	requireSignedStatus(ctx, t, a, raceAuthenticate(channel), 200)
	requireSignedStatus(ctx, t, a, raceToken(t, channel, "A"), 200)
	var id uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1`, channel).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'prefix test')`, id); err != nil {
		t.Fatal(err)
	}
	baseline := lifecycleSnapshot(t, h, channel)
	barrier, err := h.ApplicationPool().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer barrier.Release()
	const key int64 = 1600243
	if _, err := barrier.Exec(ctx, `SELECT pg_advisory_lock($1)`, key); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = barrier.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, key) }()
	if _, err := h.MigrationPool().Exec(ctx, `CREATE SEQUENCE authenticate_prefix_attempt;
 CREATE FUNCTION authenticate_prefix_pause() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN
 IF NEW.device_channel_id='authenticate-status-prefix' AND nextval('authenticate_prefix_attempt')=1 THEN
 PERFORM pg_advisory_xact_lock(1600243); RAISE EXCEPTION 'forced Authenticate transaction refusal' USING ERRCODE='40001'; END IF; RETURN NEW; END $$;
 CREATE TRIGGER authenticate_prefix_pause BEFORE UPDATE OF serial_number ON mdm_devices FOR EACH ROW EXECUTE FUNCTION authenticate_prefix_pause()`); err != nil {
		t.Fatal(err)
	}
	authDone := make(chan signedReply, 1)
	go func() { authDone <- runSignedCheckin(ctx, b, raceAuthenticate(channel)) }()
	waitFor := func(pattern string, early ...func() string) int {
		t.Helper()
		var pid int
		awaitLockState(ctx, t, "the real prefix edge "+pattern, early, func(ctx context.Context) (bool, error) {
			err := h.AdminPool().QueryRow(ctx, `SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND usename='brewmdm_app' AND wait_event_type='Lock' AND query LIKE $1 LIMIT 1`, pattern).Scan(&pid)
			if errors.Is(err, pgx.ErrNoRows) {
				return false, nil
			}
			return err == nil, err
		})
		return pid
	}
	authPID := waitFor("%INSERT INTO mdm_devices (device_channel_id, serial_number)%", contenderReturned("Authenticate", authDone))
	statusDone := make(chan signedReply, 1)
	message := &mdm.DeclarativeManagement{Enrollment: mdm.Enrollment{UDID: channel}, MessageType: mdm.MessageType{MessageType: "DeclarativeManagement"}, Endpoint: "status", Data: []byte(`{"StatusItems":{"device.model.family":"Mac","device.model.identifier":"VirtualMac2,1","device.operating-system.family":"macOS","device.operating-system.version":"26.0"},"Errors":[]}`)}
	go func() { statusDone <- runSignedCheckin(ctx, a, message) }()
	statusPID := waitFor("%SELECT pg_advisory_xact_lock(hashtextextended($1,0))%", contenderReturned("Authenticate", authDone), contenderReturned("status", statusDone))
	var blocked, ownsEnrollment, channelWait bool
	if err := h.AdminPool().QueryRow(ctx, `SELECT $2=ANY(pg_blocking_pids($1)),EXISTS(SELECT 1 FROM pg_locks WHERE pid=$1 AND relation='mdm_enrolments'::regclass AND mode='RowShareLock' AND granted),EXISTS(SELECT 1 FROM pg_locks WHERE pid=$1 AND locktype='advisory' AND NOT granted AND objsubid=1 AND classid=((hashtextextended($3,0)>>32)&4294967295)::oid AND objid=(hashtextextended($3,0)&4294967295)::oid)`, statusPID, authPID, "brewmdm.mdm-device-channel/v1:"+channel).Scan(&blocked, &ownsEnrollment, &channelWait); err != nil || !blocked || ownsEnrollment || !channelWait {
		t.Fatalf("status exact channel prefix: blocked=%v ownsEnrollment=%v channelWait=%v err=%v", blocked, ownsEnrollment, channelWait, err)
	}
	var reports int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_status_reports WHERE enrolment_id=$1`, id).Scan(&reports); err != nil || reports != 0 {
		t.Fatalf("status reached report FK before prefix: %d %v", reports, err)
	}
	if _, err := barrier.Exec(ctx, `SELECT pg_advisory_unlock($1)`, key); err != nil {
		t.Fatal(err)
	}
	authReply := <-authDone
	if authReply.err != nil || authReply.status != 503 || len(authReply.body) != 0 {
		t.Fatalf("uncommitted Authenticate=%+v", authReply)
	}
	statusReply := <-statusDone
	if statusReply.err != nil || statusReply.status != 200 || len(statusReply.body) != 0 {
		t.Fatalf("status after Authenticate rollback=%+v", statusReply)
	}
	if after := lifecycleSnapshot(t, h, channel); !bytes.Equal(baseline, after) {
		t.Fatal("failed Authenticate changed signer/lifecycle/rights")
	}
	var attempts, archives int
	if err := h.MigrationPool().QueryRow(ctx, `SELECT (SELECT last_value FROM authenticate_prefix_attempt),(SELECT count(*) FROM mdm_issued_access_rights_archive WHERE enrolment_id=$1)`, id).Scan(&attempts, &archives); err != nil || attempts != 1 || archives != 0 {
		t.Fatalf("Authenticate retried internally or leaked archive: attempts=%d archives=%d err=%v", attempts, archives, err)
	}
	// A fresh device call, not an internal loop, may commit the replacement.
	requireSignedStatus(ctx, t, b, raceAuthenticate(channel), 200)
	requireSignedStatus(ctx, t, b, raceToken(t, channel, "B"), 200)
	if err := h.MigrationPool().QueryRow(ctx, `SELECT last_value FROM authenticate_prefix_attempt`).Scan(&attempts); err != nil || attempts != 2 {
		t.Fatalf("fresh device retry attempts=%d err=%v", attempts, err)
	}
}

func TestSignedStatusAndCheckOutRecheckExpiryAfterChannelWait(t *testing.T) {
	t.Parallel()
	for _, endpoint := range []string{"CheckOut", "status"} {
		t.Run(endpoint, func(t *testing.T) {
			h := signerHarness(t)
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			service := NewPostgresService(h.ApplicationPool(), nil)
			service.RequireIssuedIdentity()
			service.WithDeclarativeEngine(declarative.NewPostgresEngine(h.ApplicationPool(), false))
			paused := &pauseSignerService{PostgresService: service, authorized: make(chan struct{}), resume: make(chan struct{})}
			verifier, err := mdmboundary.NewSignatureVerifier(0)
			if err != nil {
				t.Fatal(err)
			}
			server := httptest.NewServer(NewHandler(HandlerConfig{Verifier: verifier, Service: paused}))
			defer server.Close()
			transport, certificate := issuedSignerTransport(t, h, server)
			channel := "expiry-" + endpoint
			requireSignedStatus(ctx, t, transport, raceAuthenticate(channel), 200)
			requireSignedStatus(ctx, t, transport, raceToken(t, channel, "expiry"), 200)
			var id uuid.UUID
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1`, channel).Scan(&id); err != nil {
				t.Fatal(err)
			}
			if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'expiry test')`, id); err != nil {
				t.Fatal(err)
			}
			var message any = &mdm.CheckOut{Enrollment: mdm.Enrollment{UDID: channel}, MessageType: mdm.MessageType{MessageType: "CheckOut"}}
			if endpoint == "status" {
				message = &mdm.DeclarativeManagement{Enrollment: mdm.Enrollment{UDID: channel}, MessageType: mdm.MessageType{MessageType: "DeclarativeManagement"}, Endpoint: "status", Data: []byte(`{"StatusItems":{"device.operating-system.version":"26.0"},"Errors":[]}`)}
			}
			paused.digest = sha256.Sum256(certificate.Raw)
			paused.armed.Store(true)
			done := make(chan signedReply, 1)
			go func() { done <- runSignedCheckin(ctx, transport, message) }()
			select {
			case <-paused.authorized:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			barrier, err := h.ApplicationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = barrier.Rollback(ctx) }()
			if err := mdmboundary.LockDeviceChannel(ctx, barrier, channel); err != nil {
				t.Fatal(err)
			}
			expires := time.Now().Add(500 * time.Millisecond)
			if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_scep_identities SET expires_at=$2 WHERE certificate_sha256=$1`, paused.digest[:], expires); err != nil {
				t.Fatal(err)
			}
			before := lifecycleSnapshot(t, h, channel)
			statusBefore := statusStateSnapshot(t, h, id, channel)
			close(paused.resume)
			waitChannelWait(t, h, contenderReturned("signed request", done))
			time.Sleep(time.Until(expires.Add(20 * time.Millisecond)))
			if err := barrier.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			want := 400
			if endpoint == "status" {
				want = 503
			}
			select {
			case reply := <-done:
				if reply.err != nil || reply.status != want || len(reply.body) != 0 {
					t.Fatalf("post-wait expiry response=%+v want=%d", reply, want)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if after := lifecycleSnapshot(t, h, channel); !bytes.Equal(before, after) {
				t.Fatal("expired signer changed lifecycle")
			}
			if after := statusStateSnapshot(t, h, id, channel); !bytes.Equal(statusBefore, after) {
				t.Fatal("expired signer changed report/error/cursor/typed/physical state")
			}
		})
	}
}

func TestSignedStatusAndCheckOutRecheckLineageRetirementAfterWait(t *testing.T) {
	t.Parallel()
	for _, endpoint := range []string{"CheckOut", "status"} {
		t.Run(endpoint, func(t *testing.T) {
			h := signerHarness(t)
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			service := NewPostgresService(h.ApplicationPool(), nil)
			service.RequireIssuedIdentity()
			service.WithDeclarativeEngine(declarative.NewPostgresEngine(h.ApplicationPool(), false))
			paused := &pauseSignerService{PostgresService: service, authorized: make(chan struct{}), resume: make(chan struct{})}
			verifier, err := mdmboundary.NewSignatureVerifier(0)
			if err != nil {
				t.Fatal(err)
			}
			server := httptest.NewServer(NewHandler(HandlerConfig{Verifier: verifier, Service: paused}))
			defer server.Close()
			transport, certificate := issuedSignerTransport(t, h, server)
			channel := "retirement-" + endpoint
			requireSignedStatus(ctx, t, transport, raceAuthenticate(channel), 200)
			requireSignedStatus(ctx, t, transport, raceToken(t, channel, "retirement"), 200)
			var id uuid.UUID
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1`, channel).Scan(&id); err != nil {
				t.Fatal(err)
			}
			if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'retirement test')`, id); err != nil {
				t.Fatal(err)
			}
			paused.digest = sha256.Sum256(certificate.Raw)
			paused.armed.Store(true)
			var message any = &mdm.CheckOut{Enrollment: mdm.Enrollment{UDID: channel}, MessageType: mdm.MessageType{MessageType: "CheckOut"}}
			if endpoint == "status" {
				message = &mdm.DeclarativeManagement{Enrollment: mdm.Enrollment{UDID: channel}, MessageType: mdm.MessageType{MessageType: "DeclarativeManagement"}, Endpoint: "status", Data: []byte(`{"StatusItems":{},"Errors":[]}`)}
			}
			done := make(chan signedReply, 1)
			go func() { done <- runSignedCheckin(ctx, transport, message) }()
			select {
			case <-paused.authorized:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			retirer, err := h.MigrationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = retirer.Rollback(ctx) }()
			if _, err := mdmboundary.LockTargetMutationScope(ctx, retirer, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{id}, CertificateSHA256: [][]byte{paused.digest[:]}, RequireIssuedIdentity: true}); err != nil {
				t.Fatal(err)
			}
			// Constructed retirement ledger under the real channel/lineage prefix.
			// Keep lifecycle active to isolate the lineage refusal, not a disabled-row
			// proxy. This does not call a live owner, enrollment or custody endpoint.
			actor, receipt := uuid.New(), uuid.New()
			key := sha256.Sum256([]byte(receipt.String()))
			if _, err := rolefixture.Create(ctx, retirer, rolefixture.RoleSpec{UserID: actor, Role: "owner"}); err != nil {
				t.Fatal(err)
			}
			if _, err := retirer.Exec(ctx, `INSERT INTO mdm_enrolment_retirement_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,target_enrolment_id,device_channel_id,retired_at,enrolment_count,identity_count,lineage_count,parked_command_count) VALUES($1,$2,$3,$2,$4,$5,clock_timestamp(),1,1,1,0)`, receipt, key[:], actor, id, channel); err != nil {
				t.Fatal(err)
			}
			if _, err := retirer.Exec(ctx, `INSERT INTO mdm_retired_profile_lineages(challenge_sha256,retirement_id,retired_at) SELECT challenge_sha256,$2,clock_timestamp() FROM mdm_issued_profile_identities WHERE certificate_sha256=$1`, paused.digest[:], receipt); err != nil {
				t.Fatal(err)
			}
			before := lifecycleSnapshot(t, h, channel)
			statusBefore := statusStateSnapshot(t, h, id, channel)
			close(paused.resume)
			waitChannelWait(t, h, contenderReturned("signed request", done))
			if err := retirer.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			want := 400
			if endpoint == "status" {
				want = 503
			}
			select {
			case reply := <-done:
				if reply.err != nil || reply.status != want || len(reply.body) != 0 {
					t.Fatalf("retired lineage response=%+v want=%d", reply, want)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if after := lifecycleSnapshot(t, h, channel); !bytes.Equal(before, after) {
				t.Fatal("retired lineage request changed lifecycle")
			}
			if after := statusStateSnapshot(t, h, id, channel); !bytes.Equal(statusBefore, after) {
				t.Fatal("retired lineage request changed report/error/cursor/physical state")
			}
		})
	}
}

func TestOptionalCheckOutDistinguishesAbsentAndInvalidStoredIdentity(t *testing.T) {
	t.Parallel()
	for _, stored := range []bool{false, true} {
		t.Run(fmtOptionalIdentity(stored), func(t *testing.T) {
			h := signerHarness(t)
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			service := NewPostgresService(h.ApplicationPool(), nil) // optional legacy mode.
			verifier, err := mdmboundary.NewSignatureVerifier(0)
			if err != nil {
				t.Fatal(err)
			}
			server := httptest.NewServer(NewHandler(HandlerConfig{Verifier: verifier, Service: service}))
			defer server.Close()
			transport, certificate := issuedSignerTransport(t, h, server)
			digest := sha256.Sum256(certificate.Raw)
			if _, err := h.MigrationPool().Exec(ctx, `DELETE FROM mdm_issued_profile_identities WHERE certificate_sha256=$1`, digest[:]); err != nil {
				t.Fatal(err)
			}
			if _, err := h.MigrationPool().Exec(ctx, `DELETE FROM mdm_scep_identities WHERE certificate_sha256=$1`, digest[:]); err != nil {
				t.Fatal(err)
			}
			const channel = "legacy-checkout"
			requireSignedStatus(ctx, t, transport, raceAuthenticate(channel), 200)
			id := uuid.New()
			// A historical optional identity has no issuance row. Its existing
			// active enrollment is fixture data, not a forged new TokenUpdate.
			if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex) VALUES($1,$2,$2,'device',true,1,'legacy-topic','legacy-magic','aabb')`, id, channel); err != nil {
				t.Fatal(err)
			}
			message := &mdm.CheckOut{Enrollment: mdm.Enrollment{UDID: channel}, MessageType: mdm.MessageType{MessageType: "CheckOut"}}
			if stored {
				if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,device_channel_id) VALUES($1,$2,$3,$4)`, digest[:], []byte("invalid stored DER"), certificate.NotAfter, channel); err != nil {
					t.Fatal(err)
				}
				before := lifecycleSnapshot(t, h, channel)
				requireSignedStatus(ctx, t, transport, message, 400)
				if after := lifecycleSnapshot(t, h, channel); !bytes.Equal(before, after) {
					t.Fatal("invalid optional stored binding changed lifecycle")
				}
				if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_scep_identities SET certificate_der=$2 WHERE certificate_sha256=$1`, digest[:], certificate.Raw); err != nil {
					t.Fatal(err)
				}
			}
			requireSignedStatus(ctx, t, transport, message, 200)
			var disabled bool
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT NOT enabled AND checked_out AND token_update_tally=0 AND topic IS NULL AND push_magic IS NULL AND token_hex IS NULL FROM mdm_enrolments WHERE id=$1`, id).Scan(&disabled); err != nil || !disabled {
				t.Fatalf("optional CheckOut did not commit exact enrollment: disabled=%v err=%v", disabled, err)
			}
		})
	}
}

func fmtOptionalIdentity(stored bool) string {
	if stored {
		return "stored-binding"
	}
	return "absent-identity"
}

func TestSignedCheckOutAndStatusRejectReplacedSignerAfterWait(t *testing.T) {
	t.Parallel()
	for _, endpoint := range []string{"CheckOut", "status", "status-replay"} {
		t.Run(endpoint, func(t *testing.T) {
			h := signerHarness(t)
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			service := NewPostgresService(h.ApplicationPool(), nil)
			service.RequireIssuedIdentity()
			engine := declarative.NewPostgresEngine(h.ApplicationPool(), false)
			service.WithDeclarativeEngine(engine)
			paused := &pauseSignerService{PostgresService: service, authorized: make(chan struct{}), resume: make(chan struct{})}
			verifier, err := mdmboundary.NewSignatureVerifier(0)
			if err != nil {
				t.Fatal(err)
			}
			server := httptest.NewServer(NewHandler(HandlerConfig{Verifier: verifier, Service: paused}))
			defer server.Close()
			a, certA := issuedSignerTransport(t, h, server)
			b, _ := issuedSuccessorTransport(t, h, server, certA)
			channel := "race-" + endpoint
			requireSignedStatus(ctx, t, a, raceAuthenticate(channel), 200)
			requireSignedStatus(ctx, t, a, raceToken(t, channel, "A"), 200)
			var id uuid.UUID
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1`, channel).Scan(&id); err != nil {
				t.Fatal(err)
			}
			// DDM enablement does not itself require a target for this signed transport
			// test; use the existing state table, not a fake status storage implementation.
			if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'constructed signer race')`, id); err != nil {
				t.Fatal(err)
			}
			paused.digest = sha256.Sum256(certA.Raw)
			var message any = &mdm.CheckOut{Enrollment: mdm.Enrollment{UDID: channel}, MessageType: mdm.MessageType{MessageType: "CheckOut"}}
			if endpoint != "CheckOut" {
				message = &mdm.DeclarativeManagement{Enrollment: mdm.Enrollment{UDID: channel}, MessageType: mdm.MessageType{MessageType: "DeclarativeManagement"}, Endpoint: "status", Data: []byte(`{"StatusItems":{"device.model.family":"Mac","device.model.identifier":"VirtualMac2,1","device.operating-system.family":"macOS","device.operating-system.version":"26.0"},"Errors":[]}`)}
			}
			if endpoint == "status-replay" {
				requireSignedStatus(ctx, t, a, message, 200)
			}
			paused.armed.Store(true)
			pending := make(chan signedReply, 1)
			go func() { pending <- runSignedCheckin(ctx, a, message) }()
			select {
			case <-paused.authorized:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			requireSignedStatus(ctx, t, b, raceAuthenticate(channel), 200)
			requireSignedStatus(ctx, t, b, raceToken(t, channel, "B"), 200)
			var afterID uuid.UUID
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1`, channel).Scan(&afterID); err != nil || afterID != id {
				t.Fatalf("replacement changed UUID: %s %v", afterID, err)
			}
			before := lifecycleSnapshot(t, h, channel)
			statusBefore := statusStateSnapshot(t, h, id, channel)
			barrier, err := h.ApplicationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = barrier.Rollback(ctx) }()
			if err := mdmboundary.LockDeviceChannel(ctx, barrier, channel); err != nil {
				t.Fatal(err)
			}
			close(paused.resume)
			waitChannelWait(t, h, contenderReturned("signed request", pending))
			if err := barrier.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			want := 400
			if endpoint != "CheckOut" {
				want = 503
			}
			select {
			case reply := <-pending:
				if reply.err != nil || reply.status != want || len(reply.body) != 0 {
					t.Errorf("stale A response=%+v want=%d", reply, want)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if after := lifecycleSnapshot(t, h, channel); !bytes.Equal(before, after) {
				t.Errorf("stale A mutated replacement B: before=%s after=%s", before, after)
			}
			if after := statusStateSnapshot(t, h, id, channel); !bytes.Equal(statusBefore, after) {
				t.Errorf("stale signer mutated status/cursor/errors/raw/typed/physical state: before=%s after=%s", statusBefore, after)
			}
			if endpoint == "CheckOut" {
				if err := service.CheckOut(ctx, message.(*mdm.CheckOut)); !errors.Is(err, ErrUnauthenticated) {
					t.Fatalf("certificate-free CheckOut error=%v", err)
				}
				if after := lifecycleSnapshot(t, h, channel); !bytes.Equal(before, after) {
					t.Fatal("certificate-free CheckOut mutated replacement")
				}
				if _, err := h.MigrationPool().Exec(ctx, `CREATE FUNCTION test_checkout_storage_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.checked_out THEN RAISE EXCEPTION 'injected CheckOut storage failure' USING ERRCODE='40001'; END IF; RETURN NEW; END $$; CREATE TRIGGER test_checkout_storage_failure BEFORE UPDATE ON mdm_enrolments FOR EACH ROW EXECUTE FUNCTION test_checkout_storage_failure()`); err != nil {
					t.Fatal(err)
				}
				requireSignedStatus(ctx, t, b, message, 200) // best effort empty response, NOT a committed CheckOut.
				if after := lifecycleSnapshot(t, h, channel); !bytes.Equal(before, after) {
					t.Fatal("failed CheckOut storage transaction left lifecycle effects")
				}
				if _, err := h.MigrationPool().Exec(ctx, `DROP TRIGGER test_checkout_storage_failure ON mdm_enrolments`); err != nil {
					t.Fatal(err)
				}
			}
			requireSignedStatus(ctx, t, b, message, 200)
			if endpoint == "CheckOut" {
				var disabled bool
				if err := h.ApplicationPool().QueryRow(ctx, `SELECT NOT enabled AND checked_out AND token_update_tally=0 AND topic IS NULL AND push_magic IS NULL AND token_hex IS NULL FROM mdm_enrolments WHERE id=$1`, id).Scan(&disabled); err != nil || !disabled {
					t.Fatalf("valid B CheckOut did not commit: %v", err)
				}
			}
			t.Logf("real CMS/handler/service A-B race: stale=%d valid=200 same enrolment=%s", want, id)
		})
	}
}

// Signed lifecycle proof: an unchanged enrolment UUID is not current-facts authority.
func TestSignedReauthenticateDoesNotReadHistoricalTypedFacts(t *testing.T) {
	t.Parallel()
	h := signerHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	service := NewPostgresService(h.ApplicationPool(), nil)
	service.RequireIssuedIdentity()
	service.WithDeclarativeEngine(declarative.NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true))
	verifier, err := mdmboundary.NewSignatureVerifier(0)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(NewHandler(HandlerConfig{Verifier: verifier, Service: service}))
	defer server.Close()
	a, certA := issuedSignerTransport(t, h, server)
	b, certB := issuedSuccessorTransport(t, h, server, certA)
	channel := "generation-signed-device"
	requireSignedStatus(ctx, t, a, raceAuthenticate(channel), 200)
	requireSignedStatus(ctx, t, a, raceToken(t, channel, "generation-A"), 200)
	var id uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1`, channel).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'generation test')`, id); err != nil {
		t.Fatal(err)
	}
	message := &mdm.DeclarativeManagement{Enrollment: mdm.Enrollment{UDID: channel}, MessageType: mdm.MessageType{MessageType: "DeclarativeManagement"}, Endpoint: "status", Data: []byte(`{"StatusItems":{"device.model.family":"Mac","device.model.identifier":"VirtualMac2,1","device.operating-system.family":"macOS","device.operating-system.version":"26.0","package.list":[{"identifier":"old-package"}]},"Errors":[]}`)}
	requireSignedStatus(ctx, t, a, message, 200)
	var initialReport uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT last_applied_report_id FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, id).Scan(&initialReport); err != nil {
		t.Fatal(err)
	}
	var firstGeneration uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT authentication_generation FROM mdm_devices WHERE device_channel_id=$1`, channel).Scan(&firstGeneration); err != nil {
		t.Fatal(err)
	}
	// Authenticate application time is deliberately older than database received_at.
	service.now = func() time.Time { return time.Now().Add(-24 * time.Hour) }
	requireSignedStatus(ctx, t, b, raceAuthenticate(channel), 200)
	requireSignedStatus(ctx, t, b, raceToken(t, channel, "generation-B"), 200)
	var reused uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1`, channel).Scan(&reused); err != nil || reused != id {
		t.Fatalf("reused UUID=%s/%s err=%v", reused, id, err)
	}
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	facts, err := statusfacts.ReadEnrolment(ctx, tx, id)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range facts.Items {
		if item.State != "unreported" {
			t.Fatalf("historical fact exposed after reauthentication: %+v", item)
		}
	}
	_ = tx.Rollback(ctx)
	var secondGeneration uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT authentication_generation FROM mdm_devices WHERE device_channel_id=$1`, channel).Scan(&secondGeneration); err != nil || secondGeneration == firstGeneration {
		t.Fatalf("generation did not rotate: %v", err)
	}
	requireSignedStatus(ctx, t, b, raceToken(t, channel, "generation-B-renewal"), 200)
	var stableGeneration uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT authentication_generation FROM mdm_devices WHERE device_channel_id=$1`, channel).Scan(&stableGeneration); err != nil || stableGeneration != secondGeneration {
		t.Fatalf("TokenUpdate rotated generation: %v", err)
	}
	requireSignedStatus(ctx, t, a, message, 400)
	requireSignedStatus(ctx, t, b, message, 200)
	requireSignedStatus(ctx, t, b, message, 200)
	var currentReport uuid.UUID
	var reports int
	var applied, replayed int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_declaration_status_reports WHERE enrolment_id=$1),last_applied_report_id,applied_tally,replay_tally FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, id).Scan(&reports, &currentReport, &applied, &replayed); err != nil || reports != 2 || currentReport == initialReport || applied != 2 || replayed != 1 {
		t.Fatalf("cross-generation identical report/replay: reports=%d applied=%d replay=%d ids=%s/%s err=%v", reports, applied, replayed, initialReport, currentReport, err)
	}
	c, _ := issuedSuccessorTransport(t, h, server, certB)
	requireSignedStatus(ctx, t, c, map[string]any{"MessageType": "Authenticate", "UDID": channel, "Topic": "com.apple.mgmt.test", "ProductName": "unrecognized"}, 200)
	requireSignedStatus(ctx, t, c, raceToken(t, channel, "generation-C"), 200)
	message.Data = []byte(`{"StatusItems":{"device.model.family":"Mac","package.list":[{"identifier":"new-package"}]},"Errors":[]}`)
	requireSignedStatus(ctx, t, c, message, 200)
	tx, err = h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	facts, observed, err := statusfacts.ReadEnrolmentWithAvailability(ctx, tx, id)
	if err != nil || !observed {
		t.Fatalf("current projection availability=%v %v", observed, err)
	}
	for _, item := range facts.Items {
		if item.StatusItem == "device.operating-system.version" && item.State != "unreported" {
			t.Fatalf("incremental revived old scalar: %+v", item)
		}
		// This generation authenticated as an unrecognised product, so its target
		// has no platform (asserted below) and no typed subscription: a platform
		// that cannot be resolved is not shown to subscribe to package.list, so the
		// report's list is dropped, and neither it nor the old generation's list
		// may be stored or revived.
		if item.StatusItem == "package.list" && (item.State != "unreported" || string(item.Value) != "null" || bytes.Contains(item.Value, []byte("old-package"))) {
			t.Fatalf("an unresolved platform stored or revived a list: %+v", item)
		}
	}
	var physicalPlatform *string
	if err := tx.QueryRow(ctx, `SELECT platform FROM mdm_devices WHERE device_channel_id=$1`, channel).Scan(&physicalPlatform); err != nil || physicalPlatform != nil {
		t.Fatalf("partial new generation revived old raw model identity: %v %v", physicalPlatform, err)
	}
	_ = tx.Rollback(ctx)
	// A legacy NULL anchor remains unavailable but must keep exact replay
	// idempotency, so it cannot repeat status observers or application effects.
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=NULL WHERE device_channel_id=$1`, channel); err != nil {
		t.Fatal(err)
	}
	requireSignedStatus(ctx, t, c, message, 200)
	requireSignedStatus(ctx, t, c, message, 200)
	var legacyApplied, legacyReplay int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT applied_tally,replay_tally FROM mdm_declaration_status_ingest WHERE enrolment_id=$1`, id).Scan(&legacyApplied, &legacyReplay); err != nil || legacyApplied != 4 || legacyReplay != 2 {
		t.Fatalf("legacy replay duplicated application: applied=%d replay=%d err=%v", legacyApplied, legacyReplay, err)
	}
}
