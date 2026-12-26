package capture_test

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
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/capture"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
)

type captureRig struct {
	t              *testing.T
	ctx            context.Context
	db             *testdb.Harness
	service        *checkin.PostgresService
	checkinService any
	queue          *command.PostgresQueue
	connectService command.ProtocolService
	evidence       *capture.Capture
	server         *httptest.Server
	directory      string
}

type captureIdentity struct {
	transport   *protocol.Transport
	certificate *x509.Certificate
}

func newCaptureRig(t *testing.T) *captureRig {
	t.Helper()
	previous := capture.BuildSourceSHA
	capture.BuildSourceSHA = strings.Repeat("d", 40)
	t.Cleanup(func() { capture.BuildSourceSHA = previous })
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	t.Cleanup(cancel)
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	verifier, err := mdmboundary.NewSignatureVerifier(0)
	if err != nil {
		t.Fatal(err)
	}
	rig := &captureRig{t: t, ctx: ctx, db: h, service: checkin.NewPostgresService(h.ApplicationPool(), nil), queue: command.NewPostgresQueue(h.ApplicationPool()).WithRequireIssuedIdentity(true), directory: t.TempDir()}
	rig.service.RequireIssuedIdentity()
	rig.checkinService = rig.service
	rig.connectService = rig.queue
	if err := os.Chmod(rig.directory, 0700); err != nil {
		t.Fatal(err)
	} // #nosec G302 -- Private test evidence directory.
	mux := http.NewServeMux()
	mux.Handle(mdmboundary.CheckInPath, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checkin.NewHandler(checkin.HandlerConfig{Verifier: verifier, Service: rig.checkinService, Capture: rig.evidence}).ServeHTTP(w, r)
	}))
	mux.Handle(mdmboundary.ConnectPath, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		command.NewHandler(command.HandlerConfig{Verifier: verifier, Service: rig.connectService}).ServeHTTP(w, r)
	}))
	rig.server = httptest.NewServer(mux)
	t.Cleanup(func() { rig.server.Close(); _ = rig.evidence.Close() })
	return rig
}

func (rig *captureRig) identity() captureIdentity {
	rig.t.Helper()
	return rig.lineageIdentity(nil)
}

// successor seeds a fresh signer in predecessor's profile lineage, as SCEP
// renewal does. A fresh identity from another lineage may not replace an
// enabled channel's live signer (BMC-0323), so replacement fixtures use this.
func (rig *captureRig) successor(predecessor captureIdentity) captureIdentity {
	rig.t.Helper()
	digest := sha256.Sum256(predecessor.certificate.Raw)
	var lineage []byte
	if err := rig.db.MigrationPool().QueryRow(rig.ctx, `SELECT challenge_sha256 FROM mdm_issued_profile_identities WHERE certificate_sha256=$1`, digest[:]).Scan(&lineage); err != nil {
		rig.t.Fatal(err)
	}
	return rig.lineageIdentity(lineage)
}

func (rig *captureRig) lineageIdentity(lineage []byte) captureIdentity {
	rig.t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		rig.t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "targeted fixture"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		rig.t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		rig.t.Fatal(err)
	}
	digest := sha256.Sum256(der)
	challenge := sha256.Sum256(append([]byte("fixture issuance:"), der...))
	queries := []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_scep_challenges(digest,expires_at,consumed_at) VALUES($1,clock_timestamp()+interval '1 hour',clock_timestamp())`, []any{challenge[:]}},
		{`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) VALUES($1,1)`, []any{challenge[:]}},
	}
	if lineage != nil {
		copy(challenge[:], lineage)
		queries = nil
	}
	for _, query := range append(queries, []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at) VALUES($1,$2,$3)`, []any{digest[:], der, cert.NotAfter}},
		{`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, []any{digest[:], challenge[:]}},
	}...) {
		if _, err := rig.db.MigrationPool().Exec(rig.ctx, query.sql, query.args...); err != nil {
			rig.t.Fatal(err)
		}
	}
	transport := protocol.NewTransport(protocol.WithSignMessage(), protocol.WithIdentityProvider(func(context.Context) (*x509.Certificate, crypto.PrivateKey, error) { return cert, key, nil }), protocol.WithMDMURLs(rig.server.URL+mdmboundary.ConnectPath, rig.server.URL+mdmboundary.CheckInPath), protocol.WithClient(rig.server.Client()))
	return captureIdentity{transport, cert}
}

func wireAuthenticate(channel string) map[string]any {
	return map[string]any{"MessageType": "Authenticate", "UDID": channel, "SerialNumber": "fixture-private-serial", "ProductName": "iPhone17,1", "OSVersion": "27.0", "BuildVersion": "24A123", "Model": "iPhone17,1"}
}
func wireToken(channel string) map[string]any {
	return map[string]any{"MessageType": "TokenUpdate", "UDID": channel, "Topic": "com.apple.mgmt.fixture", "Token": []byte{1}, "PushMagic": "fixture-magic"}
}
func wireResult(channel, command string) map[string]any {
	return map[string]any{"UDID": channel, "Status": "Acknowledged", "CommandUUID": command, "QueryResponses": map[string]any{"UDID": channel, "ProductName": "iPhone17,1", "OSVersion": "27.0", "BuildVersion": "24A123", "Model": "iPhone17,1"}}
}

func (rig *captureRig) request(identity captureIdentity, checkin bool, body map[string]any) (int, error) {
	raw, err := plist.Marshal(body)
	if err != nil {
		return 0, err
	}
	var response *http.Response
	if checkin {
		response, err = identity.transport.DoCheckIn(rig.ctx, bytes.NewReader(raw))
	} else {
		response, err = identity.transport.DoReportResultsAndFetchNext(rig.ctx, bytes.NewReader(raw))
	}
	if err != nil {
		return 0, err
	}
	defer func() { _ = response.Body.Close() }()
	_, err = io.Copy(io.Discard, response.Body)
	return response.StatusCode, err
}
func (rig *captureRig) send(identity captureIdentity, checkin bool, body map[string]any, want int) {
	rig.t.Helper()
	code, err := rig.request(identity, checkin, body)
	if err != nil || code != want {
		rig.t.Fatalf("signed request status=%d want=%d err=%v", code, want, err)
	}
}
func (rig *captureRig) enrol(identity captureIdentity, channel string) uuid.UUID {
	rig.t.Helper()
	rig.send(identity, true, wireAuthenticate(channel), 200)
	rig.send(identity, true, wireToken(channel), 200)
	var id uuid.UUID
	if err := rig.db.ApplicationPool().QueryRow(rig.ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1`, channel).Scan(&id); err != nil {
		rig.t.Fatal(err)
	}
	return id
}
func (rig *captureRig) arm(id uuid.UUID) {
	rig.t.Helper()
	var err error
	rig.evidence, err = capture.New(capture.Settings{Until: time.Now().Add(30 * time.Minute), Directory: rig.directory, EnrolmentID: id}, rig.db.ApplicationPool())
	if err != nil {
		rig.t.Fatal(err)
	}
	rig.queue.WithCapture(rig.evidence)
}
func (rig *captureRig) files(want int) {
	rig.t.Helper()
	count := 0
	entries, err := os.ReadDir(rig.directory)
	if err != nil {
		rig.t.Fatal(err)
	}
	for _, entry := range entries {
		nested, err := os.ReadDir(rig.directory + "/" + entry.Name())
		if err != nil {
			rig.t.Fatal(err)
		}
		count += len(nested)
	}
	if count != want {
		rig.t.Fatalf("evidence files=%d want=%d", count, want)
	}
}
func (rig *captureRig) issue(identity captureIdentity, id uuid.UUID, channel string) string {
	rig.t.Helper()
	connect := func(body map[string]any) []byte {
		rig.t.Helper()
		raw, err := plist.Marshal(body)
		if err != nil {
			rig.t.Fatal(err)
		}
		response, err := identity.transport.DoReportResultsAndFetchNext(rig.ctx, bytes.NewReader(raw))
		if err != nil {
			rig.t.Fatal(err)
		}
		defer func() { _ = response.Body.Close() }()
		delivered, err := io.ReadAll(response.Body)
		if err != nil || response.StatusCode != http.StatusOK {
			rig.t.Fatalf("signed command delivery status=%d err=%v", response.StatusCode, err)
		}
		return delivered
	}
	consumeCaptureInitialQueries(rig.ctx, rig.t, rig.db.ApplicationPool(), id, channel, connect)
	commandID := uuid.NewString()
	raw := captureFixtureCommand(rig.t, commandID, "DeviceInformation")
	if err := rig.queue.Enqueue(rig.ctx, commandorigin.Automatic("fixture"), command.QueueCommand{EnrolmentID: id, UUID: commandID, RequestType: "DeviceInformation", Raw: raw, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		rig.t.Fatal(err)
	}
	if delivered := connect(map[string]any{"UDID": channel, "Status": "Idle"}); !bytes.Equal(delivered, raw) {
		rig.t.Fatal("signed delivery did not match the exact fixture command UUID and payload")
	}
	return commandID
}

// The deferred constraint triggers refuse COMMIT, after producer state was
// assembled. Neither rolled-back Authenticate nor result can emit a witness.
func TestTargetCaptureFailedProducerCommitsAreObservational(t *testing.T) {
	rig := newCaptureRig(t)
	old := rig.identity()
	id := rig.enrol(old, "commit-target")
	fresh := rig.successor(old)
	rig.arm(id)
	// The result refusal is installed now but armed only after the automatic
	// first-token query has been drained, so that its terminal Error result
	// commits and the refused COMMIT below is the capture command's own result.
	_, err := rig.db.MigrationPool().Exec(rig.ctx, `CREATE TABLE fixture_capture_refusal(kind text PRIMARY KEY,refuse boolean NOT NULL);
 INSERT INTO fixture_capture_refusal VALUES('auth',true),('result',false);
 CREATE FUNCTION fixture_capture_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF EXISTS(SELECT 1 FROM fixture_capture_refusal WHERE kind=TG_ARGV[0] AND refuse) THEN RAISE EXCEPTION 'fixture commit refusal'; END IF; RETURN NEW; END $$;
 GRANT SELECT ON fixture_capture_refusal TO brewmdm_app;
 CREATE CONSTRAINT TRIGGER fixture_auth_commit AFTER INSERT ON mdm_certificate_auth_associations DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fixture_capture_refuse('auth');
 CREATE CONSTRAINT TRIGGER fixture_result_commit AFTER INSERT ON mdm_command_results DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fixture_capture_refuse('result');`)
	if err != nil {
		t.Fatal(err)
	}
	rig.send(fresh, true, wireAuthenticate("commit-target"), 503)
	rig.files(0)
	if _, err := rig.db.MigrationPool().Exec(rig.ctx, `UPDATE fixture_capture_refusal SET refuse=false WHERE kind='auth'`); err != nil {
		t.Fatal(err)
	}
	if rig.enrol(fresh, "commit-target") != id {
		t.Fatal("UUID changed")
	}
	commandID := rig.issue(fresh, id, "commit-target")
	rig.files(0)
	if _, err := rig.db.MigrationPool().Exec(rig.ctx, `UPDATE fixture_capture_refusal SET refuse=true WHERE kind='result'`); err != nil {
		t.Fatal(err)
	}
	rig.send(fresh, false, wireResult("commit-target", commandID), 503)
	rig.files(0)
	if _, err := rig.db.MigrationPool().Exec(rig.ctx, `UPDATE fixture_capture_refusal SET refuse=false WHERE kind='result'`); err != nil {
		t.Fatal(err)
	}
	rig.send(fresh, false, wireResult("commit-target", commandID), 200)
	rig.files(3)
	assertCapturedReply(t, rig.directory, wireResult("commit-target", commandID))
}

// Storage reports have no verified signer and must never produce evidence,
// even if their ordinary result transaction commits successfully.
func TestTargetCaptureDirectStorageReportHasNoWitness(t *testing.T) {
	rig := newCaptureRig(t)
	old := rig.identity()
	id := rig.enrol(old, "storage-target")
	rig.arm(id)
	fresh := rig.successor(old)
	rig.enrol(fresh, "storage-target")
	commandID := rig.issue(fresh, id, "storage-target")
	raw, err := plist.Marshal(wireResult("storage-target", commandID))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rig.queue.ReportAndNext(rig.ctx, id, command.Result{CommandUUID: commandID, Status: "Acknowledged", Raw: raw}); err != nil {
		t.Fatal(err)
	}
	rig.files(0)
	next := rig.issue(fresh, id, "storage-target")
	rig.send(fresh, false, wireResult("storage-target", next), 200)
	rig.files(3)
	assertCapturedReply(t, rig.directory, wireResult("storage-target", next))
}

type pausedResolution struct {
	*command.PostgresQueue
	arrived chan struct{}
	release chan struct{}
	retry   bool
}

func (p *pausedResolution) ResolveEnrolment(ctx context.Context, certificate *x509.Certificate, enrollment *mdm.Enrollment) (uuid.UUID, error) {
	id, err := p.PostgresQueue.ResolveEnrolment(ctx, certificate, enrollment)
	if err == nil && !p.retry {
		close(p.arrived)
		select {
		case <-p.release:
		case <-ctx.Done():
			return uuid.Nil, ctx.Err()
		}
	}
	return id, err
}
func (p *pausedResolution) ReportAndNextWithCertificate(ctx context.Context, id uuid.UUID, certificate *x509.Certificate, enrollment *mdm.Enrollment, result command.Result) (command.Reply, error) {
	reply, err := p.PostgresQueue.ReportAndNextWithCertificate(ctx, id, certificate, enrollment, result)
	if p.retry && errors.Is(err, command.ErrUnknownCommand) {
		close(p.arrived)
		select {
		case <-p.release:
		case <-ctx.Done():
			return command.Reply{}, ctx.Err()
		}
	}
	return reply, err
}
func TestConnectOldSignerCannotDrainCurrentQueueAcrossReauthenticate(t *testing.T) {
	for _, retry := range []bool{false, true} {
		t.Run(map[bool]string{false: "report", true: "unknown-command-idle-retry"}[retry], func(t *testing.T) {
			rig := newCaptureRig(t)
			old := rig.identity()
			id := rig.enrol(old, "wait-target")
			fresh := rig.successor(old)
			pause := &pausedResolution{PostgresQueue: rig.queue, arrived: make(chan struct{}), release: make(chan struct{}), retry: retry}
			rig.connectService = pause
			completed := make(chan int, 1)
			go func() {
				code, err := rig.request(old, false, wireResult("wait-target", "absent-command"))
				if err != nil {
					code = 0
				}
				completed <- code
			}()
			select {
			case <-pause.arrived:
			case <-rig.ctx.Done():
				t.Fatal("old signer did not reach handoff")
			}
			if rig.enrol(fresh, "wait-target") != id {
				t.Fatal("UUID changed")
			}
			next := uuid.NewString()
			if err := rig.queue.Enqueue(rig.ctx, commandorigin.Automatic("fixture"), command.QueueCommand{EnrolmentID: id, UUID: next, RequestType: "DeviceInformation", Raw: []byte("current-command"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
				t.Fatal(err)
			}
			close(pause.release)
			select {
			case code := <-completed:
				if code != 400 {
					t.Fatalf("superseded signer status=%d", code)
				}
			case <-rig.ctx.Done():
				t.Fatal("old signer did not finish")
			}
			var state string
			if err := rig.db.ApplicationPool().QueryRow(rig.ctx, `SELECT q.state FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, next).Scan(&state); err != nil || state != "queued" {
				t.Fatal("old signer drained current queue")
			}
			// fresh's first TokenUpdate queued its automatic DeviceInformation
			// ahead of next, and delivery takes the head: next alone no longer
			// shows what a superseded signer could drain. No entry may move.
			var queued, total int
			if err := rig.db.ApplicationPool().QueryRow(rig.ctx, `SELECT count(*) FILTER (WHERE state='queued'),count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1`, id).Scan(&queued, &total); err != nil || total != 2 || queued != total {
				t.Fatalf("old signer drained current queue head: queued=%d of %d err=%v", queued, total, err)
			}
		})
	}
}

// The callback is held after the real producer's successful commit, before the
// transport can hand its outcome to capture. A replacement cannot upgrade it.
type delayedAuthenticate struct {
	*checkin.PostgresService
	arrived chan struct{}
	release chan struct{}
	paused  atomic.Bool
}

func (d *delayedAuthenticate) AuthenticateWithCertificateOutcome(ctx context.Context, cert *x509.Certificate, message *mdm.Authenticate) (mdmboundary.AuthenticateOutcome, error) {
	outcome, err := d.PostgresService.AuthenticateWithCertificateOutcome(ctx, cert, message)
	if err == nil && d.paused.CompareAndSwap(false, true) {
		close(d.arrived)
		select {
		case <-d.release:
		case <-ctx.Done():
			return mdmboundary.AuthenticateOutcome{}, ctx.Err()
		}
	}
	return outcome, err
}

func (rig *captureRig) reauthenticateWithoutCapture(identity captureIdentity, channel string) {
	rig.t.Helper()
	raw, err := plist.Marshal(wireAuthenticate(channel))
	if err != nil {
		rig.t.Fatal(err)
	}
	message, err := mdm.DecodeCheckin(raw)
	if err != nil {
		rig.t.Fatal(err)
	}
	if err := rig.service.AuthenticateWithCertificate(rig.ctx, identity.certificate, message.(*mdm.Authenticate)); err != nil {
		rig.t.Fatal(err)
	}
	rig.send(identity, true, wireToken(channel), 200)
}

func TestTargetCaptureDelayedCommittedAuthenticateIsNotCurrent(t *testing.T) {
	rig := newCaptureRig(t)
	initial := rig.identity()
	id := rig.enrol(initial, "delay-auth-target")
	rig.arm(id)
	// Each replacement is a same-lineage successor (BMC-0323 channel hold);
	// fresh is seeded only after old's Authenticate has committed, or old's
	// commit would revoke it as a superseded lineage member.
	old := rig.successor(initial)
	delay := &delayedAuthenticate{PostgresService: rig.service, arrived: make(chan struct{}), release: make(chan struct{})}
	rig.checkinService = delay
	finished := make(chan int, 1)
	go func() {
		code, err := rig.request(old, true, wireAuthenticate("delay-auth-target"))
		if err != nil {
			code = 0
		}
		finished <- code
	}()
	select {
	case <-delay.arrived:
	case <-rig.ctx.Done():
		t.Fatal("committed Authenticate did not reach handoff")
	}
	fresh := rig.successor(old)
	rig.reauthenticateWithoutCapture(fresh, "delay-auth-target")
	close(delay.release)
	select {
	case code := <-finished:
		if code != 200 {
			t.Fatalf("delayed committed response=%d", code)
		}
	case <-rig.ctx.Done():
		t.Fatal("delayed callback did not finish")
	}
	next := rig.issue(fresh, id, "delay-auth-target")
	rig.send(fresh, false, wireResult("delay-auth-target", next), 200)
	rig.files(0)
}

func TestTargetCaptureDelayedCommittedResultIsNotCurrent(t *testing.T) {
	rig := newCaptureRig(t)
	initial := rig.identity()
	id := rig.enrol(initial, "delay-result-target")
	config := rig.db.ApplicationPool().Config().Copy()
	config.MaxConns = 1
	capturePool, err := pgxpool.NewWithConfig(rig.ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(capturePool.Close)
	rig.evidence, err = capture.New(capture.Settings{Until: time.Now().Add(30 * time.Minute), Directory: rig.directory, EnrolmentID: id}, capturePool)
	if err != nil {
		t.Fatal(err)
	}
	rig.queue.WithCapture(rig.evidence)
	old := rig.successor(initial)
	rig.enrol(old, "delay-result-target")
	fresh := rig.successor(old)
	next := rig.issue(old, id, "delay-result-target")
	blocker, err := capturePool.Acquire(rig.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Release()
	finished := make(chan int, 1)
	go func() {
		code, err := rig.request(old, false, wireResult("delay-result-target", next))
		if err != nil {
			code = 0
		}
		finished <- code
	}()
	// Wait for the actual committed queue state, not merely callback entry.
	deadline := time.Now().Add(3 * time.Second)
	for {
		var state string
		if err := rig.db.ApplicationPool().QueryRow(rig.ctx, `SELECT q.state FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, next).Scan(&state); err != nil {
			t.Fatal(err)
		}
		if state == "acknowledged" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("result failed to commit before observer")
		}
		time.Sleep(5 * time.Millisecond)
	}
	rig.reauthenticateWithoutCapture(fresh, "delay-result-target")
	blocker.Release()
	select {
	case code := <-finished:
		if code != 200 {
			t.Fatalf("committed delayed result response=%d", code)
		}
	case <-rig.ctx.Done():
		t.Fatal("delayed result did not finish")
	}
	rig.files(0)
}

func TestTargetCaptureRefusesMissingUserRetiredAndContradictoryTargets(t *testing.T) {
	rig := newCaptureRig(t)
	identity := rig.identity()
	id := rig.enrol(identity, "selector-target")
	userID := uuid.New()
	if _, err := rig.db.MigrationPool().Exec(rig.ctx, `INSERT INTO mdm_users(user_channel_id,device_channel_id) VALUES('fixture-user','selector-target');`); err != nil {
		t.Fatal(err)
	}
	if _, err := rig.db.MigrationPool().Exec(rig.ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,user_channel_id,enrolment_type) VALUES($1,'selector-target:fixture-user','selector-target','fixture-user','user')`, userID); err != nil {
		t.Fatal(err)
	}
	refuse := func(target uuid.UUID) {
		t.Helper()
		evidence, err := capture.New(capture.Settings{Until: time.Now().Add(time.Minute), Directory: rig.directory, EnrolmentID: target}, rig.db.ApplicationPool())
		if evidence != nil {
			_ = evidence.Close()
		}
		if err == nil {
			t.Fatal("invalid target was admitted")
		}
		if strings.Contains(err.Error(), target.String()) {
			t.Fatal("target leaked in diagnostics")
		}
	}
	refuse(uuid.New())
	refuse(userID)
	if _, err := rig.db.MigrationPool().Exec(rig.ctx, `UPDATE mdm_scep_identities SET certificate_der='fixture-conflicting-der'::bytea WHERE certificate_sha256=$1`, func() []byte { digest := sha256.Sum256(identity.certificate.Raw); return digest[:] }()); err != nil {
		t.Fatal(err)
	}
	refuse(id)
	digest := sha256.Sum256(identity.certificate.Raw)
	if _, err := rig.db.MigrationPool().Exec(rig.ctx, `UPDATE mdm_scep_identities SET certificate_der=$2 WHERE certificate_sha256=$1`, digest[:], identity.certificate.Raw); err != nil {
		t.Fatal(err)
	}
	actor, receipt := uuid.New(), uuid.New()
	key := sha256.Sum256([]byte(receipt.String()))
	if _, err := rolefixture.Create(rig.ctx, rig.db.MigrationPool(), rolefixture.RoleSpec{UserID: actor, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	if _, err := rig.db.MigrationPool().Exec(rig.ctx, `INSERT INTO mdm_enrolment_retirement_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,target_enrolment_id,device_channel_id,retired_at,enrolment_count,identity_count,lineage_count,parked_command_count) VALUES($1,$2,$3,$2,$4,'selector-target',clock_timestamp(),1,1,1,0)`, receipt, key[:], actor, id); err != nil {
		t.Fatal(err)
	}
	if _, err := rig.db.MigrationPool().Exec(rig.ctx, `INSERT INTO mdm_retired_device_channels(device_channel_id,retirement_id,retired_at) VALUES('selector-target',$1,clock_timestamp())`, receipt); err != nil {
		t.Fatal(err)
	}
	refuse(id)
	entries, err := os.ReadDir(rig.directory)
	if err != nil || len(entries) != 0 {
		t.Fatal("refused target made a disk reservation")
	}
}

type observingNewAuthenticate struct {
	*checkin.PostgresService
	t       *testing.T
	witness mdmboundary.AuthenticationWitness
}

func (o *observingNewAuthenticate) AuthenticateWithCertificateOutcome(ctx context.Context, cert *x509.Certificate, message *mdm.Authenticate) (mdmboundary.AuthenticateOutcome, error) {
	outcome, err := o.PostgresService.AuthenticateWithCertificateOutcome(ctx, cert, message)
	if err == nil {
		if outcome.KnownChannel || outcome.Witness.EnrolmentID.Valid || !outcome.Witness.Generation.Valid {
			o.t.Error("new-channel outcome fabricated pre-TokenUpdate enrolment or lacked generation")
		}
		o.witness = outcome.Witness
	}
	return outcome, err
}
func TestDefaultNewCaptureUsesNullAuthenticateUUIDThenExactTokenUpdateUUID(t *testing.T) {
	rig := newCaptureRig(t)
	rig.arm(uuid.Nil)
	observer := &observingNewAuthenticate{PostgresService: rig.service, t: t}
	rig.checkinService = observer
	identity := rig.identity()
	id := rig.enrol(identity, "new-null-target")
	var generation uuid.UUID
	if err := rig.db.ApplicationPool().QueryRow(rig.ctx, `SELECT authentication_generation FROM mdm_devices WHERE device_channel_id='new-null-target'`).Scan(&generation); err != nil {
		t.Fatal(err)
	}
	if !observer.witness.Generation.Valid || observer.witness.Generation.Bytes != generation {
		t.Fatal("TokenUpdate changed captured generation")
	}
	commandID := rig.issue(identity, id, "new-null-target")
	rig.send(identity, false, wireResult("new-null-target", commandID), 200)
	rig.files(3)
	assertCapturedReply(t, rig.directory, wireResult("new-null-target", commandID))
}
