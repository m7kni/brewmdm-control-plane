package filevault_test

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
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	nanoprotocol "github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
)

// These tests drive custody provenance through the real signed check-in and
// Connect handlers with issued identities, then run a real reveal. No test
// here writes a provenance stamp by SQL.

const provSerial = "PROVENANCE-SERIAL"

type provRig struct {
	t         *testing.T
	ctx       context.Context
	h         *testdb.Harness
	manager   *brewcrypto.InstanceDEKManager
	cert      *x509.Certificate
	keyID     uuid.UUID
	queue     *command.PostgresQueue
	server    *httptest.Server
	reveal    *filevault.RevealService
	owner     uuid.UUID
	token     []byte
	csrf      []byte
	identity  provIdentity
	service   *checkin.PostgresService
	session   uuid.UUID
	channel   string
	enrolment uuid.UUID
}

type provIdentity struct {
	transport   *nanoprotocol.Transport
	certificate *x509.Certificate
}

func newProvRig(t *testing.T) *provRig {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	t.Cleanup(cancel)
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	pool := h.ApplicationPool()
	var instance string
	if err := pool.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	custody, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x51}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(pool), custody, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	keys, err := filevault.NewEscrowKeyService(manager)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	key, err := keys.EnsureActive(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(key.DER)
	if err != nil {
		t.Fatal(err)
	}
	ingestor, err := filevault.NewIngestService(manager, true)
	if err != nil {
		t.Fatal(err)
	}
	rig := &provRig{t: t, ctx: ctx, h: h, manager: manager, cert: cert, keyID: key.ID, owner: uuid.New(), channel: "provenance-" + uuid.NewString()}
	rig.queue = command.NewPostgresQueue(pool).WithFileVaultIngestor(ingestor).WithRequireIssuedIdentity(true)
	service := checkin.NewPostgresService(pool, nil)
	service.RequireIssuedIdentity()
	rig.service = service
	verifier, err := mdmboundary.NewSignatureVerifier(0)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(mdmboundary.CheckInPath, checkin.NewHandler(checkin.HandlerConfig{Verifier: verifier, Service: service}))
	mux.Handle(mdmboundary.ConnectPath, command.NewHandler(command.HandlerConfig{Verifier: verifier, Service: rig.queue}))
	rig.server = httptest.NewServer(mux)
	t.Cleanup(rig.server.Close)
	rig.exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, rig.owner)
	session := uuid.New()
	rig.session = session
	rig.token, rig.csrf = bytes.Repeat([]byte{0x71}, 32), bytes.Repeat([]byte{0x72}, 32)
	tokenDigest, csrfDigest := auth.SessionCredentialDigests(rig.token, rig.csrf)
	rig.exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, session, rig.owner, tokenDigest[:], csrfDigest[:])
	testdb.SignIn(rig.ctx, rig.t, rig.h.MigrationPool(), session)
	rig.reveal = filevault.NewRevealService(pool, manager)
	return rig
}

func (rig *provRig) exec(sql string, args ...any) {
	rig.t.Helper()
	if _, err := rig.h.MigrationPool().Exec(rig.ctx, sql, args...); err != nil {
		rig.t.Fatal(err)
	}
}

// revealOutcome runs a real reveal and returns 200 with the key, or
// 403 for the generic refusal.
func (rig *provRig) revealOutcome(want string) int {
	rig.t.Helper()
	credentials := func() filevault.RevealCredentials {
		return filevault.RevealCredentials{SessionToken: rig.token, CSRFToken: rig.csrf, Received: time.Now()}
	}
	revealed, publication, err := rig.reveal.RevealInWindow(rig.ctx, credentials(), rig.channel, "user_locked_out")
	switch {
	case err == nil && publication.Open(rig.ctx) && revealed.RecoveryKey == want:
		return http.StatusOK
	case errors.Is(err, filevault.ErrRevealForbidden):
		return http.StatusForbidden
	default:
		rig.t.Fatalf("reveal = %v (key matches %t)", err, revealed.RecoveryKey == want)
		return 0
	}
}

func (rig *provRig) requireReveal(name string, want int, key string) {
	rig.t.Helper()
	if got := rig.revealOutcome(key); got != want {
		rig.t.Fatalf("%s: reveal = %d, want %d", name, got, want)
	}
}

func (rig *provRig) newIdentity() provIdentity {
	rig.t.Helper()
	return rig.lineageIdentity(nil)
}

// successor issues a fresh signer in the predecessor's profile lineage, as
// SCEP renewal does: a re-enrolment of an enabled channel must stay in its
// lineage.
func (rig *provRig) successor(predecessor provIdentity) provIdentity {
	rig.t.Helper()
	digest := sha256.Sum256(predecessor.certificate.Raw)
	var lineage []byte
	if err := rig.h.MigrationPool().QueryRow(rig.ctx, `SELECT challenge_sha256 FROM mdm_issued_profile_identities WHERE certificate_sha256=$1`, digest[:]).Scan(&lineage); err != nil {
		rig.t.Fatal(err)
	}
	return rig.lineageIdentity(lineage)
}

func (rig *provRig) lineageIdentity(lineage []byte) provIdentity {
	rig.t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		rig.t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "provenance fixture"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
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
	if lineage != nil {
		copy(challenge[:], lineage)
	} else {
		rig.exec(`INSERT INTO mdm_scep_challenges(digest,expires_at,consumed_at) VALUES($1,clock_timestamp()+interval '1 hour',clock_timestamp())`, challenge[:])
		rig.exec(`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) VALUES($1,1)`, challenge[:])
	}
	rig.exec(`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at) VALUES($1,$2,$3)`, digest[:], der, cert.NotAfter)
	rig.exec(`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, digest[:], challenge[:])
	transport := nanoprotocol.NewTransport(nanoprotocol.WithSignMessage(), nanoprotocol.WithIdentityProvider(func(context.Context) (*x509.Certificate, crypto.PrivateKey, error) { return cert, key, nil }), nanoprotocol.WithMDMURLs(rig.server.URL+mdmboundary.ConnectPath, rig.server.URL+mdmboundary.CheckInPath), nanoprotocol.WithClient(rig.server.Client()))
	return provIdentity{transport: transport, certificate: cert}
}

func (rig *provRig) signed(identity provIdentity, checkinMessage bool, body map[string]any) (int, []byte) {
	rig.t.Helper()
	raw, err := plist.Marshal(body)
	if err != nil {
		rig.t.Fatal(err)
	}
	var response *http.Response
	if checkinMessage {
		response, err = identity.transport.DoCheckIn(rig.ctx, bytes.NewReader(raw))
	} else {
		response, err = identity.transport.DoReportResultsAndFetchNext(rig.ctx, bytes.NewReader(raw))
	}
	if err != nil {
		rig.t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	delivered, err := io.ReadAll(response.Body)
	if err != nil {
		rig.t.Fatal(err)
	}
	return response.StatusCode, delivered
}

// authenticate sends Authenticate then TokenUpdate, which rotates the
// channel's authentication generation, and clears the initial queries.
func (rig *provRig) authenticate(identity provIdentity) {
	rig.t.Helper()
	authenticate := map[string]any{"MessageType": "Authenticate", "UDID": rig.channel, "SerialNumber": provSerial, "ProductName": "Mac15,3", "OSVersion": "26.1", "BuildVersion": "25B78", "Model": "Mac15,3"}
	if code, _ := rig.signed(identity, true, authenticate); code != http.StatusOK {
		rig.t.Fatalf("Authenticate = %d", code)
	}
	if code, _ := rig.signed(identity, true, map[string]any{"MessageType": "TokenUpdate", "UDID": rig.channel, "Topic": "com.apple.mgmt.fixture", "Token": []byte{1}, "PushMagic": "fixture-magic"}); code != http.StatusOK {
		rig.t.Fatalf("TokenUpdate = %d", code)
	}
	if err := rig.h.ApplicationPool().QueryRow(rig.ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1`, rig.channel).Scan(&rig.enrolment); err != nil {
		rig.t.Fatal(err)
	}
	rig.identity = identity
	for {
		var commandUUID string
		err := rig.h.ApplicationPool().QueryRow(rig.ctx, `SELECT c.command_uuid FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND q.state IN ('queued','in_flight') ORDER BY q.queue_position LIMIT 1`, rig.enrolment).Scan(&commandUUID)
		if errors.Is(err, pgx.ErrNoRows) {
			return
		}
		if err != nil {
			rig.t.Fatal(err)
		}
		if _, err := rig.queue.ReportAndNext(rig.ctx, rig.enrolment, command.Result{Status: "Idle"}); err != nil {
			rig.t.Fatal(err)
		}
		if _, err := rig.queue.ReportAndNext(rig.ctx, rig.enrolment, command.Result{Status: "Error", CommandUUID: commandUUID, Raw: rig.plist(map[string]any{"UDID": rig.channel, "Status": "Error", "CommandUUID": commandUUID})}); err != nil {
			rig.t.Fatal(err)
		}
	}
}

func (rig *provRig) plist(body map[string]any) []byte {
	rig.t.Helper()
	raw, err := plist.Marshal(body)
	if err != nil {
		rig.t.Fatal(err)
	}
	return raw
}

func (rig *provRig) generation() uuid.UUID {
	rig.t.Helper()
	var generation uuid.UUID
	if err := rig.h.MigrationPool().QueryRow(rig.ctx, `SELECT authentication_generation FROM mdm_devices WHERE device_channel_id=$1`, rig.channel).Scan(&generation); err != nil {
		rig.t.Fatal(err)
	}
	return generation
}

func (rig *provRig) cms(prk string) []byte {
	return filevault.SyntheticCMSForTest(rig.t, rig.cert, []byte(prk))
}

// enqueue issues one command and dispatches it so it is in flight.
func (rig *provRig) enqueue(requestType string) (string, uuid.UUID) {
	rig.t.Helper()
	commandUUID := uuid.NewString()
	raw := []byte("issued")
	if requestType == "RotateFileVaultKey" {
		raw = []byte(`<?xml version="1.0"?><dict><key>FileVaultUnlock</key><dict><key>Password</key><string>BREWMDM-SEALED</string></dict></dict>`)
	}
	if err := rig.queue.Enqueue(rig.ctx, commandorigin.Automatic("fixture"), command.QueueCommand{EnrolmentID: rig.enrolment, UUID: commandUUID, RequestType: requestType, Raw: raw, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		rig.t.Fatal(err)
	}
	var id uuid.UUID
	if err := rig.h.ApplicationPool().QueryRow(rig.ctx, `SELECT id FROM mdm_commands WHERE command_uuid=$1`, commandUUID).Scan(&id); err != nil {
		rig.t.Fatal(err)
	}
	return commandUUID, id
}

func (rig *provRig) dispatch() {
	rig.t.Helper()
	if reply, err := rig.queue.ReportAndNext(rig.ctx, rig.enrolment, command.Result{Status: "Idle"}); err != nil || reply.Command == nil {
		rig.t.Fatalf("dispatch = %#v, %v", reply, err)
	}
}

func (rig *provRig) securityInfoBody(commandUUID string, cms []byte) map[string]any {
	return map[string]any{"UDID": rig.channel, "Status": "Acknowledged", "CommandUUID": commandUUID, "SecurityInfo": map[string]any{"FDE_PersonalRecoveryKeyCMS": cms, "FDE_Enabled": true, "FDE_HasPersonalRecoveryKey": true, "FDE_PersonalRecoveryKeyDeviceKey": provSerial}}
}

// securityInfo issues, dispatches and answers one SecurityInfo, signed over
// Connect or through the unsigned storage seam.
func (rig *provRig) securityInfo(signed bool, cms []byte) {
	rig.t.Helper()
	commandUUID, _ := rig.enqueue("SecurityInfo")
	rig.dispatch()
	rig.answer(signed, rig.securityInfoBody(commandUUID, cms))
}

func (rig *provRig) answer(signed bool, body map[string]any) {
	rig.t.Helper()
	if signed {
		if code, _ := rig.signed(rig.identity, false, body); code != http.StatusOK {
			rig.t.Fatalf("signed result = %d", code)
		}
		return
	}
	commandUUID, _ := body["CommandUUID"].(string)
	if _, err := rig.queue.ReportAndNext(rig.ctx, rig.enrolment, command.Result{Status: "Acknowledged", CommandUUID: commandUUID, Raw: rig.plist(body)}); err != nil {
		rig.t.Fatal(err)
	}
}

type provStamps struct {
	source, rotation, confirmed uuid.NullUUID
	state                       string
}

func (rig *provRig) current() provStamps {
	rig.t.Helper()
	var stamps provStamps
	if err := rig.h.MigrationPool().QueryRow(rig.ctx, `SELECT source_authentication_generation,rotation_confirmation_authentication_generation,confirmed_authentication_generation,source FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='current'`, rig.channel).Scan(&stamps.source, &stamps.rotation, &stamps.confirmed, &stamps.state); err != nil {
		rig.t.Fatal(err)
	}
	return stamps
}

func requireStamp(t *testing.T, name string, got uuid.NullUUID, want uuid.UUID) {
	t.Helper()
	if want == uuid.Nil {
		if got.Valid {
			t.Fatalf("%s = %s, want NULL", name, got.UUID)
		}
		return
	}
	if !got.Valid || got.UUID != want {
		t.Fatalf("%s = %v, want %s", name, got, want)
	}
}

func TestFileVaultProducerProvenanceStampsOnlySignedNovelCustody(t *testing.T) {
	t.Parallel()
	const first, second = "AAAA-1111-BBBB-2222-CCCC-3333", "DDDD-4444-EEEE-5555-FFFF-6666"
	rig := newProvRig(t)
	rig.authenticate(rig.newIdentity())
	generation := rig.generation()
	// The first current escrow over signed Connect is stamped and revealable.
	rig.securityInfo(true, rig.cms(first))
	stamps := rig.current()
	requireStamp(t, "first source", stamps.source, generation)
	requireStamp(t, "first confirmation", stamps.confirmed, uuid.Nil)
	rig.requireReveal("signed first escrow", http.StatusOK, first)
	// A distinct new value over the unsigned storage seam is accepted but
	// unattested.
	rig.securityInfo(false, rig.cms(second))
	requireStamp(t, "unsigned source", rig.current().source, uuid.Nil)
	rig.requireReveal("unsigned new key", http.StatusForbidden, second)
	// A result for an obsolete command UUID is refused before ingestion.
	if code, _ := rig.signed(rig.identity, false, rig.securityInfoBody(uuid.NewString(), rig.cms("9999-8888-7777-6666-5555-4444"))); code == http.StatusOK {
		var n int
		if err := rig.h.MigrationPool().QueryRow(rig.ctx, `SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1`, rig.channel).Scan(&n); err != nil || n != 2 {
			t.Fatalf("obsolete command changed custody: %d %v", n, err)
		}
	}
	// A wrong signer (an identity with no issued lineage) is refused outright.
	rogue := rig.newIdentity()
	rig.exec(`DELETE FROM mdm_issued_profile_identities WHERE certificate_sha256 NOT IN (SELECT certificate_sha256 FROM mdm_certificate_auth_associations)`)
	commandUUID, _ := rig.enqueue("SecurityInfo")
	rig.dispatch()
	if code, _ := rig.signed(rogue, false, rig.securityInfoBody(commandUUID, rig.cms("1212-3434-5656-7878-9090-ABAB"))); code == http.StatusOK {
		t.Fatal("a rogue signer was admitted to Connect")
	}
	requireStamp(t, "after rogue", rig.current().source, uuid.Nil)
	rig.requireReveal("after rogue", http.StatusForbidden, second)
}

func TestFileVaultConfirmationInCurrentGenerationMakesKeyRevealable(t *testing.T) {
	t.Parallel()
	const key = "A1A1-B2B2-C3C3-D4D4-E5E5-F6F6"
	for _, branch := range []string{"equal CMS digest", "different CMS, equal key"} {
		t.Run(branch, func(t *testing.T) {
			rig := newProvRig(t)
			rig.authenticate(rig.newIdentity())
			// A row from before the upgrade: every stamp NULL.
			envelope := rig.cms(key)
			rig.securityInfo(false, envelope)
			requireStamp(t, "pre-upgrade source", rig.current().source, uuid.Nil)
			rig.requireReveal("pre-upgrade", http.StatusForbidden, key)
			if branch != "equal CMS digest" {
				envelope = rig.cms(key)
			}
			rig.securityInfo(true, envelope)
			requireStamp(t, "confirmation", rig.current().confirmed, rig.generation())
			rig.requireReveal("confirmed in the live generation", http.StatusOK, key)
		})
	}
}

func TestFileVaultConfirmationInOldGenerationDoesNotAttest(t *testing.T) {
	t.Parallel()
	const key = "0A0A-1B1B-2C2C-3D3D-4E4E-5F5F"
	rig := newProvRig(t)
	identity := rig.newIdentity()
	rig.authenticate(identity)
	rig.securityInfo(false, rig.cms(key))
	rig.securityInfo(true, rig.cms(key))
	old := rig.generation()
	requireStamp(t, "G1 confirmation", rig.current().confirmed, old)
	// (2) a SecurityInfo issued in G1 whose result arrives after Authenticate.
	late, _ := rig.enqueue("SecurityInfo")
	rig.dispatch()
	// (1) Authenticate moves the device to G2.
	identity = rig.successor(identity)
	rig.authenticate(identity)
	if rig.generation() == old {
		t.Fatal("Authenticate did not rotate the generation")
	}
	rig.requireReveal("G1 stamp in G2", http.StatusForbidden, key)
	rig.signed(identity, false, rig.securityInfoBody(late, rig.cms(key)))
	requireStamp(t, "late G1 result", rig.current().confirmed, old)
	rig.requireReveal("late G1 result", http.StatusForbidden, key)
}

func TestFileVaultConfirmationNeedsSignedInFlightReport(t *testing.T) {
	t.Parallel()
	const key = "9A9A-8B8B-7C7C-6D6D-5E5E-4F4F"
	rig := newProvRig(t)
	rig.authenticate(rig.newIdentity())
	// A command created before the row was accepted cannot confirm it.
	early, _ := rig.enqueue("SecurityInfo")
	rig.dispatch()
	rig.answer(false, rig.securityInfoBody(early, rig.cms(key)))
	before, _ := rig.enqueue("SecurityInfo")
	rig.exec(`UPDATE mdm_commands SET created_at=(SELECT accepted_at FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='current')-interval '1 minute' WHERE command_uuid=$2`, rig.channel, before)
	rig.dispatch()
	rig.answer(true, rig.securityInfoBody(before, rig.cms(key)))
	requireStamp(t, "obsolete command", rig.current().confirmed, uuid.Nil)
	rig.requireReveal("obsolete command", http.StatusForbidden, key)
	// A signed confirmation stamps; a later unsigned one clears it.
	rig.securityInfo(true, rig.cms(key))
	requireStamp(t, "signed confirmation", rig.current().confirmed, rig.generation())
	rig.requireReveal("signed confirmation", http.StatusOK, key)
	rig.securityInfo(false, rig.cms(key))
	requireStamp(t, "unsigned confirmation", rig.current().confirmed, uuid.Nil)
	rig.requireReveal("unsigned confirmation", http.StatusForbidden, key)
}

func TestFileVaultRevealAfterReEnrolmentNeedsOneConfirmation(t *testing.T) {
	t.Parallel()
	const key = "1F1F-2E2E-3D3D-4C4C-5B5B-6A6A"
	rig := newProvRig(t)
	identity := rig.newIdentity()
	rig.authenticate(identity)
	rig.securityInfo(true, rig.cms(key))
	rig.requireReveal("stamped", http.StatusOK, key)
	rig.authenticate(rig.successor(identity))
	rig.requireReveal("after re-enrolment", http.StatusForbidden, key)
	rig.securityInfo(true, rig.cms(key))
	requireStamp(t, "new-generation confirmation", rig.current().confirmed, rig.generation())
	rig.requireReveal("after one confirmation", http.StatusOK, key)
}

// The operational limit: a locked-out Mac is revealable only if it confirmed
// in its live generation before it stopped checking in.
func TestFileVaultRevealLockedOutMacNeedsPriorConfirmation(t *testing.T) {
	t.Parallel()
	const key = "7E7E-8D8D-9C9C-0B0B-1A1A-2F2F"
	confirmed := newProvRig(t)
	confirmed.authenticate(confirmed.newIdentity())
	confirmed.securityInfo(true, confirmed.cms(key))
	confirmed.requireReveal("confirmed, then locked out", http.StatusOK, key)
	never := newProvRig(t)
	never.authenticate(never.newIdentity())
	never.securityInfo(false, never.cms(key))
	never.requireReveal("never confirmed after the upgrade", http.StatusForbidden, key)
}

func TestFileVaultReReportedOldKeyRevealableOnlyAfterConfirmation(t *testing.T) {
	t.Parallel()
	const old, replacement = "3C3C-4D4D-5E5E-6F6F-7A7A-8B8B", "9C9C-0D0D-1E1E-2F2F-3A3A-4B4B"
	rig := newProvRig(t)
	rig.authenticate(rig.newIdentity())
	rig.securityInfo(true, rig.cms(old))
	rig.securityInfo(true, rig.cms(replacement))
	requireStamp(t, "replacement source", rig.current().source, rig.generation())
	// The retained previous key arrives again in a fresh envelope.
	rig.securityInfo(true, rig.cms(old))
	requireStamp(t, "re-reported source", rig.current().source, uuid.Nil)
	rig.requireReveal("re-reported old key", http.StatusForbidden, old)
	// Re-inserting a retained key while the previous row exists opens the
	// existing third-key anomaly; the operator resolves it first, and that
	// alone attests nothing.
	rig.resolveAnomalies()
	rig.requireReveal("re-reported old key after resolution", http.StatusForbidden, old)
	rig.securityInfo(true, rig.cms(old))
	requireStamp(t, "re-reported confirmation", rig.current().confirmed, rig.generation())
	rig.requireReveal("re-reported old key after confirmation", http.StatusOK, old)
}

// rotate acknowledges a RotateFileVaultKey whose result is the new key.
func (rig *provRig) rotate(newKey string) uuid.UUID {
	rig.t.Helper()
	commandUUID, commandID := rig.enqueue("RotateFileVaultKey")
	rig.dispatch()
	var fromID uuid.UUID
	var fromGeneration int64
	if err := rig.h.MigrationPool().QueryRow(rig.ctx, `SELECT id,prk_generation FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='current'`, rig.channel).Scan(&fromID, &fromGeneration); err != nil {
		rig.t.Fatal(err)
	}
	rotation := uuid.New()
	rig.exec(`INSERT INTO mdm_filevault_rotations(id,device_channel_id,enrolment_id,from_escrow_id,from_prk_generation,reply_key_id,command_id,state,requested_by) VALUES($1,$2,$3,$4,$5,$6,$7,'in_flight',$8)`, rotation, rig.channel, rig.enrolment, fromID, fromGeneration, rig.keyID, commandID, rig.owner)
	rig.answer(true, map[string]any{"UDID": rig.channel, "Status": "Acknowledged", "CommandUUID": commandUUID, "RotateResult": map[string]any{"EncryptedNewRecoveryKey": rig.cms(newKey)}})
	var state string
	if err := rig.h.MigrationPool().QueryRow(rig.ctx, `SELECT state FROM mdm_filevault_rotations WHERE id=$1`, rotation).Scan(&state); err != nil || state != "awaiting_confirmation" {
		rig.t.Fatalf("rotation state = %q, %v", state, err)
	}
	return rotation
}

func TestFileVaultRotationInOneGenerationAdmitsReveal(t *testing.T) {
	t.Parallel()
	const old, rotated = "5A5A-6B6B-7C7C-8D8D-9E9E-0F0F", "1A2B-3C4D-5E6F-7A8B-9C0D-1E2F"
	rig := newProvRig(t)
	rig.authenticate(rig.newIdentity())
	rig.securityInfo(true, rig.cms(old))
	rig.rotate(rotated)
	rig.securityInfo(true, rig.cms(rotated))
	stamps := rig.current()
	requireStamp(t, "rotation stamp", stamps.rotation, rig.generation())
	requireStamp(t, "promotion confirmation", stamps.confirmed, uuid.Nil)
	rig.requireReveal("same-generation rotation", http.StatusOK, rotated)
}

func TestFileVaultCrossGenerationPromotionDoesNotAdmitReveal(t *testing.T) {
	t.Parallel()
	const old, rotated = "2B2B-3C3C-4D4D-5E5E-6F6F-7A7A", "8B8B-9C9C-0D0D-1E1E-2F2F-3A3A"
	rig := newProvRig(t)
	identity := rig.newIdentity()
	rig.authenticate(identity)
	rig.securityInfo(true, rig.cms(old))
	rotation := rig.rotate(rotated)
	rig.authenticate(rig.successor(identity))
	var state string
	if err := rig.h.MigrationPool().QueryRow(rig.ctx, `SELECT state FROM mdm_filevault_rotations WHERE id=$1`, rotation).Scan(&state); err != nil || state != "awaiting_confirmation" {
		t.Fatalf("re-enrolment settled the rotation (%q, %v); the design says it survives settlement", state, err)
	}
	rig.securityInfo(true, rig.cms(rotated))
	stamps := rig.current()
	requireStamp(t, "cross-generation rotation stamp", stamps.rotation, uuid.Nil)
	requireStamp(t, "cross-generation confirmation", stamps.confirmed, uuid.Nil)
	rig.requireReveal("cross-generation promotion", http.StatusForbidden, rotated)
	rig.securityInfo(true, rig.cms(rotated))
	requireStamp(t, "later confirmation", rig.current().confirmed, rig.generation())
	rig.requireReveal("after a later same-key confirmation", http.StatusOK, rotated)
}

func TestFileVaultFailNotAppliedDoesNotAdmitReveal(t *testing.T) {
	t.Parallel()
	const old, rotated = "4C4C-5D5D-6E6E-7F7F-8A8A-9B9B", "0C0C-1D1D-2E2E-3F3F-4A4A-5B5B"
	rig := newProvRig(t)
	rig.authenticate(rig.newIdentity())
	rig.securityInfo(false, rig.cms(old))
	rig.securityInfo(true, rig.cms(old))
	requireStamp(t, "confirmed before rotation", rig.current().confirmed, rig.generation())
	rig.rotate(rotated)
	// The Mac still reports the old key after the acknowledgement.
	rig.securityInfo(true, rig.cms(old))
	stamps := rig.current()
	requireStamp(t, "failNotApplied confirmation", stamps.confirmed, uuid.Nil)
	requireStamp(t, "unattested source", stamps.source, uuid.Nil)
	rig.requireReveal("after failNotApplied", http.StatusForbidden, old)
	rig.securityInfo(true, rig.cms(old))
	rig.requireReveal("after the next same-key confirmation", http.StatusOK, old)
}

// An open rotation keeps the current key revealable until the Mac answers it
// (#340 AC3): while the command is queued or sent and unanswered, the escrowed
// key is still the one the Mac accepts. Once the Mac reports its new key,
// neither key is revealed until a confirming SecurityInfo completes the
// rotation, and then only the new key is.
func TestFileVaultOpenRotationKeepsTheCurrentKeyRevealableUntilTheMacAnswers(t *testing.T) {
	t.Parallel()
	const old, rotated = "6D6D-7E7E-8F8F-9A9A-0B0B-1C1C", "2D2D-3E3E-4F4F-5A5A-6B6B-7C7C"
	rig := newProvRig(t)
	rig.authenticate(rig.newIdentity())
	rig.securityInfo(true, rig.cms(old))
	rig.requireReveal("before rotation", http.StatusOK, old)
	firstRevealed := rig.firstRevealedAt()
	if firstRevealed == nil {
		t.Fatal("the first reveal did not start the rotate-after-reveal timer")
	}
	commandUUID, commandID := rig.enqueue("RotateFileVaultKey")
	rig.dispatch()
	var fromID uuid.UUID
	var fromGeneration int64
	if err := rig.h.MigrationPool().QueryRow(rig.ctx, `SELECT id,prk_generation FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='current'`, rig.channel).Scan(&fromID, &fromGeneration); err != nil {
		t.Fatal(err)
	}
	rotation := uuid.New()
	rig.exec(`INSERT INTO mdm_filevault_rotations(id,device_channel_id,enrolment_id,from_escrow_id,from_prk_generation,reply_key_id,command_id,state,requested_by) VALUES($1,$2,$3,$4,$5,$6,$7,'queued',$8)`, rotation, rig.channel, rig.enrolment, fromID, fromGeneration, rig.keyID, commandID, rig.owner)
	// The rotation producer persists the recomputed verdict.
	rig.exec(`UPDATE mdm_filevault_status SET state='rotation_pending' WHERE device_channel_id=$1`, rig.channel)
	rig.requireReveal("rotation queued", http.StatusOK, old)
	if got := rig.firstRevealedAt(); got == nil || !got.Equal(*firstRevealed) {
		t.Fatalf("a later reveal of the same key moved the timer: %v, want %v", got, *firstRevealed)
	}
	rig.exec(`UPDATE mdm_filevault_rotations SET state='in_flight' WHERE id=$1`, rotation)
	rig.requireReveal("rotation sent, not answered", http.StatusOK, old)
	rig.answer(true, map[string]any{"UDID": rig.channel, "Status": "Acknowledged", "CommandUUID": commandUUID, "RotateResult": map[string]any{"EncryptedNewRecoveryKey": rig.cms(rotated)}})
	var state string
	if err := rig.h.MigrationPool().QueryRow(rig.ctx, `SELECT state FROM mdm_filevault_rotations WHERE id=$1`, rotation).Scan(&state); err != nil || state != "awaiting_confirmation" {
		t.Fatalf("rotation state = %q, %v", state, err)
	}
	rig.requireReveal("new key reported, not confirmed", http.StatusForbidden, old)
	rig.securityInfo(true, rig.cms(rotated))
	if err := rig.h.MigrationPool().QueryRow(rig.ctx, `SELECT state FROM mdm_filevault_rotations WHERE id=$1`, rotation).Scan(&state); err != nil || state != "completed" {
		t.Fatalf("rotation state = %q, %v", state, err)
	}
	if got := rig.firstRevealedAt(); got != nil {
		t.Fatalf("the new key inherited the old key's reveal stamp %v", got)
	}
	rig.requireReveal("rotation completed", http.StatusOK, rotated)
	if rig.firstRevealedAt() == nil {
		t.Fatal("the first reveal of the new key did not start its timer")
	}
}

// firstRevealedAt is the rotate-after-reveal timer of the channel's current key.
func (rig *provRig) firstRevealedAt() *time.Time {
	rig.t.Helper()
	var at *time.Time
	if err := rig.h.MigrationPool().QueryRow(rig.ctx, `SELECT first_revealed_at FROM mdm_filevault_status WHERE device_channel_id=$1`, rig.channel).Scan(&at); err != nil {
		rig.t.Fatal(err)
	}
	return at
}

func (rig *provRig) resolveAnomalies() {
	rig.t.Helper()
	subject := uuid.NewSHA1(uuid.NameSpaceURL, []byte("brewmdm:mdm-device:"+rig.channel))
	rows, err := rig.h.MigrationPool().Query(rig.ctx, `SELECT id FROM audit_events a WHERE a.subject_id=$1 AND a.event_type='mdm.filevault.escrow-anomaly' AND NOT EXISTS(SELECT 1 FROM audit_events r WHERE r.subject_id=$1 AND r.event_type='mdm.filevault.anomaly-resolved' AND r.data->>'anomalyAuditId'=a.id::text)`, subject)
	if err != nil {
		rig.t.Fatal(err)
	}
	var open []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rig.t.Fatal(err)
		}
		open = append(open, id)
	}
	rows.Close()
	if len(open) == 0 {
		rig.t.Fatal("no open anomaly to resolve")
	}
	for _, anomaly := range open {
		var held int
		if err := rig.h.MigrationPool().QueryRow(rig.ctx, `SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='held'`, rig.channel).Scan(&held); err != nil {
			rig.t.Fatal(err)
		}
		if _, err := filevault.ResolveAnomaly(rig.ctx, rig.h.ApplicationPool(), rig.channel, anomaly, rig.owner, rig.session, held, time.Now().UTC()); err != nil {
			rig.t.Fatal(err)
		}
	}
}
