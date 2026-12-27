package rotation_test

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault/rotation"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

// Synthetic, fixture-only personal recovery keys. Each is unique so a canary
// hit names the key that leaked.
const (
	oldPRK = "QX7K-M2PD-9VTR-L4WC-H8NB-J3FS"
	newPRK = "Z5RG-T1YH-6KQM-W9DA-P2XE-C7LU"
)

type harness struct {
	t         *testing.T
	ctx       context.Context
	h         *testdb.Harness
	manager   *brewcrypto.InstanceDEKManager
	ingestor  *filevault.IngestService
	cert      *x509.Certificate
	certDER   []byte
	keyID     uuid.UUID
	queue     *mdmcommand.PostgresQueue
	device    string
	enrolment uuid.UUID
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	var instance string
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	wrapping := sha256.Sum256([]byte("ephemeral synthetic FileVault rotation fixture wrapping"))
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: wrapping[:]})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(h.ApplicationPool()), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = manager.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	escrow, err := filevault.NewEscrowKeyService(manager)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	fixture := &harness{t: t, ctx: ctx, h: h}
	owner, session := fixture.session("owner", 0)
	prepared, err := escrow.PrepareFirst(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = escrow.InstallFirst(ctx, tx, prepared, owner, session); err != nil {
		t.Fatal(err)
	}
	key := prepared.Certificate()
	if err = tx.Commit(ctx); err != nil {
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
	x := &harness{t: t, ctx: ctx, h: h, manager: manager, ingestor: ingestor, cert: cert, certDER: key.DER, keyID: key.ID}
	x.queue = x.queueWith(true)
	return x
}

// spyCustody counts every PRK open the materialiser asks for.
type spyCustody struct {
	inner rotation.Custody
	opens atomic.Int64
}

func (s *spyCustody) OpenMDMFileVaultPRK(ctx context.Context, record, device string, generation int64, sealed brewcrypto.SealedFileVaultSecret) ([]byte, error) {
	s.opens.Add(1)
	return s.inner.OpenMDMFileVaultPRK(ctx, record, device, generation, sealed)
}

// queueWith is the production connect queue composition for this command:
// FileVault ingestion plus the rotation materialiser behind the switch.
func (x *harness) queueWith(enabled bool) *mdmcommand.PostgresQueue {
	return x.queueWithCustody(x.manager, enabled)
}

func (x *harness) queueWithCustody(custody rotation.Custody, enabled bool) *mdmcommand.PostgresQueue {
	x.t.Helper()
	materialiser, err := rotation.NewMaterialiser(custody, enabled)
	if err != nil {
		x.t.Fatal(err)
	}
	route := mdmcommand.SecretMaterialiserRoute{ByRequest: map[string]mdmcommand.SecretMaterialiser{rotation.RequestType: materialiser}}
	return mdmcommand.NewPostgresQueue(x.h.ApplicationPool()).WithFileVaultIngestor(x.ingestor).WithSecretMaterialiser(route)
}

func (x *harness) exec(sql string, args ...any) {
	x.t.Helper()
	if _, err := x.h.MigrationPool().Exec(x.ctx, sql, args...); err != nil {
		x.t.Fatal(err)
	}
}

// session seeds an active user holding a signed-in session.
func (x *harness) session(role string, freshAgo time.Duration) (uuid.UUID, uuid.UUID) {
	x.t.Helper()
	user, session := uuid.New(), uuid.New()
	x.exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, user, role)
	token, csrf := rotationBrowserCredentials(session)
	tokenDigest := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), token[:]...))
	csrfDigest := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), csrf[:]...))
	x.exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp()-$5::interval,clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, session, user, tokenDigest[:], csrfDigest[:], freshAgo.String())
	testdb.SignIn(x.ctx, x.t, x.h.MigrationPool(), session)
	return user, session
}

func rotationBrowserCredentials(session uuid.UUID) (token, csrf [sha256.Size]byte) {
	return sha256.Sum256([]byte("token" + session.String())), sha256.Sum256([]byte("csrf" + session.String()))
}

type rotationReadiness struct{}

func (rotationReadiness) Ready(context.Context) error { return nil }

// The queued rotation uses the real OIDC router and paired browser cookies.
// The fixture advances the same session's proof as the provider callback does;
// it does not contact an identity provider.
func (x *harness) requestElevatedRotation() (uuid.UUID, *httptest.ResponseRecorder) {
	x.t.Helper()
	owner, session := x.session("owner", 30*time.Minute)
	_, operatorSession := x.session("operator", 0)
	pool := x.h.ApplicationPool()
	const origin = "https://control.example.test"
	const uploadBytes = 4096
	validator, err := profiles.NewValidator(uploadBytes)
	if err != nil {
		x.t.Fatal(err)
	}
	profilesService, err := profiles.NewService(profiles.NewPostgresStore(pool, audit.NewPostgresAppender()), validator)
	if err != nil {
		x.t.Fatal(err)
	}
	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion: "test", Ready: rotationReadiness{}, OIDCSessionAuthority: true,
		MDMProfiles: &httpapi.MDMProfileRoutesConfig{
			Sessions: auth.NewStore(pool), Service: profilesService, ExpectedOrigin: origin,
			UploadBytes: uploadBytes, FileVaultPool: pool, FileVaultEscrowEnabled: true,
		},
	})
	if err != nil {
		x.t.Fatal(err)
	}
	post := func(sid uuid.UUID) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, origin+"/api/v1/mdm/filevault/devices/"+x.device+"/recovery-key/rotations", strings.NewReader(`{}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		token, csrf := rotationBrowserCredentials(sid)
		csrfCookie := base64.RawURLEncoding.EncodeToString(csrf[:])
		req.Header.Set("Cookie", "__Host-brewmdm-session="+base64.RawURLEncoding.EncodeToString(token[:])+"; __Host-brewmdm-csrf="+csrfCookie)
		req.Header.Set("X-CSRF-Token", csrfCookie)
		res := httptest.NewRecorder()
		router.ServeHTTP(res, req)
		return res
	}
	before := x.counts()
	for _, denied := range []struct {
		sid  uuid.UUID
		code string
	}{{operatorSession, "forbidden"}, {session, "step-up-required"}} {
		res := post(denied.sid)
		var body struct {
			Error string `json:"error"`
		}
		if err := json.Unmarshal(res.Body.Bytes(), &body); err != nil || res.Code != http.StatusForbidden || body.Error != denied.code || x.counts() != before {
			x.t.Fatalf("rotation refusal status = %d; want 403/%s and no queue or audit changes", res.Code, denied.code)
		}
		for _, prk := range []string{oldPRK, newPRK} {
			if bytes.Contains(res.Body.Bytes(), []byte(prk)) {
				x.t.Fatal("a refusal carried a recovery key")
			}
		}
	}
	x.exec(`UPDATE sessions SET fresh_at=clock_timestamp() WHERE id=$1`, session)
	return owner, post(session)
}

// enrol seeds one active macOS device-channel enrolment with the issued
// rights mask given.
func (x *harness) enrol(rights int64) {
	x.t.Helper()
	x.enrolment = uuid.New()
	x.device = "filevault-rotation-" + x.enrolment.String()
	x.exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,apple_silicon,serial_number,authentication_generation) VALUES($1,'macos','Mac','macOS','27.0',true,'SERIAL',$2)`, x.device, uuid.New())
	x.exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,supervised,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,true,'com.apple.mgmt.test','magic','aa',1)`, x.enrolment, x.device)
	x.exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,$2)`, x.enrolment, rights)
}

// effectivePolicy installs a device-effective FileVault document, the
// database-boundary fixture verdict_current_integration_test uses.
func (x *harness) effectivePolicy() {
	x.t.Helper()
	profile, assignment, document, revision := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	raw := []byte("synthetic FileVault profile " + profile.String())
	digest := sha256.Sum256(raw)
	x.exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source) VALUES($1,'com.example.filevault',$2,'FileVault',$3,$4,ARRAY['com.apple.security.FDERecoveryKeyEscrow'],'editor_filevault')`, profile, uuid.New(), raw, digest[:])
	x.exec(`INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,effective_profile_id,desired_present,desired_route,effective_route,route_reason,route_input_digest,generation,transition_state) VALUES($1,$2,'com.example.filevault',$3,$3,true,'imperative','imperative','imperative_below_product_floor',$4,1,'effective')`, assignment, x.enrolment, profile, make([]byte, 32))
	x.exec(`INSERT INTO mdm_profile_documents(id,enrolment_id,assignment_id,profile_identifier,profile_uuid,payload_uuid,editor_kind) VALUES($1,$2,$3,'com.example.filevault',$4,$5,'filevault')`, document, x.enrolment, assignment, uuid.New(), uuid.New())
	x.exec(`INSERT INTO mdm_profile_document_revisions(id,document_id,profile_id,canonical_payload,editor_kind) VALUES($1,$2,$3,'{"mode":"escrow_only","location":"IT"}','filevault')`, revision, document, profile)
	x.exec(`UPDATE mdm_profile_documents SET current_revision_id=$2 WHERE id=$1`, document, revision)
}

func (x *harness) deliver(queue *mdmcommand.PostgresQueue) mdmcommand.Reply {
	x.t.Helper()
	reply, err := queue.ReportAndNext(x.ctx, x.enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil {
		x.t.Fatal(err)
	}
	return reply
}

func (x *harness) answer(commandUUID, status string, reply map[string]any) mdmcommand.Reply {
	x.t.Helper()
	body := map[string]any{"CommandUUID": commandUUID, "Status": status, "UDID": x.device}
	for k, v := range reply {
		body[k] = v
	}
	raw, err := plist.Marshal(body)
	if err != nil {
		x.t.Fatal(err)
	}
	next, err := x.queue.ReportAndNext(x.ctx, x.enrolment, mdmcommand.Result{CommandUUID: commandUUID, Status: status, Raw: raw})
	if err != nil {
		x.t.Fatal(err)
	}
	return next
}

// securityInfo queues, delivers and answers one SecurityInfo carrying the
// escrow file for prk.
func (x *harness) securityInfo(prk string) {
	x.t.Helper()
	id := uuid.NewString()
	raw, err := plist.Marshal(map[string]any{"CommandUUID": id, "Command": map[string]any{"RequestType": "SecurityInfo"}})
	if err != nil {
		x.t.Fatal(err)
	}
	if err = x.queue.Enqueue(x.ctx, commandorigin.Automatic("fixture"), mdmcommand.QueueCommand{EnrolmentID: x.enrolment, UUID: id, RequestType: "SecurityInfo", Raw: raw, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		x.t.Fatal(err)
	}
	reply := x.deliver(x.queue)
	if reply.Command == nil || reply.Command.UUID != id {
		x.t.Fatalf("delivered %+v, want SecurityInfo %s", reply.Command, id)
	}
	x.answer(id, "Acknowledged", map[string]any{"SecurityInfo": map[string]any{
		"FDE_Enabled": true, "FDE_HasPersonalRecoveryKey": true, "FDE_PersonalRecoveryKeyDeviceKey": "SERIAL",
		"FDE_PersonalRecoveryKeyCMS": syntheticCMS(x.t, x.cert, []byte(prk)),
	}})
}

// escrowed brings the device to escrowed_verified holding oldPRK: an
// effective FileVault document, an accepted escrow file and a later read that
// confirms it.
func (x *harness) escrowed() {
	x.t.Helper()
	x.effectivePolicy()
	x.escrow()
}

// escrow accepts and then confirms oldPRK for a device whose FileVault
// document is already effective.
func (x *harness) escrow() {
	x.t.Helper()
	x.securityInfo(oldPRK)
	x.securityInfo(oldPRK)
	if got := x.verdict(); got.State != "escrowed_verified" || !got.Recoverable {
		x.t.Fatalf("fixture verdict %+v, want escrowed_verified", got)
	}
}

func (x *harness) verdict() filevault.Verdict {
	x.t.Helper()
	verdict, err := filevault.ReadVerdict(x.ctx, x.h.ApplicationPool(), x.device, time.Now().UTC())
	if err != nil {
		x.t.Fatal(err)
	}
	return verdict
}

func (x *harness) request(owner, session uuid.UUID, enabled bool) (rotation.Receipt, error) {
	return rotation.Request(x.ctx, x.h.ApplicationPool(), enabled, x.device, owner, session)
}

func (x *harness) rotationState(id uuid.UUID) string {
	x.t.Helper()
	var state string
	if err := x.h.ApplicationPool().QueryRow(x.ctx, `SELECT state FROM mdm_filevault_rotations WHERE id=$1`, id).Scan(&state); err != nil {
		x.t.Fatal(err)
	}
	return state
}

func (x *harness) failures(id uuid.UUID) []string {
	x.t.Helper()
	rows, err := x.h.ApplicationPool().Query(x.ctx, `SELECT data->>'failure' FROM audit_events WHERE event_type='mdm.filevault.rotation-failed' AND data->>'rotationId'=$1 AND actor_user_id IS NULL ORDER BY occurred_at`, id.String())
	if err != nil {
		x.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var failure string
		if err := rows.Scan(&failure); err != nil {
			x.t.Fatal(err)
		}
		out = append(out, failure)
	}
	return out
}

func (x *harness) currentGeneration() int64 {
	x.t.Helper()
	var generation int64
	if err := x.h.ApplicationPool().QueryRow(x.ctx, `SELECT prk_generation FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='current'`, x.device).Scan(&generation); err != nil {
		x.t.Fatal(err)
	}
	return generation
}

// counts is every row a refused request must not write.
func (x *harness) counts() [4]int {
	x.t.Helper()
	var c [4]int
	if err := x.h.ApplicationPool().QueryRow(x.ctx, `SELECT (SELECT count(*) FROM mdm_commands WHERE request_type='RotateFileVaultKey'),(SELECT count(*) FROM mdm_enrolment_queue),(SELECT count(*) FROM mdm_filevault_rotations),(SELECT count(*) FROM audit_events WHERE event_type LIKE 'mdm.filevault.rotation-%')`).Scan(&c[0], &c[1], &c[2], &c[3]); err != nil {
		x.t.Fatal(err)
	}
	return c
}

type delivered struct {
	CommandUUID string
	Command     struct {
		RequestType                string
		KeyType                    string
		FileVaultUnlock            map[string]any
		ReplyEncryptionCertificate []byte
	}
}

func decode(t *testing.T, body []byte) delivered {
	t.Helper()
	var d delivered
	if err := plist.Unmarshal(body, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

// TestOwnerRotationEscrowsNewKeyAndKeepsBothKeysOutOfEveryDurableCopy is the
// AC2 canary: an Owner queues a rotation, the connect queue builds the
// command with the current key, the device's new key is escrowed and later
// confirmed, and neither key appears in any durable row of any table.
func TestOwnerRotationEscrowsNewKeyAndKeepsBothKeysOutOfEveryDurableCopy(t *testing.T) {
	logs := captureLogs(t)
	x := newHarness(t)
	x.enrol(8191)
	x.escrowed()
	fromGeneration := x.currentGeneration()
	owner, response := x.requestElevatedRotation()
	if response.Code != http.StatusAccepted || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("elevated rotation returned %d with Cache-Control %q", response.Code, response.Header().Get("Cache-Control"))
	}
	var receipt rotation.Receipt
	if err := json.Unmarshal(response.Body.Bytes(), &receipt); err != nil {
		t.Fatal("rotation receipt could not be decoded")
	}
	if receipt.State != "queued" || receipt.FromGeneration != fromGeneration || receipt.DeviceChannelID != x.device || receipt.EnrolmentID != x.enrolment || receipt.ExpiresAt.Sub(receipt.RequestedAt) != rotation.CommandTTL {
		t.Fatal("unexpected rotation receipt")
	}
	var err error
	var raw []byte
	var source string
	var requestedBy uuid.UUID
	if err = x.h.ApplicationPool().QueryRow(x.ctx, `SELECT c.raw_payload,r.requested_source,r.requested_by FROM mdm_commands c JOIN mdm_filevault_rotations r ON r.command_id=c.id WHERE c.command_uuid=$1 AND r.id=$2 AND r.state='queued' AND c.requested_by_user_id=r.requested_by AND c.request_authority='secret-owner'`, receipt.CommandUUID.String(), receipt.RotationID).Scan(&raw, &source, &requestedBy); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, rotation.Placeholder) || source != "owner" || requestedBy != owner {
		t.Fatal("the queue does not hold the sealed placeholder from the Owner")
	}
	var auditData []byte
	var auditActor uuid.UUID
	if err = x.h.ApplicationPool().QueryRow(x.ctx, `SELECT actor_user_id,data::text FROM audit_events WHERE event_type='mdm.filevault.rotation-requested' AND subject_id=$1`, filevault.AuditSubject(x.device)).Scan(&auditActor, &auditData); err != nil {
		t.Fatal(err)
	}
	var auditFields map[string]any
	if err = json.Unmarshal(auditData, &auditFields); err != nil || auditActor != owner || len(auditFields) != 3 || auditFields["rotationId"] != receipt.RotationID.String() || auditFields["schemaVersion"] != float64(1) || auditFields["fromGeneration"] != float64(fromGeneration) {
		t.Fatal("rotation-requested audit does not hold exactly the Owner and rotation metadata")
	}
	if got := x.verdict(); got.State != "rotation_pending" {
		t.Fatalf("verdict after request %+v", got)
	}
	// A new request against the same device is still refused while the first
	// is open, even by a fresh Owner.
	otherOwner, otherSession := x.session("owner", 0)
	if _, err = x.request(otherOwner, otherSession, true); !errors.Is(err, rotation.ErrConflict) {
		t.Fatalf("second request err=%v, want conflict", err)
	}

	reply := x.deliver(x.queue)
	if reply.Command == nil || reply.Command.RequestType != rotation.RequestType || !bytes.Equal(reply.Command.Raw, rotation.Placeholder) {
		t.Fatalf("delivered %+v, want the rotation with its stored placeholder", reply.Command)
	}
	body := decode(t, reply.Body)
	if body.CommandUUID != receipt.CommandUUID.String() || body.Command.RequestType != rotation.RequestType || body.Command.KeyType != "personal" || body.Command.FileVaultUnlock["Password"] != oldPRK || len(body.Command.FileVaultUnlock) != 1 || !bytes.Equal(body.Command.ReplyEncryptionCertificate, x.certDER) {
		t.Fatal("the delivered rotation does not present the current key and the reply certificate")
	}
	if x.rotationState(receipt.RotationID) != "in_flight" {
		t.Fatal("delivery did not mark the rotation in flight")
	}

	x.answer(body.CommandUUID, "Acknowledged", map[string]any{"RotateResult": map[string]any{"EncryptedNewRecoveryKey": syntheticCMS(t, x.cert, []byte(newPRK))}})
	if got := x.rotationState(receipt.RotationID); got != "awaiting_confirmation" {
		t.Fatalf("after acknowledgement rotation=%s", got)
	}
	var candidate int64
	if err = x.h.ApplicationPool().QueryRow(x.ctx, `SELECT prk_generation FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='rotation_candidate' AND source='rotate_result'`, x.device).Scan(&candidate); err != nil || candidate != fromGeneration+1 {
		t.Fatalf("escrowed candidate generation=%d err=%v", candidate, err)
	}
	if x.currentGeneration() != fromGeneration {
		t.Fatal("the candidate replaced the current key before confirmation")
	}
	// A SecurityInfo created after the acknowledgement confirms the new key.
	x.securityInfo(newPRK)
	if got := x.rotationState(receipt.RotationID); got != "completed" {
		t.Fatalf("after confirmation rotation=%s", got)
	}
	if x.currentGeneration() != candidate {
		t.Fatal("the confirmed new key is not current")
	}
	if got := x.verdict(); got.State != "escrowed_verified" || !got.Recoverable {
		t.Fatalf("verdict after rotation %+v", got)
	}

	dump := dumpDurable(t, x)
	if !bytes.Contains(dump, []byte(receipt.RotationID.String())) {
		t.Fatal("the durable dump does not include the rotation table")
	}
	obs.Logger(context.Background()).Info("filevault rotation canary probe", "probe", receipt.RotationID.String())
	if !bytes.Contains(logs.Bytes(), []byte(receipt.RotationID.String())) {
		t.Fatal("the log capture does not see the default logger")
	}
	for offset := 0; offset < 3; offset++ {
		embedded := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("p", offset) + oldPRK + "suffix"))
		found := false
		for _, form := range forms(oldPRK) {
			found = found || strings.Contains(embedded, form)
		}
		if !found {
			t.Fatalf("forms miss a base64-embedded key at offset %d", offset)
		}
	}
	for _, prk := range []string{oldPRK, newPRK} {
		for _, form := range forms(prk) {
			if bytes.Contains(dump, []byte(form)) {
				t.Fatal("a personal recovery key reached durable storage")
			}
			if bytes.Contains(response.Body.Bytes(), []byte(form)) {
				t.Fatal("the receipt carried a personal recovery key")
			}
			if bytes.Contains(logs.Bytes(), []byte(form)) {
				t.Fatal("a personal recovery key reached the process log")
			}
		}
	}
}

// TestRotationIsRefusedWhileTheEscrowSwitchIsOff proves the fail-closed
// switch: no request is queued, and a queued placeholder delivered while the
// switch is off parks without opening a key, then settles as failed.
func TestRotationIsRefusedWhileTheEscrowSwitchIsOff(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	x.enrol(8191)
	x.escrowed()
	owner, session := x.session("owner", 0)
	before := x.counts()
	if _, err := x.request(owner, session, false); !errors.Is(err, rotation.ErrDisabled) {
		t.Fatalf("switch-off request err=%v", err)
	}
	if x.counts() != before {
		t.Fatal("a switch-off request wrote rows")
	}
	if _, err := rotation.NewMaterialiser(nil, true); err == nil {
		t.Fatal("a materialiser without custody was built")
	}

	receipt, err := x.request(owner, session, true)
	if err != nil {
		t.Fatal(err)
	}
	spy := &spyCustody{inner: x.manager}
	off := x.queueWithCustody(spy, false)
	if reply := x.deliver(off); reply.Command != nil || len(reply.Body) != 0 {
		t.Fatalf("switch-off delivery sent %+v", reply.Command)
	}
	if opened := spy.opens.Load(); opened != 0 {
		t.Fatalf("switch-off delivery opened the recovery key %d time(s)", opened)
	}
	var queueState, parkReason string
	if err = x.h.ApplicationPool().QueryRow(x.ctx, `SELECT q.state,q.park_reason FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, receipt.CommandUUID.String()).Scan(&queueState, &parkReason); err != nil {
		t.Fatal(err)
	}
	if queueState != "parked" || parkReason != mdmcommand.SecretParkReason || x.rotationState(receipt.RotationID) != "queued" {
		t.Fatalf("switch-off delivery queue=%s/%s rotation=%s", queueState, parkReason, x.rotationState(receipt.RotationID))
	}
	if _, err = rotation.Sweep(x.ctx, x.h.ApplicationPool(), 16); err != nil {
		t.Fatal(err)
	}
	// r2.1 section 5.3: "TTL expiry or park | as Error with failure=expired".
	if got, failures := x.rotationState(receipt.RotationID), x.failures(receipt.RotationID); got != "failed" || len(failures) != 1 || failures[0] != "expired" {
		t.Fatalf("parked rotation settled as %s %v", got, failures)
	}
	if got := x.verdict(); got.State != "escrowed_verified" {
		t.Fatalf("verdict after a parked rotation %+v", got)
	}
	dump := dumpDurable(t, x)
	if !bytes.Contains(dump, []byte(receipt.RotationID.String())) {
		t.Fatal("dump misses the rotation")
	}
	for _, form := range forms(oldPRK) {
		if bytes.Contains(dump, []byte(form)) {
			t.Fatalf("switch-off path stored the key as %q", form)
		}
	}
}

// TestRotationRefusalsWriteNothing covers authority and every precondition.
func TestRotationRefusalsWriteNothing(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	x.enrol(8191)
	x.effectivePolicy()
	owner, session := x.session("owner", 0)
	operator, operatorSession := x.session("operator", 0)
	admin, adminSession := x.session("admin", 0)
	staleOwner, staleSession := x.session("owner", 2*time.Hour)
	// A device whose key was never escrowed has nothing Apple could unlock with.
	if _, err := x.request(owner, session, true); !errors.Is(err, rotation.ErrIneligible) {
		t.Fatalf("unescrowed device err=%v", err)
	}
	if c := x.counts(); c[0] != 0 || c[2] != 0 || c[3] != 0 {
		t.Fatalf("unescrowed refusal wrote %v", c)
	}
	x.escrow()
	before := x.counts()
	expect := func(name string, want error, err error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Fatalf("%s: err=%v want %v", name, err, want)
		}
		if x.counts() != before {
			t.Fatalf("%s wrote rows", name)
		}
	}
	_, err := x.request(operator, operatorSession, true)
	expect("operator", rotation.ErrForbidden, err)
	_, err = x.request(staleOwner, staleSession, true)
	expect("stale owner", rotation.ErrForbidden, err)
	_, err = x.request(owner, adminSession, true)
	expect("another user's session", rotation.ErrForbidden, err)
	_, err = rotation.Request(x.ctx, x.h.ApplicationPool(), true, "no-such-device", owner, session)
	expect("unknown device", rotation.ErrNotFound, err)

	x.exec(`UPDATE mdm_filevault_status SET anomaly_open=true WHERE device_channel_id=$1`, x.device)
	_, err = x.request(owner, session, true)
	expect("open anomaly", rotation.ErrConflict, err)
	x.exec(`UPDATE mdm_filevault_status SET anomaly_open=false WHERE device_channel_id=$1`, x.device)

	x.exec(`UPDATE mdm_issued_access_rights SET rights_mask=$2 WHERE enrolment_id=$1`, x.enrolment, int64(8191&^4))
	_, err = x.request(owner, session, true)
	expect("no DeviceLockAndRemovePasscode", rotation.ErrIneligible, err)
	x.exec(`UPDATE mdm_issued_access_rights SET rights_mask=8191 WHERE enrolment_id=$1`, x.enrolment)

	// The preconditions all hold again: an Admin may now rotate.
	if _, err = x.request(admin, adminSession, true); err != nil {
		t.Fatalf("eligible request after refusals: %v", err)
	}
}

// #1550: a FileVault recovery-key rotation is step-up. A stale proof is
// refused and marked step-up-required, so the console confirms it in place; once
// this session's proof has moved to now (what auth.FinishSessionStepUp does,
// proved in internal/auth) the same request is queued.
func TestRotationNeedsAnInPlaceStepUp(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	x.enrol(8191)
	x.escrowed()
	owner, session := x.session("owner", 30*time.Minute)
	signal := auth.WithStepUpSignal(x.ctx)
	if _, err := rotation.Request(signal, x.h.ApplicationPool(), true, x.device, owner, session); !errors.Is(err, rotation.ErrForbidden) {
		t.Fatalf("rotation 30 minutes after sign-in err=%v, want forbidden", err)
	}
	if !auth.StepUpRequired(signal) {
		t.Fatal("rotation refusal was not marked step-up-required")
	}
	x.exec(`UPDATE sessions SET fresh_at=clock_timestamp() WHERE id=$1`, session)
	if _, err := rotation.Request(auth.WithStepUpSignal(x.ctx), x.h.ApplicationPool(), true, x.device, owner, session); err != nil {
		t.Fatalf("rotation after the in-place step-up: %v", err)
	}
}

// TestRotationOutcomesWhenTheCommandIsNotApplied covers the r2.1 section 5.3
// rows this producer owns: a device refusal, expiry before delivery, a key
// that is no longer current at delivery, and re-enrolment while in flight.
func TestRotationOutcomesWhenTheCommandIsNotApplied(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	x.enrol(8191)
	x.escrowed()
	owner, session := x.session("owner", 0)
	generation := x.currentGeneration()

	refused, err := x.request(owner, session, true)
	if err != nil {
		t.Fatal(err)
	}
	reply := x.deliver(x.queue)
	if reply.Command == nil {
		t.Fatal("rotation not delivered")
	}
	x.answer(refused.CommandUUID.String(), "Error", map[string]any{"ErrorChain": []any{map[string]any{"ErrorCode": 12021, "ErrorDomain": "MCMDMErrorDomain"}}})
	if got, failures := x.rotationState(refused.RotationID), x.failures(refused.RotationID); got != "failed" || len(failures) != 1 || failures[0] != "command_failed" {
		t.Fatalf("refused rotation %s %v", got, failures)
	}
	if x.currentGeneration() != generation || x.verdict().State != "escrowed_verified" {
		t.Fatal("a refused rotation changed the current key or verdict")
	}

	expired, err := x.request(owner, session, true)
	if err != nil {
		t.Fatalf("request after a refusal: %v", err)
	}
	x.exec(`UPDATE mdm_commands SET expires_at=clock_timestamp()-interval '1 minute' WHERE command_uuid=$1`, expired.CommandUUID.String())
	if _, err = x.queue.ParkExpired(x.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = rotation.Sweep(x.ctx, x.h.ApplicationPool(), 16); err != nil {
		t.Fatal(err)
	}
	if got, failures := x.rotationState(expired.RotationID), x.failures(expired.RotationID); got != "failed" || len(failures) != 1 || failures[0] != "expired" {
		t.Fatalf("expired rotation %s %v", got, failures)
	}

	// A key that stops being current after the request is never sent.
	moved, err := x.request(owner, session, true)
	if err != nil {
		t.Fatal(err)
	}
	x.exec(`UPDATE mdm_filevault_status SET anomaly_open=true WHERE device_channel_id=$1`, x.device)
	if reply = x.deliver(x.queue); reply.Command != nil || len(reply.Body) != 0 {
		t.Fatal("a rotation was delivered while an anomaly is open")
	}
	x.exec(`UPDATE mdm_filevault_status SET anomaly_open=false WHERE device_channel_id=$1`, x.device)
	if _, err = rotation.Sweep(x.ctx, x.h.ApplicationPool(), 16); err != nil {
		t.Fatal(err)
	}
	if got := x.rotationState(moved.RotationID); got != "failed" {
		t.Fatalf("undeliverable rotation %s", got)
	}

	// Re-enrolment clears the queue while the command may have reached the
	// device: the outcome is unknown and the verdict is not recoverable.
	lost, err := x.request(owner, session, true)
	if err != nil {
		t.Fatal(err)
	}
	if reply = x.deliver(x.queue); reply.Command == nil {
		t.Fatal("rotation not delivered")
	}
	x.exec(`DELETE FROM mdm_enrolment_queue WHERE enrolment_id=$1`, x.enrolment)
	if _, err = rotation.Sweep(x.ctx, x.h.ApplicationPool(), 16); err != nil {
		t.Fatal(err)
	}
	if got, failures := x.rotationState(lost.RotationID), x.failures(lost.RotationID); got != "unknown_outcome" || len(failures) != 1 || failures[0] != "enrolment_changed" {
		t.Fatalf("re-enrolled rotation %s %v", got, failures)
	}
	if got := x.verdict(); got.State != "rotation_unknown_outcome" || got.Recoverable {
		t.Fatalf("verdict after an unknown outcome %+v", got)
	}
	if _, err = x.request(owner, session, true); !errors.Is(err, rotation.ErrConflict) {
		t.Fatalf("request during an unknown outcome err=%v", err)
	}
	// The ordinary post-acknowledgement escrow read decides: here the device
	// kept the old key, so the slot frees and the old key stays current.
	x.securityInfo(oldPRK)
	if got := x.rotationState(lost.RotationID); got != "failed" {
		t.Fatalf("unknown outcome not resolved by a later SecurityInfo: %s", got)
	}
	if x.currentGeneration() != generation {
		t.Fatal("the old key is no longer current")
	}
}

// TestRotationInFlightAtExpiryOrParkFailsAsExpired is r2.1 section 5.3,
// "TTL expiry or park | as Error with failure=expired", for a rotation that
// was already delivered: it fails, the old record stays current and the
// status returns to its prior state, rather than becoming an unknown outcome.
func TestRotationInFlightAtExpiryOrParkFailsAsExpired(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	x.enrol(8191)
	x.escrowed()
	owner, session := x.session("owner", 0)
	generation := x.currentGeneration()

	expired, err := x.request(owner, session, true)
	if err != nil {
		t.Fatal(err)
	}
	if reply := x.deliver(x.queue); reply.Command == nil {
		t.Fatal("rotation not delivered")
	}
	if got := x.rotationState(expired.RotationID); got != "in_flight" {
		t.Fatalf("delivered rotation is %s", got)
	}
	x.exec(`UPDATE mdm_commands SET expires_at=clock_timestamp()-interval '1 minute' WHERE command_uuid=$1`, expired.CommandUUID.String())
	if _, err = x.queue.ParkExpired(x.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = rotation.Sweep(x.ctx, x.h.ApplicationPool(), 16); err != nil {
		t.Fatal(err)
	}
	if got, failures := x.rotationState(expired.RotationID), x.failures(expired.RotationID); got != "failed" || len(failures) != 1 || failures[0] != "expired" {
		t.Fatalf("rotation in flight at expiry settled as %s %v", got, failures)
	}
	if got := x.verdict(); got.State != "escrowed_verified" || !got.Recoverable {
		t.Fatalf("verdict after an in-flight expiry %+v", got)
	}
	if x.currentGeneration() != generation {
		t.Fatal("an expired rotation changed the current key")
	}

	// Any other park of a delivered rotation is the same row of the table.
	parked, err := x.request(owner, session, true)
	if err != nil {
		t.Fatalf("request after an in-flight expiry: %v", err)
	}
	if reply := x.deliver(x.queue); reply.Command == nil {
		t.Fatal("rotation not delivered")
	}
	x.exec(`UPDATE mdm_enrolment_queue q SET state='parked',parked_at=clock_timestamp(),park_reason=$2,updated_at=clock_timestamp() FROM mdm_commands c WHERE c.id=q.command_id AND c.command_uuid=$1`, parked.CommandUUID.String(), mdmcommand.SecretParkReason)
	if _, err = rotation.Sweep(x.ctx, x.h.ApplicationPool(), 16); err != nil {
		t.Fatal(err)
	}
	if got, failures := x.rotationState(parked.RotationID), x.failures(parked.RotationID); got != "failed" || len(failures) != 1 || failures[0] != "expired" {
		t.Fatalf("rotation parked in flight settled as %s %v", got, failures)
	}
	if got := x.verdict(); got.State != "escrowed_verified" || x.currentGeneration() != generation {
		t.Fatalf("verdict after an in-flight park %+v", got)
	}
	for i, receipt := range []rotation.Receipt{expired, parked} {
		x.answer(receipt.CommandUUID.String(), "Acknowledged", map[string]any{"RotateResult": map[string]any{"EncryptedNewRecoveryKey": syntheticCMS(t, x.cert, []byte(newPRK))}})
		var anomalies int
		if err := x.h.ApplicationPool().QueryRow(x.ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.filevault.escrow-anomaly' AND data->>'reason'='unbound_rotate_result'`).Scan(&anomalies); err != nil {
			t.Fatal(err)
		}
		if anomalies != i+1 || !x.verdict().AnomalyOpen {
			t.Fatal("matching late rotation acknowledgement did not raise an owner-visible anomaly")
		}
		if x.currentGeneration() != generation || x.rotationState(receipt.RotationID) != "failed" {
			t.Fatal("late acknowledgement changed settled rotation custody")
		}
	}
	for _, form := range forms(newPRK) {
		if bytes.Contains(dumpDurable(t, x), []byte(form)) {
			t.Fatal("late acknowledgement retained recovery key material")
		}
	}
}

func TestLateRotationAcknowledgementBeforeParkSweepRaisesAnomaly(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	x.enrol(8191)
	x.escrowed()
	owner, session := x.session("owner", 0)
	receipt, err := x.request(owner, session, true)
	if err != nil {
		t.Fatal(err)
	}
	if reply := x.deliver(x.queue); reply.Command == nil {
		t.Fatal("rotation not delivered")
	}
	x.exec(`UPDATE mdm_enrolment_queue q SET state='parked',parked_at=clock_timestamp(),park_reason=$2 FROM mdm_commands c WHERE c.id=q.command_id AND c.command_uuid=$1`, receipt.CommandUUID.String(), mdmcommand.SecretParkReason)
	x.answer(receipt.CommandUUID.String(), "Acknowledged", map[string]any{"RotateResult": map[string]any{"EncryptedNewRecoveryKey": syntheticCMS(t, x.cert, []byte(newPRK))}})
	if !x.verdict().AnomalyOpen {
		t.Fatal("parked reply before the sweeper ran silently dropped the late secret")
	}
}

// TestAcknowledgementIngestionDidNotConsumeIsAnUnknownOutcome covers the
// switch being turned off between delivery and answer: ingestion drops the
// reply, so the device may hold a key the server never saw.
func TestAcknowledgementIngestionDidNotConsumeIsAnUnknownOutcome(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	x.enrol(8191)
	x.escrowed()
	owner, session := x.session("owner", 0)
	receipt, err := x.request(owner, session, true)
	if err != nil {
		t.Fatal(err)
	}
	if reply := x.deliver(x.queue); reply.Command == nil {
		t.Fatal("rotation not delivered")
	}
	disabledIngest, err := filevault.NewIngestService(x.manager, false)
	if err != nil {
		t.Fatal(err)
	}
	materialiser, err := rotation.NewMaterialiser(x.manager, false)
	if err != nil {
		t.Fatal(err)
	}
	x.queue = mdmcommand.NewPostgresQueue(x.h.ApplicationPool()).WithFileVaultIngestor(disabledIngest).WithSecretMaterialiser(mdmcommand.SecretMaterialiserRoute{ByRequest: map[string]mdmcommand.SecretMaterialiser{rotation.RequestType: materialiser}})
	x.answer(receipt.CommandUUID.String(), "Acknowledged", map[string]any{"RotateResult": map[string]any{"EncryptedNewRecoveryKey": syntheticCMS(t, x.cert, []byte(newPRK))}})
	if got, failures := x.rotationState(receipt.RotationID), x.failures(receipt.RotationID); got != "unknown_outcome" || len(failures) != 1 || failures[0] != "unknown_outcome" {
		t.Fatalf("unconsumed acknowledgement %s %v", got, failures)
	}
	dump := dumpDurable(t, x)
	for _, form := range forms(newPRK) {
		if bytes.Contains(dump, []byte(form)) {
			t.Fatalf("unconsumed reply stored the new key as %q", form)
		}
	}
}

// forms is every encoding a key could take inside a stored value: text, text
// without separators, hex (bytea renders as hex), and base64 at each of the
// three byte alignments it can have inside a larger encoded value.
func forms(secret string) []string {
	out := []string{secret, strings.ReplaceAll(secret, "-", ""), hex.EncodeToString([]byte(secret)), base64.StdEncoding.EncodeToString([]byte(secret))}
	for offset := 0; offset < 3; offset++ {
		encoded := base64.StdEncoding.EncodeToString(append(make([]byte, offset), secret...))
		start := 0
		if offset > 0 {
			start = 4
		}
		end := len(encoded) - 4
		out = append(out, encoded[start:end], base64.RawURLEncoding.EncodeToString(append(make([]byte, offset), secret...))[start:end])
	}
	return out
}

// dumpDurable renders every row of every public base table, found through
// information_schema rather than a fixed list, plus every command and result
// body decoded as text.
func dumpDurable(t *testing.T, x *harness) []byte {
	t.Helper()
	var out bytes.Buffer
	rows, err := x.h.MigrationPool().Query(x.ctx, `SELECT quote_ident(table_name) FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE' ORDER BY table_name`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var table string
		if err = rows.Scan(&table); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, table)
	}
	rows.Close()
	if len(tables) < 100 {
		t.Fatalf("information_schema listed only %d public tables", len(tables))
	}
	for _, table := range tables {
		rows, err := x.h.MigrationPool().Query(x.ctx, `SELECT to_jsonb(t)::text FROM public.`+table+` t`)
		if err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		for rows.Next() {
			var row string
			if err := rows.Scan(&row); err != nil {
				t.Fatal(err)
			}
			out.WriteString(row)
			out.WriteByte('\n')
		}
		rows.Close()
	}
	// Every bytea column, decoded: printable bytes appear as themselves, so a
	// key stored as raw bytes, text or base64 text inside binary is searched
	// in the same forms as everywhere else (to_jsonb above renders it hex).
	rows, err = x.h.MigrationPool().Query(x.ctx, `SELECT quote_ident(c.table_name),quote_ident(c.column_name) FROM information_schema.columns c JOIN information_schema.tables t ON t.table_schema=c.table_schema AND t.table_name=c.table_name WHERE c.table_schema='public' AND t.table_type='BASE TABLE' AND c.data_type='bytea' ORDER BY 1,2`)
	if err != nil {
		t.Fatal(err)
	}
	var columns [][2]string
	for rows.Next() {
		var column [2]string
		if err = rows.Scan(&column[0], &column[1]); err != nil {
			t.Fatal(err)
		}
		columns = append(columns, column)
	}
	rows.Close()
	if len(columns) < 20 {
		t.Fatalf("information_schema listed only %d bytea columns", len(columns))
	}
	for _, column := range columns {
		values, err := x.h.MigrationPool().Query(x.ctx, `SELECT encode(`+column[1]+`,'escape') FROM public.`+column[0]+` WHERE `+column[1]+` IS NOT NULL`)
		if err != nil {
			t.Fatalf("%s.%s: %v", column[0], column[1], err)
		}
		for values.Next() {
			var value string
			if err := values.Scan(&value); err != nil {
				t.Fatal(err)
			}
			out.WriteString(value)
			out.WriteByte('\n')
		}
		values.Close()
	}
	rows, err = x.h.MigrationPool().Query(x.ctx, `SELECT convert_from(raw_payload,'UTF8') FROM mdm_commands UNION ALL SELECT convert_from(raw_payload,'UTF8') FROM mdm_command_result_history UNION ALL SELECT convert_from(raw_payload,'UTF8') FROM mdm_command_results`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var row string
		if err := rows.Scan(&row); err != nil {
			t.Fatal(err)
		}
		out.WriteString(row)
	}
	rows.Close()
	return out.Bytes()
}

// syntheticCMS is the FileVault ingestion fixture envelope: AES-128-CBC
// content under a PKCS #1 v1.5 transported key for the escrow certificate.
func syntheticCMS(t *testing.T, cert *x509.Certificate, plaintext []byte) []byte {
	t.Helper()
	key, iv := make([]byte, 16), make([]byte, 16)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(iv); err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	pad := 16 - len(plaintext)%16
	padded := append(append([]byte(nil), plaintext...), bytes.Repeat([]byte{byte(pad)}, pad)...)
	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)
	public, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatal("missing RSA key")
	}
	//nolint:staticcheck // SA1019: fixture matches Apple's PKCS #1 v1.5 CMS transport.
	encryptedKey, err := rsa.EncryptPKCS1v15(rand.Reader, public, key)
	if err != nil {
		t.Fatal(err)
	}
	wrap := func(tag byte, body []byte) []byte {
		if len(body) < 128 {
			return append([]byte{tag, byte(len(body))}, body...)
		} // #nosec G115 -- length is below 128.
		return append([]byte{tag, 0x82, byte(len(body) >> 8), byte(len(body))}, body...) // #nosec G115 -- synthetic CMS is below 64 KiB.
	}
	encoded := func(value any) []byte {
		result, err := asn1.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	issuerSerial := wrap(0x30, append(append([]byte{}, cert.RawIssuer...), encoded(cert.SerialNumber)...))
	transport := wrap(0x30, append(encoded(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}), 0x05, 0x00))
	recipient := wrap(0x30, append(append(append(encoded(0), issuerSerial...), transport...), encoded(encryptedKey)...))
	algorithm := wrap(0x30, append(encoded(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}), encoded(iv)...))
	content := wrap(0x30, append(append(encoded(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}), algorithm...), wrap(0x80, ciphertext)...))
	enveloped := wrap(0x30, append(append(encoded(0), wrap(0x31, recipient)...), content...))
	return wrap(0x30, append(encoded(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 3}), wrap(0xa0, enveloped)...))
}

// captureLogs routes the process default logger, and with it the log
// package, into a buffer for the test (contract r2.1 section 6, T3).
func captureLogs(t *testing.T) *lockedBuffer {
	t.Helper()
	buffer := &lockedBuffer{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buffer, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return buffer
}

// lockedBuffer is safe for log writes from other goroutines.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.buf.Bytes()...)
}

func TestClosedRotationAcceptsOneLateEscrow(t *testing.T) {
	x := newHarness(t)
	x.enrol(8191)
	x.escrowed()
	original := x.currentGeneration()
	owner, session := x.session("owner", 0)
	receipt, err := x.request(owner, session, true)
	if err != nil {
		t.Fatal(err)
	}
	if first := x.deliver(x.queue); first.Command == nil || first.Command.UUID != receipt.CommandUUID.String() {
		t.Fatal("rotation was not offered")
	}
	x.exec(`UPDATE users SET state='disabled',disabled_at=now() WHERE id=$1`, owner)
	if again := x.deliver(x.queue); again.Command != nil {
		t.Fatal("rotation sent again")
	}
	for range 2 {
		x.answer(receipt.CommandUUID.String(), "Acknowledged", map[string]any{"RotateResult": map[string]any{"EncryptedNewRecoveryKey": syntheticCMS(t, x.cert, []byte(newPRK))}})
	}
	var count int
	if err := x.h.ApplicationPool().QueryRow(x.ctx, `SELECT count(*) FROM mdm_filevault_prk_escrow WHERE device_channel_id=$1 AND state='rotation_candidate' AND source='rotate_result' AND prk_generation=$2`, x.device, original+1).Scan(&count); err != nil || count != 1 || x.rotationState(receipt.RotationID) != "awaiting_confirmation" {
		t.Fatalf("candidates=%d state=%s err=%v", count, x.rotationState(receipt.RotationID), err)
	}
}

func TestClosedRotationStaysBoundThroughSweep(t *testing.T) {
	for _, expiry := range []bool{false, true} {
		x := newHarness(t)
		x.enrol(8191)
		x.escrowed()
		owner, session := x.session("owner", 0)
		receipt, err := x.request(owner, session, true)
		if err != nil {
			t.Fatal(err)
		}
		if first := x.deliver(x.queue); first.Command == nil {
			t.Fatal("no rotation")
		}
		x.exec(`UPDATE users SET state='disabled',disabled_at=now() WHERE id=$1`, owner)
		if x.deliver(x.queue).Command != nil {
			t.Fatal("repeat")
		}
		sweep := func() {
			t.Helper()
			if _, err := rotation.Sweep(x.ctx, x.h.ApplicationPool(), 16); err != nil {
				t.Fatal(err)
			}
		}
		sweep()
		if v := x.verdict(); v.Recoverable || v.State != "rotation_unknown_outcome" {
			t.Errorf("closed verdict %s recoverable=%t", v.State, v.Recoverable)
		}
		other, sid := x.session("owner", 0)
		if _, err := x.request(other, sid, true); !errors.Is(err, rotation.ErrConflict) {
			t.Fatalf("other rotation: %v", err)
		}
		if expiry {
			x.exec(`UPDATE mdm_commands SET expires_at=clock_timestamp()-interval '1 minute' WHERE command_uuid=$1`, receipt.CommandUUID.String())
			sweep()
			if got := x.rotationState(receipt.RotationID); got != "unknown_outcome" {
				t.Fatalf("expired: %s", got)
			}
		}
		x.answer(receipt.CommandUUID.String(), "Acknowledged", map[string]any{"RotateResult": map[string]any{"EncryptedNewRecoveryKey": syntheticCMS(t, x.cert, []byte(newPRK))}})
		if got := x.rotationState(receipt.RotationID); got != "awaiting_confirmation" {
			t.Fatalf("late: %s", got)
		}
	}
}

func TestRotationRecordsAdmittedUse(t *testing.T) {
	x := newHarness(t)
	x.enrol(8191)
	x.escrowed()
	owner, _ := x.session("owner", 0)
	actor := owner.String()

	token, use := uuid.New(), uuid.New()
	x.exec(`INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES($1,'custody request',sha256(uuid_send($1)),$2,now(),now()+interval '1 hour')`, token, actor)
	x.exec(`INSERT INTO api_token_scopes(token_id,scope) VALUES($1,'agent:operations'),($1,'agent:device-secrets')`, token)
	x.exec(`INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,request_operation,occurred_at)
 VALUES($1,'use','api-token',$2,$3,$3,ARRAY['agent:operations'],'POST /test',now())`, use, actor, token)
	delegated := auth.Session{UserID: actor, AgentGrant: &auth.AgentGrant{TokenID: token, UseID: use}}
	ctx := audit.WithAgentUse(auth.WithAdmittedAgent(t.Context(), delegated), use)

	r, err := rotation.Request(ctx, x.h.ApplicationPool(), true, x.device, owner, uuid.Nil)
	if err != nil {
		t.Fatal(err)
	}
	var recorded uuid.UUID
	if err := x.h.ApplicationPool().QueryRow(ctx, `SELECT agent_use_id FROM mdm_commands WHERE command_uuid=$1`, r.CommandUUID.String()).Scan(&recorded); err != nil || recorded != use {
		t.Fatalf("recorded credential: %v", err)
	}
}

func TestClosedUnsentRotationSettles(t *testing.T) {
	x := newHarness(t)
	x.enrol(8191)
	x.escrowed()
	owner, session := x.session("owner", 0)
	receipt, err := x.request(owner, session, true)
	if err != nil {
		t.Fatal(err)
	}

	x.exec(`UPDATE users SET state='disabled',disabled_at=now() WHERE id=$1`, owner)
	if x.deliver(x.queue).Command != nil {
		t.Fatal("sent after closure")
	}
	if _, err := rotation.Sweep(x.ctx, x.h.ApplicationPool(), 16); err != nil {
		t.Fatal(err)
	}
	if got := x.rotationState(receipt.RotationID); got != "failed" {
		t.Errorf("unsent rotation = %s", got)
	}
	if v := x.verdict(); !v.Recoverable || v.State != "escrowed_verified" {
		t.Errorf("unsent verdict %s", v.State)
	}
}
func TestExpiredClosedRotationSameKeyAllowsNextPoll(t *testing.T) {
	x := newHarness(t)
	x.enrol(8191)
	x.escrowed()
	owner, session := x.session("owner", 0)
	receipt, err := x.request(owner, session, true)
	if err != nil {
		t.Fatal(err)
	}

	if x.deliver(x.queue).Command == nil {
		t.Fatal("missing rotation")
	}
	x.exec(`UPDATE users SET state='disabled',disabled_at=now() WHERE id=$1`, owner)
	if x.deliver(x.queue).Command != nil {
		t.Fatal("repeat")
	}
	x.exec(`UPDATE mdm_commands SET expires_at=clock_timestamp()-interval '1 minute' WHERE command_uuid=$1`, receipt.CommandUUID.String())
	if _, err := rotation.Sweep(x.ctx, x.h.ApplicationPool(), 16); err != nil {
		t.Fatal(err)
	}
	if got := x.rotationState(receipt.RotationID); got != "unknown_outcome" {
		t.Fatalf("expired %s", got)
	}
	x.answer(receipt.CommandUUID.String(), "Acknowledged", map[string]any{"RotateResult": map[string]any{"EncryptedNewRecoveryKey": syntheticCMS(t, x.cert, []byte(oldPRK))}})
	if got := x.rotationState(receipt.RotationID); got != "failed" {
		t.Fatalf("same key %s", got)
	}
	x.securityInfo(oldPRK)
}
