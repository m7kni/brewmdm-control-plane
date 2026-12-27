package appsbooks

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
)

// The only encryption collaborator mocked is the root-owned purpose backend.
// Authenticated AES-GCM here exercises the real caller's binding validation; it
// is not qualification of the unapplied shared crypto hunk or instance DEK.
type fixtureEnvelope struct {
	key     []byte
	mu      sync.Mutex
	opening func(string, string)
}

func newFixtureEnvelope() *fixtureEnvelope {
	return &fixtureEnvelope{key: bytes.Repeat([]byte{0x53}, 32)}
}
func (e *fixtureEnvelope) crypt(seal bool, purpose, id string, raw []byte, maximum int) ([]byte, error) {
	block, err := aes.NewCipher(e.key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if seal {
		if len(raw) > maximum {
			return nil, ErrCustody
		}
		nonce := make([]byte, gcm.NonceSize())
		if _, err = rand.Read(nonce); err != nil {
			return nil, err
		}
		return gcm.Seal(nonce, nonce, raw, []byte(purpose+":"+id)), nil
	}
	e.mu.Lock()
	hook := e.opening
	e.mu.Unlock()
	if hook != nil {
		hook(purpose, id)
	}
	if len(raw) < gcm.NonceSize() {
		return nil, ErrCustody
	}
	opened, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], []byte(purpose+":"+id))
	if err != nil || len(opened) > maximum {
		clear(opened)
		return nil, ErrCustody
	}
	return opened, nil
}
func (e *fixtureEnvelope) SealMDMAppsBooksToken(_ context.Context, id string, p []byte, m int) ([]byte, error) {
	return e.crypt(true, "apps-token", id, p, m)
}
func (e *fixtureEnvelope) OpenMDMAppsBooksToken(_ context.Context, id string, p []byte, m int) ([]byte, error) {
	return e.crypt(false, "apps-token", id, p, m)
}
func (e *fixtureEnvelope) SealMDMAppsBooksWebhook(_ context.Context, id string, p []byte, m int) ([]byte, error) {
	return e.crypt(true, "apps-webhook", id, p, m)
}
func (e *fixtureEnvelope) OpenMDMAppsBooksWebhook(_ context.Context, id string, p []byte, m int) ([]byte, error) {
	return e.crypt(false, "apps-webhook", id, p, m)
}

type custodyFixture struct {
	ledgerFixture
	c                           *Custody
	envelope                    *fixtureEnvelope
	session                     auth.Session
	inputExpiry, providerExpiry time.Time
}

func newCustodyFixture(t *testing.T) custodyFixture {
	t.Helper()
	f := newLedgerFixture(t)
	e := newFixtureEnvelope()
	user, sid := uuid.New(), uuid.New()
	if _, err := rolefixture.Create(f.ctx, f.h.MigrationPool(), rolefixture.RoleSpec{UserID: user, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, sid, user, bytes.Repeat([]byte{0x43}, 32), bytes.Repeat([]byte{0x44}, 32)); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(f.ctx, t, f.h.MigrationPool(), sid)
	var instance uuid.UUID
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().UTC().Truncate(time.Microsecond).Add(time.Hour)
	provider := expiry.Add(-30 * time.Minute)
	c, err := NewCustody(CustodyConfig{Enabled: true, Pool: f.h.ApplicationPool(), InstanceID: instance, Envelope: e, Verify: func(_ context.Context, _ []byte, u Unit) (VerifiedLibrary, error) {
		return VerifiedLibrary{u.UID, u.MdmInfo, provider}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	return custodyFixture{f, c, e, auth.Session{ID: sid.String(), UserID: user.String(), Scope: authz.GeneralSession}, expiry, provider}
}
func (f custodyFixture) activate(t *testing.T, revision int64) uuid.UUID {
	t.Helper()
	candidate, err := f.c.StageImport(f.ctx, f.session, f.uid, revision, []byte("constructed-token"), f.inputExpiry)
	if err != nil {
		t.Fatal(err)
	}
	version, err := f.c.VerifyAndActivate(f.ctx, f.session, candidate)
	if err != nil {
		t.Fatal(err)
	}
	return version
}
func (f custodyFixture) secret(t *testing.T, version uuid.UUID) []byte {
	t.Helper()
	r, err := readCustodyRecord(f.ctx, f.h.ApplicationPool(), version)
	if err != nil {
		t.Fatal(err)
	}
	b, err := f.c.open(f.ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	return b.Material
}
func (f custodyFixture) head(t *testing.T) (int64, int64) {
	t.Helper()
	var a, b int64
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT revision,eligibility_revision FROM mdm_apps_books_custody_heads WHERE unit_id=$1`, f.uid).Scan(&a, &b); err != nil {
		t.Fatal(err)
	}
	return a, b
}
func TestCustodyFinalSealExpiryAndImmutableBindings(t *testing.T) {
	t.Parallel()
	f := newCustodyFixture(t)
	candidate, err := f.c.StageImport(f.ctx, f.session, f.uid, 0, []byte("constructed-token"), f.inputExpiry)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.c.withCurrentToken(f.ctx, f.uid, candidate, func([]byte) error { t.Fatal("candidate reached runtime callback"); return nil }); !errors.Is(err, ErrConflict) {
		t.Fatalf("candidate accepted: %v", err)
	}
	version, err := f.c.VerifyAndActivate(f.ctx, f.session, candidate)
	if err != nil {
		t.Fatal(err)
	}
	if version == candidate {
		t.Fatal("candidate promoted instead of fresh final seal")
	}
	r, err := readCustodyRecord(f.ctx, f.h.ApplicationPool(), version)
	if err != nil {
		t.Fatal(err)
	}
	b, err := f.c.open(f.ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(b.Material)
	if r.kind != "runtime-token" || !b.ExpiresAt.Equal(f.providerExpiry) || !r.provider.Time.Equal(f.providerExpiry) || !r.source.Valid || uuid.UUID(r.source.Bytes) != candidate {
		t.Fatal("verified provider expiry not in immutable final binding")
	}
	var seen []byte
	if err = f.c.withCurrentToken(f.ctx, f.uid, version, func(raw []byte) error {
		seen = raw
		if string(raw) != "constructed-token" {
			t.Fatal("wrong token")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(seen, make([]byte, len(seen))) {
		t.Fatal("callback plaintext copy not cleared")
	}
	for _, mutate := range []func(*custodyRecord){func(r *custodyRecord) { r.unit = uuid.New() }, func(r *custodyRecord) { r.instance = uuid.New() }, func(r *custodyRecord) { r.id = uuid.New() }, func(r *custodyRecord) { r.kind = "webhook-secret" }, func(r *custodyRecord) { r.expiry.Time = r.expiry.Time.Add(time.Hour) }, func(r *custodyRecord) { r.uid = "other-library" }, func(r *custodyRecord) { r.claim.ID = "other-owner" }} {
		altered := r
		mutate(&altered)
		if opened, err := f.c.open(f.ctx, altered); err == nil {
			clear(opened.Material)
			t.Fatal("substituted ciphertext/public binding accepted")
		}
	}

	// A new immutable row can be inserted by the application role, but copying
	// another record's sealed bytes must not create a usable credential version.
	cloned := uuid.New()
	if _, err = f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_apps_books_custody_records(id,unit_id,instance_id,kind,library_uid,mdm_info,expected_revision,supported_expiry,expires_at,sealed,imported_by) SELECT $1,unit_id,instance_id,kind,library_uid,mdm_info,1,supported_expiry,expires_at,sealed,imported_by FROM mdm_apps_books_custody_records WHERE id=$2`, cloned, candidate); err != nil {
		t.Fatal(err)
	}
	if _, err = f.c.VerifyAndActivate(f.ctx, f.session, cloned); !errors.Is(err, ErrCustody) {
		t.Fatalf("transplanted immutable ciphertext row accepted: %v", err)
	}
	if _, err = f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_apps_books_custody_records SET sealed=sealed WHERE id=$1`, version); err == nil {
		t.Fatal("application can edit ciphertext")
	}
	if _, err = f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_apps_books_custody_records SET expires_at=expires_at+interval '1 hour' WHERE id=$1`, version); err == nil {
		t.Fatal("privileged row mutation bypassed immutable trigger")
	}
	if err = f.c.withCurrentToken(f.ctx, f.uid, version, func([]byte) error { return fmt.Errorf("provider diagnostic contains secret") }); err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatal("callback error escaped closed diagnostic")
	}
}

// Owner decision P4 (#1550): Apps and Books custody is routine except where
// the token itself is uploaded. With a proof a day old, staging a new
// token is a step-up refusal, while activating an already staged candidate and
// quarantining the unit run on the signed-in session. (Until P4 every custody
// operation needed a fresh proof.)
func TestCustodyTokenUploadKeepsStepUpAndTheRestIsRoutine(t *testing.T) {
	t.Parallel()
	f := newCustodyFixture(t)
	f.activate(t, 0)
	revision, _ := f.head(t)
	candidate, err := f.c.StageImport(f.ctx, f.session, f.uid, revision, []byte("replacement-token"), f.inputExpiry)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1`, f.session.ID); err != nil {
		t.Fatal(err)
	}
	staged := auth.WithStepUpSignal(f.ctx)
	if _, err := f.c.StageImport(staged, f.session, f.uid, revision, []byte("another-token"), f.inputExpiry); !errors.Is(err, ErrCustodyForbidden) || !auth.StepUpRequired(staged) {
		t.Fatalf("aged-proof token upload = %v, marked=%t; want a step-up refusal", err, auth.StepUpRequired(staged))
	}
	activated := auth.WithStepUpSignal(f.ctx)
	if _, err := f.c.VerifyAndActivate(activated, f.session, candidate); err != nil || auth.StepUpRequired(activated) {
		t.Fatalf("aged-proof activation of a staged token = %v, marked=%t; want routine success", err, auth.StepUpRequired(activated))
	}
	revision, _ = f.head(t)
	quarantined := auth.WithStepUpSignal(f.ctx)
	if err := f.c.Quarantine(quarantined, f.session, f.uid, revision); err != nil || auth.StepUpRequired(quarantined) {
		t.Fatalf("aged-proof quarantine = %v, marked=%t; want routine success", err, auth.StepUpRequired(quarantined))
	}
}

func TestCustodyVerificationLosesToRotationAndQuarantine(t *testing.T) {
	t.Parallel()
	f := newCustodyFixture(t)
	version := f.activate(t, 0)
	candidate, err := f.c.StageImport(f.ctx, f.session, f.uid, 1, []byte("replacement-token"), f.inputExpiry)
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	f.c.config.Verify = func(_ context.Context, _ []byte, u Unit) (VerifiedLibrary, error) {
		close(entered)
		<-release
		return VerifiedLibrary{u.UID, u.MdmInfo, f.providerExpiry}, nil
	}
	done := make(chan error, 1)
	go func() { _, err := f.c.VerifyAndActivate(f.ctx, f.session, candidate); done <- err }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("verification did not start")
	}
	// This commits while the verifier is paused: no DB lock is held across it.
	if err = f.c.Quarantine(f.ctx, f.session, f.uid, 1); err != nil {
		t.Fatal(err)
	}
	close(release)
	select {
	case err = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("verification did not finish")
	}
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("stale candidate activated after quarantine: %v", err)
	}
	if err = f.c.withCurrentToken(f.ctx, f.uid, version, func([]byte) error { t.Fatal("quarantined token reached callback"); return nil }); !errors.Is(err, ErrConflict) {
		t.Fatal("quarantine did not close token use")
	}
	var runtime int
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_apps_books_custody_records WHERE kind='runtime-token'`).Scan(&runtime); err != nil || runtime != 1 {
		t.Fatal("stale final seal persisted despite failed CAS")
	}
}
func (f custodyFixture) register(t *testing.T, coordinate WebhookCoordinate) {
	t.Helper()
	err := f.c.RegisterWebhook(f.ctx, f.session, coordinate, func(ctx context.Context, token, secret []byte, u Unit, endpoint uuid.UUID) (VerifiedLibrary, error) {
		if string(token) != "constructed-token" {
			t.Fatal("wrong provider credential")
		}
		raw := []byte(`{"notificationId":"fixture-test","notificationType":"TEST_NOTIFICATION","uId":"fixture-library","notification":{}}`)
		wire := fixtureRegisteredWebhookToken(ctx, t, u, "https://fixture.invalid/hooks/"+endpoint.String(), token, secret)
		defer clear(wire)
		proof, err := f.c.VerifyWebhook(ctx, endpoint, wire, raw)
		if err != nil {
			t.Fatal(err)
		}
		if err = f.c.ApplyWebhookProof(ctx, proof); err != nil {
			t.Fatal(err)
		}
		return VerifiedLibrary{u.UID, u.MdmInfo, f.providerExpiry}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
func TestWebhookEligibilityRacesFenceRealLicenceEffects(t *testing.T) {
	t.Parallel()
	f := newCustodyFixture(t)
	f.activate(t, 0)
	f.prepare(t, Associate, "fixture-event-associate", []Assignment{{"123456", "STDQ", "fixture-serial-1"}})
	endpoint := uuid.New()
	first, err := f.c.StageWebhook(f.ctx, f.session, f.uid, endpoint, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.register(t, first)
	secret := f.secret(t, first.VersionID)
	defer clear(secret)
	body := fixture(t, "notification.json")
	oldProof, err := f.c.VerifyWebhook(f.ctx, endpoint, fixtureWebhookWire(secret), body)
	if err != nil {
		t.Fatal(err)
	}
	_, rev := f.head(t)
	second, err := f.c.StageWebhook(f.ctx, f.session, f.uid, endpoint, rev)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.c.ApplyWebhookProof(f.ctx, oldProof); !errors.Is(err, ErrOwnership) {
		t.Fatalf("rotation after open accepted stale proof: %v", err)
	}
	var effects int
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM mdm_apps_books_notifications)+(SELECT count(*) FROM mdm_apps_books_assignments)`).Scan(&effects); err != nil || effects != 0 {
		t.Fatal("stale eligibility committed dedup or licence")
	}
	fresh, err := f.c.VerifyWebhook(f.ctx, endpoint, fixtureWebhookWire(secret), body)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.c.ApplyWebhookProof(f.ctx, fresh); err != nil {
		t.Fatal(err)
	}
	l, err := f.licence(Assignment{"123456", "STDQ", "fixture-serial-1"})
	if err != nil || !l.Assigned {
		t.Fatal("valid current eligibility failed real licence effect")
	}
	// Hard total is two, including staged/sending/current/draining and expired
	// unretired rows. A third cannot discard the unresolved candidate implicitly.
	_, rev = f.head(t)
	if _, err = f.c.StageWebhook(f.ctx, f.session, f.uid, endpoint, rev); !errors.Is(err, ErrConflict) {
		t.Fatal("third eligible version admitted")
	}
	second.EligibilityRevision = rev
	if err = f.c.RetireWebhook(f.ctx, f.session, second); err != nil {
		t.Fatal(err)
	}
	// Even exact notification replay must re-prove current eligibility.
	if err = f.c.ApplyWebhookProof(f.ctx, fresh); !errors.Is(err, ErrOwnership) {
		t.Fatal("replay bypassed retired/moved eligibility")
	}
}
func TestWebhookSecretOpenIsOutsideLocksAndRecheckedAfterQuarantine(t *testing.T) {
	t.Parallel()
	f := newCustodyFixture(t)
	f.activate(t, 0)
	endpoint := uuid.New()
	coordinate, err := f.c.StageWebhook(f.ctx, f.session, f.uid, endpoint, 0)
	if err != nil {
		t.Fatal(err)
	}
	secret := f.secret(t, coordinate.VersionID)
	defer clear(secret)
	entered, release := make(chan struct{}), make(chan struct{})
	f.envelope.mu.Lock()
	f.envelope.opening = func(purpose, id string) {
		if purpose == "apps-webhook" && id == coordinate.VersionID.String() {
			close(entered)
			<-release
		}
	}
	f.envelope.mu.Unlock()
	result := make(chan *WebhookProof, 1)
	fail := make(chan error, 1)
	go func() {
		p, err := f.c.VerifyWebhook(f.ctx, endpoint, fixtureWebhookWire(secret), fixture(t, "notification.json"))
		result <- p
		fail <- err
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("secret open did not pause")
	}
	if err = f.c.Quarantine(f.ctx, f.session, f.uid, 1); err != nil {
		t.Fatal(err)
	}
	close(release)
	var proof *WebhookProof
	select {
	case proof = <-result:
	case <-time.After(10 * time.Second):
		t.Fatal("secret open held locks")
	}
	if err = <-fail; err != nil {
		t.Fatal(err)
	}
	if err = f.c.ApplyWebhookProof(f.ctx, proof); !errors.Is(err, ErrOwnership) {
		t.Fatalf("post-open quarantine lost effect fence: %v", err)
	}
}
func TestWebhookDeadlineAndUnknownRegistrationStayFailClosed(t *testing.T) {
	t.Parallel()
	f := newCustodyFixture(t)
	f.activate(t, 0)
	endpoint := uuid.New()
	coordinate, err := f.c.StageWebhook(f.ctx, f.session, f.uid, endpoint, 0)
	if err != nil {
		t.Fatal(err)
	}
	secret := f.secret(t, coordinate.VersionID)
	defer clear(secret)
	proof, err := f.c.VerifyWebhook(f.ctx, endpoint, fixtureWebhookWire(secret), fixture(t, "notification.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_apps_books_webhook_eligibility SET not_before=clock_timestamp()-interval '2 minutes',deadline=clock_timestamp()-interval '1 second' WHERE version_id=$1`, coordinate.VersionID); err != nil {
		t.Fatal(err)
	}
	if err = f.c.ApplyWebhookProof(f.ctx, proof); !errors.Is(err, ErrOwnership) {
		t.Fatal("deadline movement accepted old proof")
	}
	// A distinct unit fixture is unnecessary: retire the definitely unsent stage,
	// then demonstrate a network-unknown registration cannot be retried/retired.
	_, rev := f.head(t)
	coordinate.EligibilityRevision = rev
	if err = f.c.RetireWebhook(f.ctx, f.session, coordinate); err != nil {
		t.Fatal(err)
	}
	_, rev = f.head(t)
	coordinate, err = f.c.StageWebhook(f.ctx, f.session, f.uid, endpoint, rev)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.c.RegisterWebhook(f.ctx, f.session, coordinate, func(context.Context, []byte, []byte, Unit, uuid.UUID) (VerifiedLibrary, error) {
		return VerifiedLibrary{}, errors.New("unknown private provider diagnostic")
	}); !errors.Is(err, ErrCustody) {
		t.Fatal("unknown registration not closed")
	}
	_, rev = f.head(t)
	coordinate.EligibilityRevision = rev
	if err = f.c.RetireWebhook(f.ctx, f.session, coordinate); !errors.Is(err, ErrConflict) {
		t.Fatal("unknown sending outcome retired")
	}
	if err = f.c.RegisterWebhook(f.ctx, f.session, coordinate, func(context.Context, []byte, []byte, Unit, uuid.UUID) (VerifiedLibrary, error) {
		t.Fatal("unknown POST retried")
		return VerifiedLibrary{}, nil
	}); !errors.Is(err, ErrConflict) {
		t.Fatal("unknown registration retried")
	}
}
func TestCustodyBoundsAndDefaultOff(t *testing.T) {
	var values map[string]any
	if json.Unmarshal(limitsJSON, &values) != nil {
		t.Fatal("bad bounds")
	}
	for _, key := range []string{"custodyTokenBytes", "custodyPlaintextBytes", "webhookSecretBytes", "webhookEligibleVersions", "custodyCandidateSeconds", "webhookOverlapSeconds", "custodyLockSeconds"} {
		changed := map[string]any{}
		for k, v := range values {
			changed[k] = v
		}
		delete(changed, key)
		raw, _ := json.Marshal(changed)
		if _, err := readCustodyBounds(raw); err == nil {
			t.Fatalf("missing %s accepted", key)
		}
	}
	for _, raw := range [][]byte{append(append([]byte(nil), limitsJSON...), []byte(`{}`)...), []byte(strings.Replace(string(limitsJSON), `"custodyLockSeconds":5`, `"custodyLockSeconds":9223372036854775807`, 1)), []byte(strings.Replace(string(limitsJSON), `"webhookEligibleVersions":2`, `"webhookEligibleVersions":0`, 1))} {
		if _, err := readCustodyBounds(raw); err == nil {
			t.Fatal("malformed/overflow bounds accepted")
		}
	}
	disabled, err := NewCustody(CustodyConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = disabled.StageImport(t.Context(), auth.Session{}, uuid.New(), 0, []byte("unused"), time.Now()); !errors.Is(err, ErrCustodyDisabled) {
		t.Fatal("disabled custody touched dependencies")
	}
}

func TestWebhookProofRejectsEligibilityABAWithoutRewritingHead(t *testing.T) {
	t.Parallel()
	f := newCustodyFixture(t)
	f.activate(t, 0)
	endpoint := uuid.New()
	coordinate, err := f.c.StageWebhook(f.ctx, f.session, f.uid, endpoint, 0)
	if err != nil {
		t.Fatal(err)
	}
	secret := f.secret(t, coordinate.VersionID)
	defer clear(secret)
	body := []byte(`{"notificationId":"fixture-test","notificationType":"TEST_NOTIFICATION","uId":"fixture-library","notification":{}}`)
	proof, err := f.c.VerifyWebhook(f.ctx, endpoint, fixtureWebhookWire(secret), body)
	if err != nil {
		t.Fatal(err)
	}
	// Direct row writers must advance the per-version witness without a trigger
	// taking the earlier unit lock. Exact state restoration cannot restore proof.
	if _, err = f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_apps_books_webhook_eligibility SET state='sending' WHERE version_id=$1`, coordinate.VersionID); err != nil {
		t.Fatal(err)
	}
	if _, err = f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_apps_books_webhook_eligibility SET state='staged' WHERE version_id=$1`, coordinate.VersionID); err != nil {
		t.Fatal(err)
	}
	if err = f.c.ApplyWebhookProof(f.ctx, proof); !errors.Is(err, ErrOwnership) {
		t.Fatalf("ABA eligibility restored stale proof: %v", err)
	}
}
func awaitCustodyLock(t *testing.T, f custodyFixture, fragment string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
	defer cancel()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		if err := f.h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND pid<>pg_backend_pid() AND wait_event_type='Lock' AND query LIKE $1)`, "%"+fragment+"%").Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("operation did not reach real database lock")
		case <-ticker.C:
		}
	}
}
func TestWebhookEffectCommitWinsRotationUnderRealDatabaseLocks(t *testing.T) {
	t.Parallel()
	f := newCustodyFixture(t)
	f.activate(t, 0)
	f.prepare(t, Associate, "fixture-event-associate", []Assignment{{"123456", "STDQ", "fixture-serial-1"}})
	endpoint := uuid.New()
	coordinate, err := f.c.StageWebhook(f.ctx, f.session, f.uid, endpoint, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.register(t, coordinate)
	secret := f.secret(t, coordinate.VersionID)
	defer clear(secret)
	proof, err := f.c.VerifyWebhook(f.ctx, endpoint, fixtureWebhookWire(secret), fixture(t, "notification.json"))
	if err != nil {
		t.Fatal(err)
	}
	blocker, err := f.h.MigrationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(f.ctx) }()
	if _, err = blocker.Exec(f.ctx, `SELECT id FROM mdm_apps_books_jobs WHERE event_id='fixture-event-associate' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	applied := make(chan error, 1)
	go func() { applied <- f.c.ApplyWebhookProof(f.ctx, proof) }()
	awaitCustodyLock(t, f, "FROM mdm_apps_books_jobs")
	_, revision := f.head(t)
	rotated := make(chan error, 1)
	go func() { _, err := f.c.StageWebhook(f.ctx, f.session, f.uid, endpoint, revision); rotated <- err }()
	awaitCustodyLock(t, f, "FROM mdm_apps_books_units")
	if err = blocker.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-applied:
	case <-time.After(10 * time.Second):
		t.Fatal("effect commit hung")
	}
	if err != nil {
		t.Fatalf("effect owning eligibility lock lost: %v", err)
	}
	select {
	case err = <-rotated:
	case <-time.After(10 * time.Second):
		t.Fatal("rotation hung")
	}
	if err != nil {
		t.Fatal(err)
	}
	l, err := f.licence(Assignment{"123456", "STDQ", "fixture-serial-1"})
	if err != nil || !l.Assigned {
		t.Fatal("protected historical acceptance missing licence")
	}
	if err = f.c.ApplyWebhookProof(f.ctx, proof); !errors.Is(err, ErrOwnership) {
		t.Fatal("committed historical proof remained usable after rotation")
	}
}
func TestCustodyFinalAuthorityAfterVerifierDoesNotManufactureOwner(t *testing.T) {
	t.Parallel()
	f := newCustodyFixture(t)
	candidate, err := f.c.StageImport(f.ctx, f.session, f.uid, 0, []byte("constructed-token"), f.inputExpiry)
	if err != nil {
		t.Fatal(err)
	}
	f.c.config.Verify = func(_ context.Context, _ []byte, u Unit) (VerifiedLibrary, error) {
		if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, uuid.MustParse(f.session.ID)); err != nil {
			t.Fatal(err)
		}
		return VerifiedLibrary{u.UID, u.MdmInfo, f.providerExpiry}, nil
	}
	if _, err = f.c.VerifyAndActivate(f.ctx, f.session, candidate); !errors.Is(err, ErrCustodyForbidden) {
		t.Fatalf("revoked Owner session activated candidate: %v", err)
	}
	var active int
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_apps_books_custody_records WHERE kind='runtime-token'`).Scan(&active); err != nil || active != 0 {
		t.Fatal("revoked importer persisted runtime ciphertext")
	}
}

func TestCustodyRechecksAuthorityAfterEnvelopeOpenBeforeProvider(t *testing.T) {
	t.Parallel()
	for _, change := range []string{"quarantine", "session-revoked", "expired"} {
		t.Run(change, func(t *testing.T) {
			f := newCustodyFixture(t)
			inputExpiry := f.inputExpiry
			if change == "expired" {
				var now time.Time
				if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
					t.Fatal(err)
				}
				inputExpiry = now.Add(time.Second)
			}
			candidate, err := f.c.StageImport(f.ctx, f.session, f.uid, 0, []byte("constructed-token"), inputExpiry)
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			f.c.config.Verify = func(_ context.Context, _ []byte, u Unit) (VerifiedLibrary, error) {
				calls++
				return VerifiedLibrary{u.UID, u.MdmInfo, f.providerExpiry}, nil
			}
			f.envelope.opening = func(purpose, id string) {
				if purpose != "apps-token" || id != candidate.String() {
					return
				}
				if change == "quarantine" {
					if err := f.c.Quarantine(f.ctx, f.session, f.uid, 0); err != nil {
						t.Fatal(err)
					}
				} else if change == "expired" {
					waitCtx, cancel := context.WithTimeout(f.ctx, 3*time.Second)
					defer cancel()
					ticker := time.NewTicker(10 * time.Millisecond)
					defer ticker.Stop()
					for {
						var elapsed bool
						if err := f.h.ApplicationPool().QueryRow(waitCtx, `SELECT clock_timestamp()>=$1`, inputExpiry).Scan(&elapsed); err != nil {
							t.Fatal(err)
						}
						if elapsed {
							break
						}
						select {
						case <-waitCtx.Done():
							t.Fatal("expiry boundary not reached")
						case <-ticker.C:
						}
					}
				} else {
					if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, uuid.MustParse(f.session.ID)); err != nil {
						t.Fatal(err)
					}
				}
			}
			if _, err = f.c.VerifyAndActivate(f.ctx, f.session, candidate); err == nil {
				t.Fatal("stale candidate activated")
			}
			if calls != 0 {
				t.Fatalf("provider saw token after envelope-open %s: calls=%d", change, calls)
			}
		})
	}
}
func TestWebhookExpiredUnknownBlocksFreshVersionSubmission(t *testing.T) {
	t.Parallel()
	f := newCustodyFixture(t)
	f.activate(t, 0)
	endpoint := uuid.New()
	first, err := f.c.StageWebhook(f.ctx, f.session, f.uid, endpoint, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.c.RegisterWebhook(f.ctx, f.session, first, func(context.Context, []byte, []byte, Unit, uuid.UUID) (VerifiedLibrary, error) {
		return VerifiedLibrary{}, errors.New("unknown fixture outcome")
	}); !errors.Is(err, ErrCustody) {
		t.Fatal(err)
	}
	if _, err = f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_apps_books_webhook_eligibility SET not_before=clock_timestamp()-interval '2 minutes',deadline=clock_timestamp()-interval '1 second' WHERE version_id=$1`, first.VersionID); err != nil {
		t.Fatal(err)
	}
	_, revision := f.head(t)
	next, err := f.c.StageWebhook(f.ctx, f.session, f.uid, endpoint, revision)
	if err == nil {
		calls := 0
		err = f.c.RegisterWebhook(f.ctx, f.session, next, func(_ context.Context, _ []byte, _ []byte, u Unit, _ uuid.UUID) (VerifiedLibrary, error) {
			calls++
			return VerifiedLibrary{u.UID, u.MdmInfo, f.providerExpiry}, nil
		})
		if calls != 0 {
			t.Fatalf("new version bypassed expired unknown registration: callbacks=%d", calls)
		}
	}
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("unit-wide unresolved registration not blocked: %v", err)
	}
}
func TestWebhookTestNotificationKeepsImmutableAuthenticationReceipt(t *testing.T) {
	t.Parallel()
	f := newCustodyFixture(t)
	f.activate(t, 0)
	endpoint := uuid.New()
	coordinate, err := f.c.StageWebhook(f.ctx, f.session, f.uid, endpoint, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.register(t, coordinate)
	var count int
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_apps_books_webhook_auth_receipts WHERE unit_id=$1 AND version_id=$2 AND endpoint_id=$3 AND octet_length(body_sha256)=32`, f.uid, coordinate.VersionID, endpoint).Scan(&count); err != nil || count != 1 {
		t.Fatalf("authenticated test notification has no exact immutable receipt: count=%d error=%v", count, err)
	}
	if _, err = f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_apps_books_webhook_auth_receipts SET body_sha256=body_sha256 WHERE unit_id=$1`, f.uid); err == nil {
		t.Fatal("authentication receipt can be edited")
	}
	var effects int
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM mdm_apps_books_assignments)+(SELECT count(*) FROM mdm_apps_books_notifications)`).Scan(&effects); err != nil || effects != 0 {
		t.Fatal("test notification created licence effects")
	}
}
