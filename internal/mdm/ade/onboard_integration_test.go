package ade

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type onboardFixture struct {
	service       *OnboardingService
	h             *testdb.Harness
	owner         auth.Session
	manager       *brewcrypto.InstanceDEKManager
	calls         int
	verifications int
	account       AccountIdentity
	beforeGuard   func(int)
}

var (
	adeOnboardSchemaOnce   sync.Once
	adeOnboardSchemaSource appschema.Source
	adeOnboardSchemaErr    error
)

func newOnboardFixture(t *testing.T) *onboardFixture {
	t.Helper()
	adeOnboardSchemaOnce.Do(func() {
		files := fstest.MapFS{}
		fragments, err := filepath.Glob("../../../db/schema/*.sql")
		if err != nil {
			adeOnboardSchemaErr = err
			return
		}
		for _, name := range fragments {
			raw, e := os.ReadFile(name) // #nosec G304 -- names come exclusively from the fixed canonical schema fixture glob.
			if e != nil {
				adeOnboardSchemaErr = e
				return
			}
			files[filepath.Base(name)] = &fstest.MapFile{Data: raw}
		}
		adeOnboardSchemaSource, adeOnboardSchemaErr = appschema.Build(files)
	})
	if adeOnboardSchemaErr != nil {
		t.Fatal(adeOnboardSchemaErr)
	}
	h := testdb.StartWithSchema(t, adeOnboardSchemaSource)
	f := newOnboardFixtureWithHarness(t, h)
	f.owner = newOnboardFixtureOwner(t, h)
	return f
}

func newOnboardFixtureOwner(t *testing.T, h *testdb.Harness) auth.Session {
	t.Helper()
	user, sid := uuid.NewString(), uuid.NewString()
	tokenDigest := sha256.Sum256([]byte(sid + "token"))
	csrfDigest := sha256.Sum256([]byte(sid + "csrf"))
	if _, err := h.ApplicationPool().Exec(t.Context(), `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, user); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(t.Context(), `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, sid, user, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(t.Context(), t, h.ApplicationPool(), sid)
	return auth.Session{ID: sid, UserID: user, Scope: authz.GeneralSession}
}

func newOnboardFixtureWithHarness(t *testing.T, h *testdb.Harness) *onboardFixture {
	t.Helper()
	wrapping := sha256.Sum256([]byte("onboarding synthetic wrapping material"))
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: wrapping[:]})
	if err != nil {
		t.Fatal(err)
	}
	var instance string
	if h.ApplicationPool().QueryRow(t.Context(), `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance) != nil {
		t.Fatal("instance identity unavailable")
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(h.ApplicationPool()), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = manager.Prepare(t.Context()); err != nil {
		t.Fatal(err)
	}
	f := &onboardFixture{h: h, manager: manager, account: AccountIdentity{ServerUUID: "opaque-server", ServerName: "synthetic server", AccountHint: "synthetic account", OrgID: "synthetic-org"}}
	// Every lifecycle fixture uses the actual ephemeral client and fixed-origin
	// transport, not a conceptual session/account callback. No live egress is possible.
	verifier := func(ctx context.Context, raw []byte, c CredentialCoordinates, guard func(context.Context) error) (AccountIdentity, error) {
		f.verifications++
		exchange := 0
		actual := NewOnboardingAccountVerifier(ClientConfig{UserAgent: "BrewMDM local lifecycle fixture", Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
			if r.URL.Scheme != "https" || r.URL.Host != "mdmenrollment.apple.com" || r.Method != http.MethodGet || r.URL.RawQuery != "" {
				return nil, errors.New("provider fixture origin refused")
			}
			f.calls++
			if r.URL.Path == "/session" && r.Header.Get("Authorization") != "" {
				return response(200, `{"auth_session_token":"CONSTRUCTED-SESSION"}`, ""), nil
			}
			if r.URL.Path != "/account" || r.Header.Get("X-ADM-Auth-Session") != "CONSTRUCTED-SESSION" {
				return nil, errors.New("unexpected lifecycle exchange")
			}
			fields := map[string]string{"server_uuid": f.account.ServerUUID, "server_name": f.account.ServerName, "admin_id": f.account.AccountHint}
			if f.account.OrgID != "" {
				fields["org_id"] = f.account.OrgID
			}
			body, err := json.Marshal(fields)
			if err != nil {
				return nil, err
			}
			return response(200, string(body), ""), nil
		})}, func(config ClientConfig, supplied func(context.Context) error) ClientConfig {
			config.BeforeExchange = func(ctx context.Context) error {
				if f.beforeGuard != nil {
					f.beforeGuard(exchange)
				}
				exchange++
				return supplied(ctx)
			}
			return config
		})
		return actual(ctx, raw, c, guard)
	}
	factory, err := brewcrypto.NewTxCipherFactory(instance, keys)
	if err != nil {
		t.Fatal(err)
	}
	preparation, err := NewCredentialPreparation(h.ApplicationPool(), factory, instance)
	if err != nil {
		t.Fatal(err)
	}
	f.service, err = NewOnboardingService(OnboardingConfig{true, h.ApplicationPool(), preparation, verifier})
	if err != nil {
		t.Fatal(err)
	}
	return f
}
func publicCert(t *testing.T, result OnboardingStartResult) *x509.Certificate {
	t.Helper()
	block, rest := pem.Decode([]byte(result.CertificatePEM))
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		t.Fatal("public certificate shape invalid")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}
func startInitial(t *testing.T, f *onboardFixture) OnboardingStartResult {
	t.Helper()
	r, err := f.service.Start(t.Context(), f.owner, OnboardingStartRequest{Mode: "initial"}, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	return r
}
func validatedCandidate(t *testing.T, f *onboardFixture, start OnboardingStartResult, expiry time.Time) (OnboardingPreview, []byte) {
	t.Helper()
	token := constructedADEToken(t, expiry)
	defer clear(token)
	upload := constructedOnboardingCMS(t, publicCert(t, start), token, cmsFixtureOptions{})
	preview, err := f.service.Validate(t.Context(), f.owner, start.SessionID, upload, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	return preview, upload
}
func activatePreview(t *testing.T, f *onboardFixture, start OnboardingStartResult, p OnboardingPreview, idem string) {
	t.Helper()
	if err := f.service.Activate(t.Context(), f.owner, start.SessionID, OnboardingActivateRequest{p.CandidateID, p.ServerUUID, p.AccountHintChanged}, idem); err != nil {
		t.Fatal(err)
	}
}
func custodyCount(t *testing.T, f *onboardFixture) int {
	t.Helper()
	var n int
	if f.h.ApplicationPool().QueryRow(t.Context(), `SELECT (SELECT count(*) FROM mdm_ade_onboarding_key_custody)+(SELECT count(*) FROM mdm_ade_onboarding_records)+(SELECT count(*) FROM mdm_ade_onboarding_candidates)+(SELECT count(*) FROM mdm_ade_token_custody)`).Scan(&n) != nil {
		t.Fatal("count unavailable")
	}
	return n
}

func TestADEOnboardingRestartAndHeadRewind(t *testing.T) {
	f := newOnboardFixture(t)
	start := startInitial(t, f)
	before := custodyCount(t, f)
	restarted, err := NewOnboardingService(f.service.config)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := restarted.Recover(t.Context(), f.owner)
	if err != nil || recovered.SessionID != start.SessionID || recovered.CertificatePEM != start.CertificatePEM || custodyCount(t, f) != before {
		t.Fatal("restart replaced key/session or changed custody")
	}
	if _, err = f.service.Start(t.Context(), f.owner, OnboardingStartRequest{Mode: "initial"}, uuid.NewString()); !errors.Is(err, ErrOnboardingPending) {
		t.Fatal("concurrent pending start admitted")
	}
	if err = f.service.custody.ImportFile(t.Context(), "/does-not-exist", ImportOptions{}, ClientConfig{}); !errors.Is(err, ErrOnboardingPending) {
		t.Fatal("host import bypassed pending intent")
	}
	candidate, upload := validatedCandidate(t, f, start, time.Now().UTC().Add(time.Hour))
	defer clear(upload)
	if err = f.service.Abandon(t.Context(), f.owner, start.SessionID, OnboardingAbandonRequest{nil, true}, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	retained := custodyCount(t, f)
	calls := f.calls
	if _, err = f.h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_ade_onboarding_head SET terminal_id=NULL WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	for name, action := range map[string]func() error{
		"recover": func() error { _, e := f.service.Recover(t.Context(), f.owner); return e },
		"validate": func() error {
			_, e := f.service.Validate(t.Context(), f.owner, start.SessionID, upload, uuid.NewString())
			return e
		},
		"activate": func() error {
			return f.service.Activate(t.Context(), f.owner, start.SessionID, OnboardingActivateRequest{candidate.CandidateID, candidate.ServerUUID, false}, uuid.NewString())
		},
		"start": func() error {
			_, e := f.service.Start(t.Context(), f.owner, OnboardingStartRequest{Mode: "initial"}, uuid.NewString())
			return e
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := action(); !errors.Is(err, ErrCustodyUnavailable) {
				t.Fatalf("retained-outcome head rewind not refused: %v", err)
			}
		})
	}
	if f.calls != calls || custodyCount(t, f) != retained {
		t.Fatal("head rewind reached provider or mutated custody")
	}
	for _, table := range []string{"mdm_ade_onboarding_key_custody", "mdm_ade_onboarding_records", "mdm_ade_onboarding_candidates"} {
		if _, err = f.h.ApplicationPool().Exec(t.Context(), `DELETE FROM `+table); err == nil {
			t.Fatal("runtime delete admitted")
		}
	}
}

func TestADEOnboardingActivationAndExactExpiry(t *testing.T) {
	f := newOnboardFixture(t)
	start := startInitial(t, f)
	expiry := time.Now().UTC().Add(time.Hour).Truncate(time.Second).Add(123456789 * time.Nanosecond)
	preview, upload := validatedCandidate(t, f, start, expiry)
	defer clear(upload)
	status, err := f.service.Status(t.Context(), f.owner)
	if err != nil || status.State != "pending" || status.Candidate == nil || status.Candidate.CandidateID != preview.CandidateID {
		t.Fatal("authenticated pending candidate missing")
	}
	idem := uuid.NewString()
	activatePreview(t, f, start, preview, idem)
	coords, err := f.service.custody.Coordinates(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	token, err := f.service.custody.Load(t.Context(), coords)
	if err != nil {
		t.Fatal(err)
	}
	if !token.expiresAt.Equal(expiry) {
		t.Fatal("exact encrypted expiry lost")
	}
	token.Clear()
	var projection time.Time
	if f.h.ApplicationPool().QueryRow(t.Context(), `SELECT expires_at FROM mdm_instance_credentials WHERE credential_kind='ade-token'`).Scan(&projection) != nil || !projection.Equal(expiry.Truncate(time.Microsecond)) {
		t.Fatal("incorrect SQL expiry projection")
	}
	calls, count := f.calls, custodyCount(t, f)
	activatePreview(t, f, start, preview, idem)
	if f.calls != calls || custodyCount(t, f) != count {
		t.Fatal("completion replay dispatched or appended records")
	}
	if _, err = f.h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_instance_credentials SET expires_at=expires_at+interval '1 microsecond' WHERE credential_kind='ade-token'`); err != nil {
		t.Fatal(err)
	}
	token, err = f.service.custody.Load(t.Context(), coords)
	token.Clear()
	if !errors.Is(err, ErrCustodyUnavailable) {
		t.Fatal("one-microsecond SQL tamper admitted")
	}
}

func TestADEOnboardingRevocationAndAuditRollback(t *testing.T) {
	f := newOnboardFixture(t)
	start := startInitial(t, f)
	token := constructedADEToken(t, time.Now().UTC().Add(time.Hour))
	defer clear(token)
	upload := constructedOnboardingCMS(t, publicCert(t, start), token, cmsFixtureOptions{})
	defer clear(upload)
	f.beforeGuard = func(exchange int) {
		if exchange == 1 {
			if _, err := f.h.ApplicationPool().Exec(t.Context(), `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, f.owner.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	_, err := f.service.Validate(t.Context(), f.owner, start.SessionID, upload, uuid.NewString())
	if !errors.Is(err, ErrOnboardingForbidden) || f.calls != 1 {
		t.Fatal("revocation between exchanges did not stop dispatch")
	}
	if _, err = f.h.ApplicationPool().Exec(t.Context(), `UPDATE sessions SET revoked_at=NULL WHERE id=$1`, f.owner.ID); err != nil {
		t.Fatal(err)
	}
	f.beforeGuard = nil
	preview, err := f.service.Validate(t.Context(), f.owner, start.SessionID, upload, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	count := custodyCount(t, f)
	if _, err = f.h.MigrationPool().Exec(t.Context(), `CREATE FUNCTION test_ade_audit_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type='mdm.ade.onboarding.completed' THEN RAISE EXCEPTION 'constructed audit fault'; END IF; RETURN NEW; END $$; CREATE TRIGGER test_ade_audit_fail BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION test_ade_audit_fail()`); err != nil {
		t.Fatal(err)
	}
	err = f.service.Activate(t.Context(), f.owner, start.SessionID, OnboardingActivateRequest{preview.CandidateID, preview.ServerUUID, false}, uuid.NewString())
	if !errors.Is(err, ErrCustodyUnavailable) || custodyCount(t, f) != count {
		t.Fatal("audit fault partially activated custody")
	}
	var active bool
	if f.h.ApplicationPool().QueryRow(t.Context(), `SELECT EXISTS(SELECT 1 FROM mdm_instance_credentials WHERE credential_kind='ade-token')`).Scan(&active) != nil || active {
		t.Fatal("audit rollback installed active credential")
	}
}

func TestADEOnboardingLostKeyRotation(t *testing.T) {
	f := newOnboardFixture(t)
	start := startInitial(t, f)
	preview, upload := validatedCandidate(t, f, start, time.Now().UTC().Add(time.Hour))
	defer clear(upload)
	activatePreview(t, f, start, preview, uuid.NewString())
	coords, err := f.service.custody.Coordinates(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	assertRetained := makePriorOnboardingKeyUnusable(t, f, start.SessionID, preview.CandidateID, coords.Version)
	token, err := f.service.custody.Load(t.Context(), coords)
	token.Clear()
	if !errors.Is(err, ErrCustodyUnavailable) {
		t.Fatal("normal reader admitted lost key")
	}
	for _, mode := range []string{"renew", "adopt-instance-key"} {
		if _, err = f.service.Start(t.Context(), f.owner, OnboardingStartRequest{Mode: mode}, uuid.NewString()); !errors.Is(err, ErrCustodyUnavailable) {
			t.Fatal("ordinary mode bypassed lost-key custody")
		}
	}
	rotation := startUnusableKeyRotation(t, f)
	if rotation.CertificatePEM == start.CertificatePEM {
		t.Fatal("rotation substituted old key")
	}
	calls := f.calls
	if _, err = f.service.Validate(t.Context(), f.owner, rotation.SessionID, upload, uuid.NewString()); !errors.Is(err, ErrOnboardingUploadInvalid) || f.calls != calls {
		t.Fatal("rotation trial-decrypted historical key or dispatched wrong-key upload")
	}
	replacement, newUpload := validatedCandidate(t, f, rotation, time.Now().UTC().Add(2*time.Hour))
	defer clear(newUpload)
	activatePreview(t, f, rotation, replacement, uuid.NewString())
	next, err := f.service.custody.Coordinates(t.Context())
	if err != nil || next == coords {
		t.Fatal("rotation did not replace immutable token")
	}
	token, err = f.service.custody.Load(t.Context(), next)
	if err != nil {
		t.Fatal("replacement normal reader recursively demanded lost historical key")
	}
	token.Clear()
	var predecessors int
	if f.h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM mdm_ade_token_custody`).Scan(&predecessors) != nil || predecessors != 2 {
		t.Fatal("old token/provenance deleted during rotation")
	}
	assertRetained()
}

func TestADEOnboardingDefaultOffBeforeDependencies(t *testing.T) {
	s, err := NewOnboardingService(OnboardingConfig{})
	if err != nil {
		t.Fatal(err)
	}
	owner := auth.Session{}
	checks := []func() error{
		func() error { _, e := s.Start(t.Context(), owner, OnboardingStartRequest{}, ""); return e }, func() error { _, e := s.Recover(t.Context(), owner); return e }, func() error { _, e := s.Status(t.Context(), owner); return e }, func() error { _, e := s.Validate(t.Context(), owner, "", nil, ""); return e }, func() error { return s.Activate(t.Context(), owner, "", OnboardingActivateRequest{}, "") }, func() error { return s.Abandon(t.Context(), owner, "", OnboardingAbandonRequest{}, "") },
	}
	for _, check := range checks {
		if err = check(); !errors.Is(err, ErrOnboardingDisabled) {
			t.Fatal("default-off touched dependencies")
		}
	}
}

func TestADEOnboardingDecoderRejectsMalformedProvenance(t *testing.T) {
	expiry := time.Now().UTC().Add(time.Hour)
	token := constructedADEToken(t, expiry)
	defer clear(token)
	base := tokenBinding{1, token, "opaque", "name", "hint", expiry}
	provenance := &onboardingProvenance{1, uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString(), digest([]byte("cert"))}
	valid, err := json.Marshal(onboardingTokenBinding{base, provenance})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(valid)
	b, err := decodeOnboardingTokenBinding(valid, CredentialCoordinates{TokenCustodyReference, uuid.NewString()})
	clear(b.Token)
	if err != nil {
		t.Fatal(err)
	}
	duplicate := bytes.Replace(valid, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1)
	for _, raw := range [][]byte{duplicate, append(append([]byte(nil), valid...), []byte(`{}`)...), bytes.Replace(valid, []byte(`"onboarding":{`), []byte(`"unsupported":{`), 1)} {
		b, err = decodeOnboardingTokenBinding(raw, CredentialCoordinates{TokenCustodyReference, uuid.NewString()})
		clear(b.Token)
		if !errors.Is(err, ErrCustodyUnavailable) {
			t.Fatal("malformed/unknown provenance accepted")
		}
	}
}

func TestADEOnboardingMissingNonKeyHistoryCannotRotate(t *testing.T) {
	f := newOnboardFixture(t)
	start := startInitial(t, f)
	preview, upload := validatedCandidate(t, f, start, time.Now().UTC().Add(time.Hour))
	defer clear(upload)
	activatePreview(t, f, start, preview, uuid.NewString())
	if _, err := f.h.MigrationPool().Exec(t.Context(), `UPDATE mdm_ade_onboarding_candidates SET ciphertext=decode('01','hex') WHERE candidate_id=$1`, preview.CandidateID); err != nil {
		t.Fatal(err)
	}
	reason, ack := "key-missing", true
	calls, count := f.calls, custodyCount(t, f)
	if _, err := f.service.Start(t.Context(), f.owner, OnboardingStartRequest{"rotate-key", &reason, &ack}, uuid.NewString()); !errors.Is(err, ErrCustodyUnavailable) {
		t.Fatal("rotation bypassed non-key provenance")
	}
	if f.calls != calls || custodyCount(t, f) != count {
		t.Fatal("corrupt provenance reached provider or mutation")
	}
}
