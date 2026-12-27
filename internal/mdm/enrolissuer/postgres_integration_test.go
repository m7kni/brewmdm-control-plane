package enrolissuer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/micromdm/plist"

	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// databaseFixture is the service, the relay and the identity ledger over the
// real schema, as the application role, with a synthetic operator CA.
type databaseFixture struct {
	ctx        context.Context
	h          *testdb.Harness
	pki        operatorPKI
	ca         *syntheticCA
	store      *PostgresStore
	identities *enrol.PostgresIdentityStore
	service    *Service
	relay      *Relay
	owner      auth.Session
}

func newDatabaseFixture(t *testing.T) *databaseFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	t.Cleanup(cancel)
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	f := &databaseFixture{ctx: ctx, h: testdb.StartWithSchema(t, source), pki: newOperatorPKI(t)}
	f.ca = newSyntheticCA(t, f.pki, aesCapabilities)
	f.store = newDatabaseStore(t, f.h.ApplicationPool())
	f.identities = enrol.NewPostgresIdentityStore(f.h.ApplicationPool())
	f.service, err = newService(Config{Store: f.store, Custody: fakeCustody{}, Limits: testLimits(t), OwnOrigins: []string{"https://mdm.example.test"}}, true)
	if err != nil {
		t.Fatal(err)
	}
	f.service.upstream.signerOnce.Do(func() { f.service.upstream.signerKey = testKey(t, keyRelaySigner) })
	if f.relay, err = f.service.Relay(f.identities); err != nil {
		t.Fatal(err)
	}
	f.owner = f.session(t, authz.Owner)
	t.Cleanup(func() { f.ca.check(t) })
	return f
}

// newDatabaseStore is the store over the publisher production gives it.
func newDatabaseStore(t *testing.T, pool *pgxpool.Pool) *PostgresStore {
	t.Helper()
	publisher, err := notification.NewPublisher(pool)
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewPostgresStore(pool, publisher, testLimits(t))
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func (f *databaseFixture) exec(t *testing.T, statement string, arguments ...any) {
	t.Helper()
	if _, err := f.h.MigrationPool().Exec(f.ctx, statement, arguments...); err != nil {
		t.Fatal(err)
	}
}

func (f *databaseFixture) scalar(t *testing.T, statement string, arguments ...any) int {
	t.Helper()
	var value int
	if err := f.h.MigrationPool().QueryRow(f.ctx, statement, arguments...).Scan(&value); err != nil {
		t.Fatal(err)
	}
	return value
}

// session is a signed-in person whose identity was confirmed just now.
func (f *databaseFixture) session(t *testing.T, role authz.Role) auth.Session {
	t.Helper()
	user, id := uuid.NewString(), uuid.NewString()
	token, csrf := sha256Of("token:"+id), sha256Of("csrf:"+id)
	f.exec(t, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, user, role)
	f.exec(t, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),'infinity'::timestamptz,'infinity'::timestamptz)`, id, user, token[:], csrf[:])
	testdb.SignIn(f.ctx, t, f.h.MigrationPool(), id)
	return auth.Session{ID: id, UserID: user, Scope: auth.GeneralSession}
}

// agent is a full-access agent credential the Owner issued, on one admitted use.
func (f *databaseFixture) agent(t *testing.T) (context.Context, auth.Session, uuid.UUID) {
	t.Helper()
	token, use := uuid.New(), uuid.New()
	digest := sha256.Sum256(token[:])
	f.exec(t, `INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES($1,'issuer fixture',$2,$3,clock_timestamp(),clock_timestamp()+interval '1 hour')`, token, digest[:], f.owner.UserID)
	f.exec(t, `INSERT INTO api_token_scopes(token_id,scope) VALUES($1,'agent:operations')`, token)
	f.exec(t, `INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,request_operation,occurred_at) VALUES($1,'use','api-token',$2,$3,$3,ARRAY['agent:operations'],'enrolment-issuer',clock_timestamp())`, use, f.owner.UserID, token)
	session := auth.Session{UserID: f.owner.UserID, AgentGrant: &auth.AgentGrant{TokenID: token, UseID: use, Capability: configurationCapability}}
	return auth.WithAdmittedAgent(f.ctx, session), session, token
}

func (f *databaseFixture) input() Input {
	return Input{DisplayName: "Corporate device CA", URL: f.ca.url(), CAIdentifier: "devices", Challenge: testChallenge, CACertificatesPEM: pemOf(f.pki.root, f.pki.issuing)}
}

func (f *databaseFixture) activate(t *testing.T) uuid.UUID {
	t.Helper()
	if _, err := f.service.SaveDraft(f.ctx, f.owner, f.input()); err != nil {
		t.Fatal(err)
	}
	result, view, err := f.service.Activate(f.ctx, f.owner)
	if err != nil || result != ResultOK || view.State != StateActive {
		t.Fatalf("activation = %q, %+v, %v", result, view, err)
	}
	return uuid.MustParse(view.ID)
}

// bindReservations routes profile reservations through the relay, as
// composition does. The binding is process-wide, so a test that uses it does
// not run in parallel.
func (f *databaseFixture) bindReservations(t *testing.T) {
	t.Helper()
	enrol.BindExternalReserver(f.relay)
	t.Cleanup(func() { enrol.BindExternalReserver(nil) })
}

type payloadSigner struct{}

func (payloadSigner) Sign(_ context.Context, payload []byte) ([]byte, error) {
	return bytes.Clone(payload), nil
}

// profile reserves and renders an enrolment profile the way production does,
// and answers the challenge and the subject common name its SCEP payload
// gives the device.
func (f *databaseFixture) profile(t *testing.T) (challenge, commonName string) {
	t.Helper()
	issuance, err := f.identities.NewProfileIssuance(f.ctx, enrol.AccessRights)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := enrol.Generate(f.ctx, profileConfig(t, issuance), payloadSigner{})
	if err != nil {
		t.Fatal(err)
	}
	return scepPayload(t, profile.Payload)
}

// profileConfig is what production composition gives a profile.
func profileConfig(t *testing.T, issuance enrol.ProfileIssuance) enrol.Config {
	t.Helper()
	key := testKey(t, keyBuiltIn)
	push := certify(t, &x509.Certificate{Subject: pkix.Name{ExtraNames: []pkix.AttributeTypeAndValue{{
		Type: asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}, Value: "com.apple.mgmt.fixture-topic",
	}}}}, nil, &key.PublicKey, key)
	endpoint := func(path string) *url.URL { return &url.URL{Scheme: "https", Host: "mdm.example.test", Path: path} }
	return enrol.Config{
		Variant: enrol.VariantOTAMacOS, CheckInURL: endpoint("/mdm/v1/checkin"), ServerURL: endpoint("/mdm/v1/connect"), SCEPURL: endpoint("/mdm/v1/scep"),
		PushCertificate: push, Issuance: issuance, Identifier: enrol.ProfileIdentifier,
		ProfileUUID: uuid.NewString(), MDMUUID: uuid.NewString(), SCEPUUID: uuid.NewString(),
	}
}

// scepPayload answers the challenge and the subject common name a device reads
// from the SCEP payload of an unsigned profile.
func scepPayload(t *testing.T, content []byte) (challenge, commonName string) {
	t.Helper()
	var document struct {
		PayloadContent []struct {
			PayloadType    string
			PayloadContent struct {
				Challenge string
				Subject   [][][]string
			}
		}
	}
	if err := plist.Unmarshal(content, &document); err != nil {
		t.Fatal(err)
	}
	for _, payload := range document.PayloadContent {
		if payload.PayloadType != "com.apple.security.scep" {
			continue
		}
		subject := payload.PayloadContent.Subject
		if len(subject) != 1 || len(subject[0]) != 1 || len(subject[0][0]) != 2 || subject[0][0][0] != "CN" {
			t.Fatalf("SCEP subject = %v", subject)
		}
		return payload.PayloadContent.Challenge, subject[0][0][1]
	}
	t.Fatal("the profile has no SCEP payload")
	return "", ""
}

type issuerFact struct {
	event string
	actor *uuid.UUID
	data  map[string]any
}

func (f *databaseFixture) facts(t *testing.T, issuer uuid.UUID) []issuerFact {
	t.Helper()
	rows, err := f.h.MigrationPool().Query(f.ctx, `SELECT event_type,actor_user_id,data FROM audit_events WHERE subject_id=$1 AND event_type LIKE 'mdm.enrolment%' ORDER BY occurred_at,id`, issuer)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var facts []issuerFact
	for rows.Next() {
		var fact issuerFact
		var raw []byte
		if err := rows.Scan(&fact.event, &fact.actor, &raw); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), testChallenge) || strings.Contains(string(raw), "/pki/scep") {
			t.Fatalf("%s names the challenge or the URL path", fact.event)
		}
		if err := json.Unmarshal(raw, &fact.data); err != nil {
			t.Fatal(err)
		}
		facts = append(facts, fact)
	}
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	return facts
}

func (f *databaseFixture) requireFact(t *testing.T, issuer uuid.UUID, event string, want map[string]any) {
	t.Helper()
	for _, fact := range f.facts(t, issuer) {
		if fact.event != event {
			continue
		}
		if fact.actor == nil || fact.actor.String() != f.owner.UserID {
			t.Fatalf("%s actor = %v, want the Owner", event, fact.actor)
		}
		for key, value := range want {
			if fact.data[key] != value {
				t.Fatalf("%s %s = %v, want %v", event, key, fact.data[key], value)
			}
		}
		return
	}
	t.Fatalf("no %s for issuer %s", event, issuer)
}

// The whole feature over the real database: the Owner saves, tests and
// activates an issuer, a new profile is reserved for it, the device's request
// is relayed to its CA, and the certificate is in the identity ledger under
// that issuer. Deactivation returns new profiles to the built-in CA.
func TestExternalIssuerIssuesAndRecordsThroughTheDatabase(t *testing.T) {
	f := newDatabaseFixture(t)
	f.bindReservations(t)

	challenge, commonName := f.profile(t)
	if len(challenge) != 43 || enrol.ExternalToken(commonName) {
		t.Fatal("a profile left the built-in CA before any issuer was active")
	}
	view, err := f.service.SaveDraft(f.ctx, f.owner, f.input())
	if err != nil || view.State != StateDraft {
		t.Fatalf("save = %+v, %v", view, err)
	}
	if challenge, _ = f.profile(t); len(challenge) != 43 {
		t.Fatal("a draft changed where identities come from")
	}
	if result, err := f.service.Test(f.ctx, f.owner); err != nil || result != ResultOK {
		t.Fatalf("connection test = %q, %v", result, err)
	}
	result, active, err := f.service.Activate(f.ctx, f.owner)
	if err != nil || result != ResultOK || active.ID != view.ID {
		t.Fatalf("activation = %q, %+v, %v", result, active, err)
	}
	issuer := uuid.MustParse(active.ID)

	challenge, token := f.profile(t)
	if challenge != testChallenge || !enrol.ExternalToken(token) {
		t.Fatalf("an external profile must carry the CA's challenge and the token subject, got token shape %t", enrol.ExternalToken(token))
	}
	digest := sha256Of(token)
	if f.scalar(t, `SELECT count(*) FROM mdm_scep_challenges WHERE digest=$1 AND protocol='scep-external' AND issuer_id=$2 AND consumed_at IS NULL`, digest[:], issuer) != 1 {
		t.Fatal("the token is not reserved for the active issuer")
	}

	device := newDeviceSide(t, f.relay)
	device.authority.Challenges, device.authority.Revocations, device.authority.Recorder = f.identities, f.identities, f.identities
	_, response := device.enrol(t, token)
	leaf := device.leaf(t, response)
	if leaf.CheckSignatureFrom(f.pki.issuing) != nil {
		t.Fatalf("leaf issuer = %q", leaf.Issuer)
	}
	fingerprint := sha256.Sum256(leaf.Raw)
	if f.scalar(t, `SELECT count(*) FROM mdm_scep_identities i JOIN mdm_issued_profile_identities p USING(certificate_sha256) JOIN mdm_scep_challenges c ON c.digest=p.challenge_sha256
WHERE i.certificate_sha256=$1 AND i.certificate_der=$2 AND i.issuer_id=$3 AND i.revoked_at IS NULL AND c.digest=$4 AND c.consumed_at IS NOT NULL AND c.upstream_attempted_at IS NOT NULL`, fingerprint[:], leaf.Raw, issuer, digest[:]) != 1 {
		t.Fatal("the ledger does not hold the identity under its issuer and its profile")
	}
	issued := 0
	for _, fact := range f.facts(t, issuer) {
		if fact.event == "mdm.enrolment.external-identity-issued" {
			issued++
			if fact.actor != nil || fact.data["issuerId"] != issuer.String() || len(fact.data) != 3 {
				t.Fatalf("issuance fact = %+v", fact)
			}
		}
	}
	if issued != 1 {
		t.Fatalf("issuance facts = %d, want 1", issued)
	}
	status, err := f.service.Status(f.ctx, f.owner)
	if err != nil || status.Unavailable || status.Active == nil || status.Draft != nil || status.Health.LastIssuedAt.IsZero() ||
		status.Health.LastIssuedLifetime != leaf.NotAfter.Sub(leaf.NotBefore) || status.Health.ConsecutiveFailures != 0 {
		t.Fatalf("status = %+v, %v", status, err)
	}

	// The token is spent.
	calls := f.ca.total()
	_, again := device.enrol(t, token)
	refused(t, again, http.StatusForbidden)

	// A token reserved before the issuer is deactivated dies with it, and new
	// profiles return to the built-in CA.
	_, orphan := f.profile(t)
	if retired, err := f.service.Deactivate(f.ctx, f.owner); err != nil || retired.ID != active.ID || retired.State != StateRetired {
		t.Fatalf("deactivation = %+v, %v", retired, err)
	}
	_, response = device.enrol(t, orphan)
	refused(t, response, http.StatusForbidden)
	if f.ca.total() != calls {
		t.Fatalf("refused tokens made %d calls to the CA", f.ca.total()-calls)
	}
	if challenge, _ = f.profile(t); len(challenge) != 43 {
		t.Fatal("deactivation did not return new profiles to the built-in CA")
	}
	if f.scalar(t, `SELECT count(*) FROM mdm_enrolment_issuer_unrecorded_leaves`) != 0 || f.scalar(t, `SELECT count(*) FROM mdm_scep_identities`) != 1 {
		t.Fatal("the ledger and the revocation notes disagree with one issued certificate")
	}
}

// retiringRecorder changes the issuer after the CA has answered and before the
// certificate is recorded.
type retiringRecorder struct {
	Recorder
	retire func()
}

func (recorder retiringRecorder) ConsumeAndRecordExternal(ctx context.Context, token string, issuer uuid.UUID, certificate *x509.Certificate) (bool, error) {
	recorder.retire()
	return recorder.Recorder.ConsumeAndRecordExternal(ctx, token, issuer, certificate)
}

// An Owner who switches back to the built-in CA, or replaces the issuer, while
// a device's request waits on the CA stops that request too. The device gets
// nothing, and the certificate is noted so it can be revoked at the CA.
func TestAnIssuerRetiredMidRequestDeliversNothing(t *testing.T) {
	f := newDatabaseFixture(t)
	f.bindReservations(t)
	for name, retire := range map[string]func(){
		"switched back to the built-in CA": func() {
			if _, err := f.service.Deactivate(f.ctx, f.owner); err != nil {
				t.Error(err)
			}
		},
		"replaced by another issuer": func() {
			if _, err := f.service.SaveDraft(f.ctx, f.owner, f.input()); err != nil {
				t.Error(err)
			}
			if result, _, err := f.service.Activate(f.ctx, f.owner); err != nil || result != ResultOK {
				t.Errorf("replacement = %q, %v", result, err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			issuer := f.activate(t)
			_, token := f.profile(t)
			relay, err := f.service.Relay(retiringRecorder{Recorder: f.identities, retire: retire})
			if err != nil {
				t.Fatal(err)
			}
			identities, issued := f.scalar(t, `SELECT count(*) FROM mdm_scep_identities`), f.ca.issuedCount()

			_, response := newDeviceSide(t, relay).enrol(t, token)
			if response.Code == http.StatusOK {
				t.Fatal("the device was given a certificate from a retired issuer")
			}
			refused(t, response, http.StatusForbidden)
			if f.ca.issuedCount() != issued+1 {
				t.Fatalf("the CA issued %d certificates, want 1", f.ca.issuedCount()-issued)
			}
			digest := sha256Of(token)
			if f.scalar(t, `SELECT count(*) FROM mdm_scep_challenges WHERE digest=$1 AND issuer_id=$2 AND consumed_at IS NULL`, digest[:], issuer) != 1 {
				t.Fatal("the refusal spent the token")
			}
			if f.scalar(t, `SELECT count(*) FROM mdm_scep_identities`) != identities {
				t.Fatal("the refused certificate is in the identity ledger")
			}
			var fingerprint [32]byte
			f.ca.configure(func(ca *syntheticCA) { fingerprint = sha256.Sum256(ca.issued[len(ca.issued)-1].Raw) })
			if f.scalar(t, `SELECT count(*) FROM mdm_enrolment_issuer_unrecorded_leaves WHERE certificate_sha256=$1 AND issuer_id=$2 AND cause=$3`, fingerprint[:], issuer, UnrecordedRecordFailed) != 1 {
				t.Fatal("the refused certificate is not noted for revocation")
			}
		})
	}
}

// A token works only on the path and for the issuer it was reserved for.
func TestExternalTokensAreFencedInTheLedger(t *testing.T) {
	f := newDatabaseFixture(t)
	f.bindReservations(t)
	builtIn, _ := f.profile(t)
	issuer := f.activate(t)
	_, external := f.profile(t)
	key := testKey(t, keyDevice)
	leaf := certify(t, &x509.Certificate{Subject: pkix.Name{CommonName: external}}, f.pki.issuing, &key.PublicKey, f.pki.issuingKey)

	if held, err := f.identities.CheckChallenge(f.ctx, external); err != nil || held {
		t.Fatalf("the built-in path admits an external token: %t, %v", held, err)
	}
	if accepted, err := f.identities.ConsumeAndRecord(f.ctx, external, leaf); err != nil || accepted {
		t.Fatalf("the built-in path consumed an external token: %t, %v", accepted, err)
	}
	for name, attempt := range map[string]struct {
		token  string
		issuer uuid.UUID
	}{
		"a built-in challenge": {builtIn, issuer},
		"another issuer":       {external, uuid.New()},
		"no issuer":            {external, uuid.Nil},
		"an unknown token":     {strings.Repeat("a", 32), issuer},
	} {
		accepted, err := f.identities.ConsumeAndRecordExternal(f.ctx, attempt.token, attempt.issuer, leaf)
		if accepted || err != nil && !errors.Is(err, enrol.ErrIdentityRefused) {
			t.Errorf("%s: accepted=%t, %v", name, accepted, err)
		}
	}
	if f.scalar(t, `SELECT count(*) FROM mdm_scep_challenges WHERE consumed_at IS NOT NULL`) != 0 || f.scalar(t, `SELECT count(*) FROM mdm_scep_identities`) != 0 {
		t.Fatal("a refused attempt changed the ledger")
	}
	if accepted, err := f.identities.ConsumeAndRecordExternal(f.ctx, external, issuer, leaf); err != nil || !accepted {
		t.Fatalf("the reserved issuer was refused: %t, %v", accepted, err)
	}
	if accepted, err := f.identities.ConsumeAndRecordExternal(f.ctx, external, issuer, leaf); err != nil || accepted {
		t.Fatalf("a spent token was accepted again: %t, %v", accepted, err)
	}
}

// Only a freshly confirmed Owner, or an agent credential the Owner issued,
// changes the issuer. An aged confirmation asks for step-up and changes
// nothing; reading needs none.
func TestIssuerChangesNeedOwnerAuthority(t *testing.T) {
	t.Parallel()
	f := newDatabaseFixture(t)
	issuer := f.activate(t)
	draft, err := f.service.SaveDraft(f.ctx, f.owner, f.input())
	if err != nil {
		t.Fatal(err)
	}
	draftID := uuid.MustParse(draft.ID)
	changes := map[string]func(context.Context, auth.Session) error{
		"save": func(ctx context.Context, session auth.Session) error {
			_, err := f.service.SaveDraft(ctx, session, f.input())
			return err
		},
		"activate": func(ctx context.Context, session auth.Session) error {
			_, _, err := f.service.Activate(ctx, session)
			return err
		},
		"discard": func(ctx context.Context, session auth.Session) error {
			_, err := f.service.DiscardDraft(ctx, session, draftID)
			return err
		},
		"deactivate": func(ctx context.Context, session auth.Session) error {
			_, err := f.service.Deactivate(ctx, session)
			return err
		},
	}
	state := func() string {
		var out string
		if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT string_agg(id::text||state,',' ORDER BY id) FROM mdm_enrolment_issuers`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := state()
	f.exec(t, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1`, f.owner.ID)
	viewer := f.session(t, authz.Auditor)
	for name, change := range changes {
		signalled := auth.WithStepUpSignal(f.ctx)
		if err := change(signalled, f.owner); !errors.Is(err, ErrForbidden) || !auth.StepUpRequired(signalled) {
			t.Errorf("%s on an aged confirmation = %v, step-up asked %t", name, err, auth.StepUpRequired(signalled))
		}
		if err := change(f.ctx, viewer); !errors.Is(err, ErrForbidden) {
			t.Errorf("%s by a person without the capability = %v", name, err)
		}
		if err := change(f.ctx, auth.Session{}); !errors.Is(err, ErrForbidden) {
			t.Errorf("%s with no session = %v", name, err)
		}
	}
	if state() != before {
		t.Fatal("a refused change altered the issuers")
	}
	if status, err := f.service.Status(f.ctx, f.owner); err != nil || status.Active == nil || status.Active.ID != issuer.String() {
		t.Fatalf("status on an aged confirmation = %+v, %v", status, err)
	}
	if _, err := f.service.Status(f.ctx, viewer); !errors.Is(err, ErrForbidden) {
		t.Fatalf("status without the capability = %v", err)
	}

	agentContext, agent, token := f.agent(t)
	result, activated, err := f.service.Activate(agentContext, agent)
	if err != nil || result != ResultOK || activated.ID == issuer.String() {
		t.Fatalf("agent activation = %q, %+v, %v", result, activated, err)
	}
	f.requireFact(t, uuid.MustParse(activated.ID), "mdm.enrolment-issuer.activated", map[string]any{"previousIssuerId": issuer.String()})
	f.exec(t, `UPDATE api_tokens SET revoked_at=clock_timestamp(),revoked_by_user_id=created_by_user_id WHERE id=$1`, token)
	if _, err := f.service.Deactivate(agentContext, agent); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a revoked agent credential deactivated the issuer: %v", err)
	}
}

// One draft, one active issuer, and every change is on the audit record.
func TestIssuerLifecycleIsStoredAndAudited(t *testing.T) {
	t.Parallel()
	f := newDatabaseFixture(t)
	first := f.activate(t)
	root := sha256.Sum256(f.pki.root.Raw)
	anchor := hex.EncodeToString(root[:])
	host := strings.TrimPrefix(f.ca.server.URL, "http://")
	for _, event := range []string{"mdm.enrolment-issuer.saved", "mdm.enrolment-issuer.activated"} {
		f.requireFact(t, first, event, map[string]any{"issuerId": first.String(), "urlHost": host, "trustAnchorSha256": anchor})
	}

	discarded, err := f.service.SaveDraft(f.ctx, f.owner, f.input())
	if err != nil {
		t.Fatal(err)
	}
	// Discarding a draft removes only that draft, writes its audit event, and
	// leaves the active issuer untouched; discarding nothing or a replaced draft
	// is refused without touching the active issuer or newer draft.
	if _, err := f.service.DiscardDraft(f.ctx, f.owner, uuid.New()); !errors.Is(err, ErrConflict) {
		t.Fatalf("discarding a mismatched draft = %v", err)
	}
	if _, err := f.service.DiscardDraft(f.ctx, f.owner, uuid.MustParse(discarded.ID)); err != nil {
		t.Fatalf("discarding the saved draft = %v", err)
	}
	f.requireFact(t, uuid.MustParse(discarded.ID), "mdm.enrolment-issuer.discarded", map[string]any{"issuerId": discarded.ID, "urlHost": host, "trustAnchorSha256": anchor})
	for _, fact := range f.facts(t, uuid.MustParse(discarded.ID)) {
		if fact.event == "mdm.enrolment-issuer.discarded" {
			if _, hasPrevious := fact.data["previousIssuerId"]; hasPrevious {
				t.Fatalf("discarded fact carried previousIssuerId: %+v", fact.data)
			}
		}
	}
	if _, err := f.service.DiscardDraft(f.ctx, f.owner, uuid.MustParse(discarded.ID)); !errors.Is(err, ErrConflict) {
		t.Fatalf("discarding when no draft exists = %v", err)
	}
	if status, err := f.service.Status(f.ctx, f.owner); err != nil || status.Draft != nil || status.Active == nil || status.Active.ID != first.String() {
		t.Fatalf("status after discard = %+v, %v", status, err)
	}

	discarded, err = f.service.SaveDraft(f.ctx, f.owner, f.input())
	if err != nil {
		t.Fatal(err)
	}
	// A blank challenge keeps the stored one, and a save replaces the draft.
	kept := f.input()
	kept.Challenge, kept.DisplayName = "", "Replacement device CA"
	replacement, err := f.service.SaveDraft(f.ctx, f.owner, kept)
	if err != nil || replacement.ID == discarded.ID || replacement.DisplayName != kept.DisplayName || replacement.Intermediates != 1 {
		t.Fatalf("replacement draft = %+v, %v", replacement, err)
	}
	if f.scalar(t, `SELECT count(*) FROM mdm_enrolment_issuers`) != 2 {
		t.Fatal("the replaced draft is still stored")
	}
	if _, err := f.service.DiscardDraft(f.ctx, f.owner, uuid.MustParse(discarded.ID)); !errors.Is(err, ErrConflict) {
		t.Fatalf("discarding a replaced draft = %v", err)
	}
	if _, _, err := f.store.Activate(f.ctx, f.owner, uuid.MustParse(discarded.ID)); !errors.Is(err, ErrConflict) {
		t.Fatalf("activating a replaced draft = %v", err)
	}
	stored, previous, err := f.store.Activate(f.ctx, f.owner, uuid.MustParse(replacement.ID))
	if err != nil || previous != first || stored.State != StateActive || stored.ActivatedAt.IsZero() {
		t.Fatalf("replacement = %+v after %s, %v", stored, previous, err)
	}
	if !bytes.Equal(stored.TrustAnchor, f.pki.root.Raw) || len(stored.Intermediates) != 1 || !bytes.Equal(stored.Intermediates[0], f.pki.issuing.Raw) {
		t.Fatal("the stored chain is not the uploaded one")
	}
	connection, err := f.service.open(f.ctx, stored)
	if err != nil || connection != (Connection{URL: f.ca.url(), CAIdentifier: "devices", Challenge: testChallenge}) {
		t.Fatalf("the stored connection does not open as it was saved: %v", err)
	}
	f.requireFact(t, stored.ID, "mdm.enrolment-issuer.activated", map[string]any{"previousIssuerId": first.String()})
	if retired, err := f.store.Retire(f.ctx, f.owner); err != nil || retired.ID != stored.ID {
		t.Fatalf("retire = %+v, %v", retired, err)
	}
	f.requireFact(t, stored.ID, "mdm.enrolment-issuer.retired", map[string]any{"issuerId": stored.ID.String()})
	if _, err := f.store.Retire(f.ctx, f.owner); !errors.Is(err, ErrConflict) {
		t.Fatalf("retiring nothing = %v", err)
	}
	if _, _, err := f.service.Activate(f.ctx, f.owner); !errors.Is(err, ErrConflict) {
		t.Fatalf("activating nothing = %v", err)
	}
	if f.scalar(t, `SELECT count(*) FROM mdm_enrolment_issuers WHERE state='retired'`) != 2 {
		t.Fatal("retired issuers are not kept")
	}
	// Nothing the Owner typed as a secret is stored in clear.
	if f.scalar(t, `SELECT count(*) FROM mdm_enrolment_issuers i WHERE to_jsonb(i)::text LIKE '%'||$1::text||'%' OR position($2::bytea IN i.connection_ciphertext)>0`, "/pki/scep", []byte(testChallenge)) != 0 {
		t.Fatal("an issuer row holds the URL path or the challenge in clear")
	}
}

// The relay's bookkeeping: one attempt per interval, health by closed cause,
// and a note for a certificate that must be revoked at the CA.
func TestRelayFactsAreStored(t *testing.T) {
	t.Parallel()
	f := newDatabaseFixture(t)
	issuer := f.activate(t)
	token := sha256Of(strings.Repeat("b", 32))
	f.exec(t, `INSERT INTO mdm_scep_challenges(digest,expires_at,protocol,issuer_id) VALUES($1,clock_timestamp()+interval '10 minutes','scep-external',$2)`, token[:], issuer)

	if held, live, err := f.store.TokenIssuer(f.ctx, token); err != nil || !live || held.ID != issuer {
		t.Fatalf("token issuer = %s, %t, %v", held.ID, live, err)
	}
	for index, want := range []bool{true, false} {
		if claimed, err := f.store.ClaimAttempt(f.ctx, token, time.Minute); err != nil || claimed != want {
			t.Fatalf("claim %d = %t, %v", index+1, claimed, err)
		}
	}
	f.exec(t, `UPDATE mdm_scep_challenges SET upstream_attempted_at=clock_timestamp()-interval '2 minutes' WHERE digest=$1`, token[:])
	if claimed, err := f.store.ClaimAttempt(f.ctx, token, time.Minute); err != nil || !claimed {
		t.Fatalf("claim after the interval = %t, %v", claimed, err)
	}
	f.exec(t, `UPDATE mdm_scep_challenges SET expires_at=clock_timestamp()-interval '1 second',upstream_attempted_at=NULL WHERE digest=$1`, token[:])
	if _, live, err := f.store.TokenIssuer(f.ctx, token); err != nil || live {
		t.Fatalf("an expired token is live: %t, %v", live, err)
	}
	if claimed, err := f.store.ClaimAttempt(f.ctx, token, time.Minute); err != nil || claimed {
		t.Fatalf("an expired token claimed an attempt: %t, %v", claimed, err)
	}

	causes := []string{
		CodeDNS, CodeConnect, CodeTLS, CodeTimeout, CodeHTTPStatus, CodeNotSCEP, CodeCapabilities, CodeCAUntrusted,
		CodeRejected, CodePending, CodeBadReply, CodeLeafKey, CodeLeafChain, CodeLeafValidity, CodeLeafShape,
	}
	for index, cause := range causes {
		if err := f.store.RecordFailure(f.ctx, issuer, cause); err != nil {
			t.Fatalf("%s cannot be stored: %v", cause, err)
		}
		status, err := f.service.Status(f.ctx, f.owner)
		if err != nil || status.Health.LastFailureCause != cause || status.Health.LastFailureAt.IsZero() || status.Health.ConsecutiveFailures != uint64(index+1) {
			t.Fatalf("health after %s = %+v, %v", cause, status.Health, err)
		}
		if status.Unavailable != (uint64(index+1) >= testLimits(t).FailuresBeforeUnavailable) {
			t.Fatalf("unavailable after %d failures = %t", index+1, status.Unavailable)
		}
	}
	if err := f.store.RecordFailure(f.ctx, issuer, "something the CA said"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("an open-ended cause was stored: %v", err)
	}
	if err := f.store.RecordIssued(f.ctx, issuer, 90*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	status, err := f.service.Status(f.ctx, f.owner)
	if err != nil || status.Unavailable || status.Health.ConsecutiveFailures != 0 || status.Health.LastIssuedLifetime != 90*24*time.Hour || status.Health.LastFailureCause != CodeLeafShape {
		t.Fatalf("health after an issue = %+v, %v", status, err)
	}

	leaf := UnrecordedLeaf{IssuerID: issuer, SHA256: sha256Of("leaf"), Serial: []byte{7}, NotAfter: time.Now().Add(time.Hour), Cause: UnrecordedRefused}
	if err := f.store.NoteUnrecorded(f.ctx, leaf); err != nil {
		t.Fatal(err)
	}
	leaf.Cause = UnrecordedRecordFailed
	if err := f.store.NoteUnrecorded(f.ctx, leaf); err != nil {
		t.Fatal(err)
	}
	if f.scalar(t, `SELECT count(*) FROM mdm_enrolment_issuer_unrecorded_leaves WHERE issuer_id=$1 AND cause='refused-leaf'`, issuer) != 1 {
		t.Fatal("the first note was not kept")
	}
}

// subscribe sends event to a synthetic email destination from now on.
func (f *databaseFixture) subscribe(t *testing.T, event notification.EventType) uuid.UUID {
	t.Helper()
	sink, subscription := uuid.New(), uuid.New()
	f.exec(t, `INSERT INTO notification_sinks(id,kind,email_recipient_revision_id,email_recipient_dek_generation,email_recipient_aad_version,email_recipient_nonce,email_recipient_ciphertext,email_recipient_tag,created_by_user_id,created_at)
VALUES($1,'email',$2,1,1,decode(repeat('00',12),'hex'),'\x01',decode(repeat('00',16),'hex'),$3,clock_timestamp())`, sink, uuid.New(), f.owner.UserID)
	f.exec(t, `INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at) VALUES($1,$2,$3,$4,clock_timestamp())`, subscription, sink, string(event), f.owner.UserID)
	return subscription
}

// A CA that stops issuing gives one notice, and another only after it has
// issued again. Each certificate to revoke gives one notice. A subscription
// made afterwards hears nothing about what already happened.
func TestIssuerNoticesAreRaisedOnceAndNeverReplayed(t *testing.T) {
	t.Parallel()
	f := newDatabaseFixture(t)
	issuer := f.activate(t)
	limit := count(testLimits(t).FailuresBeforeUnavailable)
	early := f.subscribe(t, notification.MDMEnrolmentIssuerUnavailable)
	leaves := f.subscribe(t, notification.MDMEnrolmentIssuerRevocationDue)
	fail := func(times int) {
		t.Helper()
		for range times {
			if err := f.store.RecordFailure(f.ctx, issuer, CodeTimeout); err != nil {
				t.Fatal(err)
			}
		}
	}
	expect := func(stage string, subscription uuid.UUID, want int) {
		t.Helper()
		if got := f.scalar(t, `SELECT count(*) FROM notification_deliveries WHERE subscription_id=$1`, subscription); got != want {
			t.Fatalf("%s: %d notices, want %d", stage, got, want)
		}
	}

	fail(limit - 1)
	expect("one failure short of an outage", early, 0)
	fail(1)
	expect("the failure that makes an outage", early, 1)
	fail(limit + 1)
	expect("the same outage", early, 1)
	if f.scalar(t, `SELECT count(*) FROM notification_deliveries d JOIN mdm_enrolment_issuer_outages o ON o.id=d.event_record_id WHERE d.subscription_id=$1 AND o.issuer_id=$2 AND o.failures=$3 AND o.cause='timeout' AND o.cleared_at IS NULL`, early, issuer, limit) != 1 {
		t.Fatal("the notice does not name the outage")
	}

	late := f.subscribe(t, notification.MDMEnrolmentIssuerUnavailable)
	fail(1)
	expect("a subscription made during the outage", late, 0)

	if err := f.store.RecordIssued(f.ctx, issuer, 90*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if f.scalar(t, `SELECT count(*) FROM mdm_enrolment_issuer_outages WHERE cleared_at IS NULL`) != 0 {
		t.Fatal("a certificate from the CA did not clear the outage")
	}
	fail(limit)
	expect("the next outage", early, 2)
	expect("the next outage, heard by the later subscription", late, 1)

	leaf := UnrecordedLeaf{IssuerID: issuer, SHA256: sha256Of("noticed leaf"), Serial: []byte{7}, NotAfter: time.Now().Add(time.Hour), Cause: UnrecordedRefused}
	for range 2 {
		if err := f.store.NoteUnrecorded(f.ctx, leaf); err != nil {
			t.Fatal(err)
		}
	}
	expect("one certificate noted twice", leaves, 1)

	// A request still in flight when the Owner switches back is not an outage.
	if err := f.store.RecordIssued(f.ctx, issuer, 90*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Deactivate(f.ctx, f.owner); err != nil {
		t.Fatal(err)
	}
	fail(limit)
	expect("failures of a retired issuer", early, 2)
}

// The Owner's list holds every live certificate from their CA that BrewMDM no
// longer accepts, with its serial number and why, and nothing else.
func TestRevocationsDueListsWhatTheOwnerMustRevoke(t *testing.T) {
	t.Parallel()
	f := newDatabaseFixture(t)
	issuer := f.activate(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	key := testKey(t, keyDevice)
	identity := func(channel string, external, revoked bool, issued, expires time.Time) *x509.Certificate {
		t.Helper()
		certificate := certify(t, &x509.Certificate{Subject: pkix.Name{CommonName: "device"}, NotBefore: issued, NotAfter: expires, KeyUsage: x509.KeyUsageDigitalSignature}, f.pki.issuing, &key.PublicKey, f.pki.issuingKey)
		digest := sha256.Sum256(certificate.Raw)
		f.exec(t, `INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,issued_at,device_channel_id,revoked_at,issuer_id)
VALUES($1,$2,$3,$4,$5,CASE WHEN $6 THEN clock_timestamp() END,CASE WHEN $7 THEN $8::uuid END)`, digest[:], certificate.Raw, expires, issued, channel, revoked, external, issuer)
		return certificate
	}
	for _, channel := range []string{"renewed", "wiped", "gone", "built-in"} {
		f.exec(t, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,authentication_generation) VALUES($1,'macos','Mac','macOS',gen_random_uuid())`, channel)
	}
	day := 24 * time.Hour
	superseded := identity("renewed", true, true, now.Add(-40*day), now.Add(50*day))
	identity("renewed", true, false, now.Add(-day), now.Add(90*day))
	revoked := identity("wiped", true, true, now.Add(-day), now.Add(40*day))
	retired := identity("gone", true, false, now.Add(-day), now.Add(30*day))
	identity("wiped", true, true, now.Add(-90*day), now.Add(-day))
	identity("built-in", false, true, now.Add(-day), now.Add(60*day))
	enrolment := uuid.New()
	f.exec(t, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex) VALUES($1,'gone','gone','device',true,1,'topic','magic','aa')`, enrolment)
	f.exec(t, `WITH receipt AS (INSERT INTO mdm_enrolment_retirement_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,target_enrolment_id,device_channel_id,retired_at,enrolment_count,identity_count,lineage_count,parked_command_count)
SELECT gen_random_uuid(),sha256(id::text::bytea),$2,sha256(id::text::bytea),id,device_channel_id,clock_timestamp(),1,1,1,0 FROM mdm_enrolments WHERE id=$1 RETURNING id,device_channel_id)
INSERT INTO mdm_retired_device_channels(device_channel_id,retirement_id,retired_at) SELECT device_channel_id,id,clock_timestamp() FROM receipt`, enrolment, f.owner.UserID)
	for name, expires := range map[string]time.Time{"live leaf": now.Add(20 * day), "expired leaf": now.Add(-day)} {
		if err := f.store.NoteUnrecorded(f.ctx, UnrecordedLeaf{IssuerID: issuer, SHA256: sha256Of(name), Serial: []byte{0x0a, 0xff}, NotAfter: expires, Cause: UnrecordedRecordFailed}); err != nil {
			t.Fatal(err)
		}
	}

	page, err := f.service.RevocationsDue(f.ctx, f.owner, "")
	if err != nil || page.Next != "" {
		t.Fatalf("page = %+v, %v", page, err)
	}
	want := []RevocationDue{
		{SHA256: sha256.Sum256(superseded.Raw), Serial: superseded.SerialNumber.Bytes(), Reason: RevocationSuperseded},
		{SHA256: sha256.Sum256(revoked.Raw), Serial: revoked.SerialNumber.Bytes(), Reason: RevocationRevoked},
		{SHA256: sha256.Sum256(retired.Raw), Serial: retired.SerialNumber.Bytes(), Reason: RevocationRetired},
		{SHA256: sha256Of("live leaf"), Serial: []byte{0x0a, 0xff}, Reason: UnrecordedRecordFailed},
	}
	if len(page.Items) != len(want) {
		t.Fatalf("%d certificates to revoke, want %d: %+v", len(page.Items), len(want), page.Items)
	}
	for index, due := range page.Items {
		if due.SHA256 != want[index].SHA256 || !bytes.Equal(due.Serial, want[index].Serial) || due.Reason != want[index].Reason ||
			due.IssuerID != issuer || due.IssuerName != "Corporate device CA" || !due.ExpiresAt.After(now) {
			t.Fatalf("certificate %d = %+v, want %+v", index, due, want[index])
		}
	}

	// Page by page answers the same list, and the last page says so.
	f.service.limits.RevocationsPage = 3
	first, err := f.service.RevocationsDue(f.ctx, f.owner, "")
	if err != nil || len(first.Items) != 3 || first.Next == "" {
		t.Fatalf("first page = %+v, %v", first, err)
	}
	second, err := f.service.RevocationsDue(f.ctx, f.owner, first.Next)
	if err != nil || len(second.Items) != 1 || second.Items[0].SHA256 != want[3].SHA256 || second.Next != "" {
		t.Fatalf("second page = %+v, %v", second, err)
	}
	if _, err := f.service.RevocationsDue(f.ctx, f.session(t, authz.Auditor), ""); !errors.Is(err, ErrForbidden) {
		t.Fatalf("an auditor read the list: %v", err)
	}
}

// failingRecorder cannot record a certificate, as when the database is away.
type failingRecorder struct{ Recorder }

func (failingRecorder) ConsumeAndRecordExternal(context.Context, string, uuid.UUID, *x509.Certificate) (bool, error) {
	return false, errors.New("synthetic recording failure")
}

// A device whose certificate could not be recorded asks again, and the CA may
// answer with the same certificate. Once that is recorded the device uses it,
// so the Owner must not be told to revoke it.
func TestARecordedCertificateIsNotDueForRevocation(t *testing.T) {
	f := newDatabaseFixture(t)
	f.bindReservations(t)
	issuer := f.activate(t)
	notices := f.subscribe(t, notification.MDMEnrolmentIssuerRevocationDue)
	failing, err := f.service.Relay(failingRecorder{f.identities})
	if err != nil {
		t.Fatal(err)
	}
	key := testKey(t, keyDevice)
	certificate := func() (string, enrol.ExternalIssued) {
		t.Helper()
		_, token := f.profile(t)
		return token, enrol.ExternalIssued{IssuerID: issuer, Certificate: certify(t, &x509.Certificate{Subject: pkix.Name{CommonName: token}, KeyUsage: x509.KeyUsageDigitalSignature}, f.pki.issuing, &key.PublicKey, f.pki.issuingKey)}
	}
	due := func() []RevocationDue {
		t.Helper()
		page, err := f.service.RevocationsDue(f.ctx, f.owner, "")
		if err != nil {
			t.Fatal(err)
		}
		return page.Items
	}

	token, issued := certificate()
	if accepted, err := failing.Record(f.ctx, token, issued); accepted || err == nil {
		t.Fatalf("the synthetic failure recorded the certificate: %t, %v", accepted, err)
	}
	if items := due(); len(items) != 1 || items[0].Reason != UnrecordedRecordFailed {
		t.Fatalf("after the failure = %+v, want the certificate as %s", items, UnrecordedRecordFailed)
	}
	if accepted, err := f.relay.Record(f.ctx, token, issued); err != nil || !accepted {
		t.Fatalf("the retry was refused: %t, %v", accepted, err)
	}
	if items := due(); len(items) != 0 {
		t.Fatalf("the Owner is told to revoke a certificate in use: %+v", items)
	}

	// A repeat of a request that already succeeded finds the token spent. The
	// certificate is still the device's.
	token, issued = certificate()
	for _, want := range []bool{true, false} {
		if accepted, _ := f.relay.Record(f.ctx, token, issued); accepted != want {
			t.Fatalf("recorded = %t, want %t", accepted, want)
		}
	}
	if items := due(); len(items) != 0 {
		t.Fatalf("a repeated request made a certificate in use due for revocation: %+v", items)
	}
	if got := f.scalar(t, `SELECT count(*) FROM notification_deliveries WHERE subscription_id=$1`, notices); got != 1 {
		t.Fatalf("%d notices, want only the one for the failure", got)
	}

	// Once BrewMDM stops accepting it, a noted certificate is due once, for
	// the reason the ledger gives.
	f.exec(t, `UPDATE mdm_scep_identities SET revoked_at=clock_timestamp() WHERE certificate_sha256 IN (SELECT certificate_sha256 FROM mdm_enrolment_issuer_unrecorded_leaves)`)
	if items := due(); len(items) != 1 || items[0].Reason != RevocationRevoked {
		t.Fatalf("after revocation = %+v, want the certificate once as %s", items, RevocationRevoked)
	}
}

// singleConnection puts the service, the ledger and the real instance key on a
// pool with one connection, so work that borrows a second one cannot finish.
func (f *databaseFixture) singleConnection(t *testing.T) {
	t.Helper()
	config := f.h.ApplicationPool().Config().Copy()
	config.MaxConns, config.MinConns = 1, 0
	pool, err := pgxpool.NewWithConfig(f.ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	var instance string
	if err := pool.QueryRow(f.ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x41}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	custody, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(pool), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := custody.Prepare(f.ctx); err != nil {
		t.Fatal(err)
	}
	f.store = newDatabaseStore(t, pool)
	f.identities = enrol.NewPostgresIdentityStore(pool)
	f.service, err = newService(Config{Store: f.store, Custody: custody, Limits: testLimits(t), OwnOrigins: []string{"https://mdm.example.test"}}, true)
	if err != nil {
		t.Fatal(err)
	}
	f.service.upstream.signerOnce.Do(func() { f.service.upstream.signerKey = testKey(t, keyRelaySigner) })
	if f.relay, err = f.service.Relay(f.identities); err != nil {
		t.Fatal(err)
	}
}

// A profile reservation holds a transaction while it opens the active issuer's
// connection, so the instance key must be read on that transaction.
func TestProfileReservationNeedsOneDatabaseConnection(t *testing.T) {
	f := newDatabaseFixture(t)
	f.singleConnection(t)
	f.bindReservations(t)
	f.activate(t)
	bounded, cancel := context.WithTimeout(f.ctx, 30*time.Second)
	defer cancel()
	f.ctx = bounded
	if challenge, token := f.profile(t); challenge != testChallenge || !enrol.ExternalToken(token) {
		t.Fatal("the profile was not reserved for the external issuer")
	}
}
