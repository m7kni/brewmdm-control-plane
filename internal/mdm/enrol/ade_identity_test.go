package enrol

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/smallstep/scep"
)

type identityFixture struct {
	manager    *brewcrypto.InstanceDEKManager
	h          *testdb.Harness
	ctx        context.Context
	pool       *pgxpool.Pool
	core       *adebridge.BridgeCore
	prep       *ade.CredentialPreparation
	factory    *brewcrypto.TxCipherFactory
	store      *PostgresIdentityStore
	authority  SCEPAuthority
	clientKey  *rsa.PrivateKey
	clientCert *x509.Certificate
	challenge  string
	digest     [32]byte
	version    string
}
type identityWire func(*http.Request) (*http.Response, error)

func (f identityWire) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Only reservation storage is seeded. No VerifiedClaims, issuer permission,
// issuer or Apple-positive evidence is fabricated. Real static preparation,
// native assignment receipts, SCEP CMS/CSR, app-role SQL and core are exercised.
func newIdentityFixture(t *testing.T) *identityFixture {
	return newIdentityFixtureWithLifetime(t, time.Hour)
}

func newIdentityFixtureWithLifetime(t *testing.T, lifetime time.Duration) *identityFixture {
	t.Helper()
	return newDeviceIdentityFixture(t, lifetime, false)
}

func newDeviceIdentityFixture(t *testing.T, lifetime time.Duration, acme bool) *identityFixture {
	t.Helper()
	f := &identityFixture{}
	var cancel context.CancelFunc
	f.ctx, cancel = context.WithTimeout(t.Context(), 90*time.Second)
	t.Cleanup(cancel)
	files := fstest.MapFS{}
	directory := os.DirFS("../../../db/schema")
	names, err := fs.Glob(directory, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		raw, e := fs.ReadFile(directory, name)
		if e != nil {
			t.Fatal(e)
		}
		files[name] = &fstest.MapFile{Data: raw}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	f.h = testdb.StartWithSchema(t, source)
	cfg := f.h.ApplicationPool().Config()
	cfg.MaxConns = 1
	cfg.MinConns = 0
	cfg.ConnConfig.RuntimeParams["default_transaction_isolation"] = "repeatable read"
	f.pool, err = pgxpool.NewWithConfig(f.ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.pool.Close)
	var instance string
	if err = f.pool.QueryRow(f.ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	key := sha256.Sum256([]byte("synthetic SCEP component static wrapping"))
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: key[:]})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(f.pool), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = manager.Prepare(f.ctx); err != nil {
		t.Fatal(err)
	}
	f.manager = manager
	f.factory, err = brewcrypto.NewTxCipherFactory(instance, keys)
	if err != nil {
		t.Fatal(err)
	}
	f.prep, err = ade.NewCredentialPreparation(f.pool, f.factory, instance)
	if err != nil {
		t.Fatal(err)
	}
	custody, err := ade.NewPreparedTokenCustody(f.pool, f.prep)
	if err != nil {
		t.Fatal(err)
	}
	config := ade.ClientConfig{UserAgent: "BrewMDM SCEP component", Transport: identityWire(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme != "https" || r.URL.Host != "mdmenrollment.apple.com" {
			t.Fatal("fixture egress refused")
		}
		body := ""
		switch r.URL.Path {
		case "/session":
			body = `{"auth_session_token":"synthetic-session"}`
		case "/account":
			body = `{"server_uuid":"server","server_name":"fixture","admin_id":"fixture"}`
		case "/profile/devices":
			body = `{"profile_uuid":"profile","devices":{"SERIAL":"SUCCESS"}}`
		default:
			t.Fatalf("unexpected fixture request %s", r.URL.Path)
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	token, err := json.Marshal(map[string]string{"consumer_key": "synthetic", "consumer_secret": "synthetic", "access_token": "synthetic", "access_secret": "synthetic", "access_token_expiry": time.Now().Add(lifetime).UTC().Format(time.RFC3339Nano)})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(token)
	if err = custody.Import(f.ctx, token, "", config); err != nil {
		t.Fatal(err)
	}
	coordinates, err := custody.Coordinates(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	f.version = coordinates.Version
	client, err := ade.NewClient(config, custody)
	if err != nil {
		t.Fatal(err)
	}
	if err = client.BindCredential(f.ctx, coordinates); err != nil {
		t.Fatal(err)
	}
	syncStore, err := adesync.NewPostgresStore(f.pool)
	if err != nil {
		t.Fatal(err)
	}
	binding := adesync.Binding{ServerID: "server", CredentialVersion: f.version}
	readback := func() {
		tx, e := syncStore.BeginSync(f.ctx, binding)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Close(f.ctx)
		if e = tx.Reset(f.ctx); e != nil {
			t.Fatal(e)
		}
		profile, status := "profile", ade.ProfileStatus("assigned")
		if e = tx.Apply(f.ctx, []ade.Device{{SerialNumber: "SERIAL", ProfileUUID: &profile, ProfileStatus: &status}}, time.Now()); e != nil {
			t.Fatal(e)
		}
		if e = tx.Commit(f.ctx, adesync.Cursor{Value: "component-readback", ObservedAt: time.Now()}); e != nil {
			t.Fatal(e)
		}
	}
	readback()
	if err = syncStore.PutDefinedProfile(f.ctx, binding, "profile", adesync.Target{Platform: "macos", Major: 27}, ade.ProfileDefinition{ProfileName: "Fixture"}); err != nil {
		t.Fatal(err)
	}
	sync, err := adesync.New(client, syncStore, binding, "https://control.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = sync.Assign(f.ctx, "profile", []string{"SERIAL"}); err != nil {
		t.Fatal(err)
	}
	readback()
	verifier, err := machineinfo.NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	f.core, err = adebridge.NewBridgeCore(f.prep, verifier)
	if err != nil {
		t.Fatal(err)
	}
	f.store, err = NewADEIdentityStore(f.pool, f.core, f.prep)
	if err != nil {
		t.Fatal(err)
	}
	var issuance ProfileIssuance
	if acme {
		tx, beginErr := f.pool.Begin(f.ctx)
		if beginErr != nil {
			t.Fatal(beginErr)
		}
		defer func() { _ = tx.Rollback(f.ctx) }()
		_, err = tx.Exec(f.ctx, `WITH actor AS (
 INSERT INTO users(id,state) VALUES(gen_random_uuid(),'active') RETURNING id), assigned AS (INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM actor
 ) INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at)
 SELECT 'mdm.enrolment.identityProtocol',to_jsonb('acme'::text),1,id,gen_random_uuid(),clock_timestamp() FROM actor`)
		if err != nil {
			t.Fatal(err)
		}
		var now time.Time
		if err = tx.QueryRow(f.ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
			t.Fatal(err)
		}
		issuance, _, err = ReserveDeviceProfile(f.ctx, tx, AccessRights, now)
		if err != nil || !issuance.acme {
			t.Fatal("ACME setting did not reserve an attested identity", err)
		}
		err = tx.Commit(f.ctx)
	} else {
		issuance, err = f.store.NewProfileIssuance(f.ctx, AccessRights)
	}
	if err != nil {
		t.Fatal(err)
	}
	f.challenge = issuance.challenge
	f.digest = sha256.Sum256([]byte(f.challenge))
	seedIdentityReservation(t, f)
	f.authority = hierarchyFixture(t, 1)
	f.authority.Now = nil
	f.authority.Challenges, f.authority.Revocations, f.authority.Recorder = f.store, f.store, f.store
	f.clientKey, err = rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f.clientCert = selfSignedCertificate(t, time.Now(), f.clientKey, "SCEP component client")
	return f
}
func seedIdentityReservation(t *testing.T, f *identityFixture) {
	t.Helper()
	tx, err := f.pool.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	for _, q := range []string{
		`INSERT INTO mdm_ade_profile_provenance(challenge_sha256,server_id,credential_reference,credential_version,intended_profile_uuid,serial_number,claimed_udid,signer_policy_id,machineinfo_sha256,machineinfo_signer_sha256,machineinfo_anchor_sha256,machineinfo_metadata,rights_mask,reserved_at,pending_deadline) SELECT r.challenge_sha256,'server','postgres:mdm-ade-token',$2::uuid,'profile','SERIAL','UDID','brewmdm.ade.machineinfo.signed-claim-lineage.v1',$1,$1,$1,'{}',r.rights_mask,r.issued_at,s.expires_at FROM mdm_issued_profile_rights r JOIN mdm_scep_challenges s ON s.digest=r.challenge_sha256 WHERE r.challenge_sha256=$1`,
		`INSERT INTO mdm_ade_bridge_events(challenge_sha256,revision,kind,state,occurred_at) SELECT challenge_sha256,1,'reserved','reserved',reserved_at FROM mdm_ade_profile_provenance WHERE challenge_sha256=$1 AND credential_version=$2::uuid`,
		`INSERT INTO mdm_ade_enrolment_bridges(challenge_sha256,server_id,serial_number,claimed_udid,revision,state,updated_at) SELECT challenge_sha256,server_id,serial_number,claimed_udid,1,'reserved',reserved_at FROM mdm_ade_profile_provenance WHERE challenge_sha256=$1 AND credential_version=$2::uuid`,
		`INSERT INTO mdm_ade_bridge_admissions(challenge_sha256,revision,envelope_revision,credential_expires_at,receipt_id,baseline_receipt_id,readback_receipt_id,assignment_intent_id,assignment_receipt_id,sync_started_at,sync_completed_at,checked_at)
 SELECT $1,1,e.envelope_revision,c.expires_at,r.receipt_id,r.baseline_receipt_id,h.receipt_id,a.intent_id,ar.assignment_receipt_id,r.sync_started_at,r.sync_completed_at,clock_timestamp()
 FROM instance_dek_envelopes e JOIN mdm_instance_credentials c ON c.credential_kind='ade-token' AND c.secret_version_locator=$2
 JOIN mdm_ade_sync_state s ON s.server_id='server' JOIN mdm_ade_sync_receipts r ON r.receipt_id=s.bridge_receipt_id
 JOIN mdm_ade_bridge_readbacks h ON h.server_id=s.server_id AND h.serial_number='SERIAL'
 JOIN mdm_ade_profile_assignments a ON a.server_id=s.server_id AND a.serial_number='SERIAL'
 JOIN mdm_ade_bridge_assignment_receipts ar ON ar.intent_id=a.intent_id AND ar.serial_number=a.serial_number WHERE e.singleton`,
	} {
		if _, err = tx.Exec(f.ctx, q, f.digest[:], f.version); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
}
func (f *identityFixture) request(ctx context.Context, t *testing.T, kind scep.MessageType, signer *x509.Certificate, key *rsa.PrivateKey, challenge string) *httptest.ResponseRecorder {
	t.Helper()
	csr := certificateRequest(t, key, "managed-device", challenge)
	raw := scepRequest(t, kind, f.authority.Certificate, signer, key, csr)
	r := httptest.NewRequest(http.MethodPost, "https://mdm.example.test/mdm/v1/scep?operation=PKIOperation", bytes.NewReader(raw)).WithContext(ctx)
	out := httptest.NewRecorder()
	f.authority.ServeHTTP(out, r)
	return out
}
func (f *identityFixture) issued(t *testing.T) *x509.Certificate {
	t.Helper()
	out := f.request(f.ctx, t, scep.PKCSReq, f.clientCert, f.clientKey, f.challenge)
	if out.Code != 200 {
		t.Fatalf("native SCEP status=%d body=%s", out.Code, out.Body.String())
	}
	message, err := scep.ParsePKIMessage(out.Body.Bytes(), scep.WithCACerts(f.authority.chain()))
	if err != nil {
		t.Fatal(err)
	}
	if err = message.DecryptPKIEnvelope(f.clientCert, f.clientKey); err != nil || message.Certificate == nil {
		t.Fatalf("certificate reply missing: %v", err)
	}
	return message.Certificate
}
func TestADESCEPInitialNativeBoundary(t *testing.T) {
	t.Parallel()
	f := newIdentityFixture(t)
	certificate := f.issued(t)
	digest := sha256.Sum256(certificate.Raw)
	var exact bool
	if err := f.pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_ade_enrolment_bridges b JOIN mdm_ade_bridge_events e USING(challenge_sha256,revision) JOIN mdm_issued_profile_identities p ON p.challenge_sha256=b.challenge_sha256 JOIN mdm_scep_challenges s ON s.digest=b.challenge_sha256 WHERE b.challenge_sha256=$1 AND b.revision=2 AND e.kind='issued' AND b.initial_certificate_sha256=$2 AND p.certificate_sha256=$2 AND s.consumed_at IS NOT NULL)`, f.digest[:], digest[:]).Scan(&exact); err != nil || !exact {
		t.Fatalf("native SCEP delivered certificate without ADE issued transition: %v", err)
	}
}
