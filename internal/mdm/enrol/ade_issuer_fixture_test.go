//go:build brewmdm_ade_fixture

// Synthetic MachineInfo comes from tools/adefixture, verified through machineinfo.NewFixtureVerifier.
// Run with -tags=http2legacy,brewmdm_ade_fixture; the gate compiles this file but does not run its tests.
package enrol

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/tools/adefixture"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
)

type issuerFixture struct {
	h       *testdb.Harness
	ctx     context.Context
	pool    *pgxpool.Pool
	prep    *ade.CredentialPreparation
	core    *adebridge.BridgeCore
	v       *machineinfo.Verifier
	factory *brewcrypto.TxCipherFactory
	issuer  *ADEIssuer
	config  Config
	signer  *issuerTestSigner
	push    *PreparedADEPushInputs
	manager *brewcrypto.InstanceDEKManager
	// queries lets a test act at an exact query boundary inside the issuer.
	queries issuerQueryHook
	store   *adesync.PostgresStore
	binding adesync.Binding
	sync    *adesync.Service
}

// One synthetic set per test binary: its root and documents are valid for a
// day either side of generation. A test that waits for expiry signs its own
// short-lived leaf under the same root with Set.Short.
var issuerSet = sync.OnceValues(func() (*adefixture.Set, error) {
	raw, err := os.ReadFile(filepath.Join("..", "machineinfo", "machineinfo-limits.v1.json"))
	if err != nil {
		return nil, err
	}
	var limits struct {
		PlistBytes int `json:"plistBytes"`
	}
	if err = json.Unmarshal(raw, &limits); err != nil {
		return nil, err
	}
	return adefixture.Generate(time.Now(), limits.PlistBytes)
})

func issuerFixtureSet(t *testing.T) *adefixture.Set {
	t.Helper()
	set, err := issuerSet()
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func issuerPublic(t *testing.T, name string) []byte {
	t.Helper()
	b, ok := issuerFixtureSet(t).File(name)
	if !ok {
		t.Fatalf("synthetic fixture %s is not generated", name)
	}
	return b
}

// issuerVerifier is a verifier that trusts only the synthetic root. Each call
// is a distinct owner, as two production verifiers would be.
func issuerVerifier(t *testing.T) *machineinfo.Verifier {
	t.Helper()
	v, err := machineinfo.NewFixtureVerifier(issuerFixtureSet(t).RootPEM)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
func newIssuerFixture(t *testing.T) *issuerFixture {
	t.Helper()
	return newIssuerFixtureWithMachineInfo(t, issuerVerifier(t), issuerPublic(t, "valid.cms"))
}

func newIssuerFixtureWithMachineInfo(t *testing.T, verifier *machineinfo.Verifier, raw []byte) *issuerFixture {
	t.Helper()
	t.Log("publicRootVariant=synthetic-fixture; no issuer reservation is seeded")
	f := &issuerFixture{v: verifier}
	var cancel context.CancelFunc
	f.ctx, cancel = context.WithTimeout(t.Context(), 120*time.Second)
	t.Cleanup(cancel)
	// Verify before database setup, just as the future HTTP owner must. The
	// normal-pin RED must not spend short fixture validity booting PostgreSQL.
	f.verified(t, raw)
	files := fstest.MapFS{}
	dir := os.DirFS("../../../db/schema")
	names, err := fs.Glob(dir, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		b, e := fs.ReadFile(dir, name)
		if e != nil {
			t.Fatal(e)
		}
		files[name] = &fstest.MapFile{Data: b}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	f.h = testdb.StartWithSchema(t, source)
	cfg := f.h.ApplicationPool().Config()
	cfg.MaxConns = 1
	cfg.MinConns = 0
	cfg.ConnConfig.Tracer = &f.queries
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
	key := sha256.Sum256([]byte("synthetic issuer static wrapping"))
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
	clientConfig := ade.ClientConfig{UserAgent: "BrewMDM issuer component", Transport: identityWire(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "mdmenrollment.apple.com" || r.URL.Scheme != "https" {
			t.Fatal("fixture egress refused")
		}
		body := ""
		switch r.URL.Path {
		case "/session":
			body = `{"auth_session_token":"synthetic"}`
		case "/account":
			body = `{"server_uuid":"server","server_name":"fixture","admin_id":"fixture"}`
		case "/profile/devices":
			// Echo the requested profile so a test can assign a second one.
			var request struct {
				ProfileUUID string   `json:"profile_uuid"`
				Devices     []string `json:"devices"`
			}
			if r.Body == nil || json.NewDecoder(r.Body).Decode(&request) != nil || len(request.Devices) != 1 || request.Devices[0] != "SERIAL" {
				t.Fatal("unexpected fixture assignment request")
			}
			reply, err := json.Marshal(map[string]any{"profile_uuid": request.ProfileUUID, "devices": map[string]string{"SERIAL": "SUCCESS"}})
			if err != nil {
				t.Fatal(err)
			}
			body = string(reply)
		default:
			t.Fatalf("unexpected fixture path %s", r.URL.Path)
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	token, err := json.Marshal(map[string]string{"consumer_key": "synthetic", "consumer_secret": "synthetic", "access_token": "synthetic", "access_secret": "synthetic", "access_token_expiry": time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(token)
	if err = custody.Import(f.ctx, token, "", clientConfig); err != nil {
		t.Fatal(err)
	}
	coords, err := custody.Coordinates(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	client, err := ade.NewClient(clientConfig, custody)
	if err != nil {
		t.Fatal(err)
	}
	if err = client.BindCredential(f.ctx, coords); err != nil {
		t.Fatal(err)
	}
	f.store, err = adesync.NewPostgresStore(f.pool)
	if err != nil {
		t.Fatal(err)
	}
	f.binding = adesync.Binding{ServerID: "server", CredentialVersion: coords.Version}
	f.sync, err = adesync.New(client, f.store, f.binding, "https://control.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	f.readback(t, "profile")
	f.defineAndAssign(t, "profile", "Operator configured profile")
	f.core, err = adebridge.NewBridgeCore(f.prep, f.v)
	if err != nil {
		t.Fatal(err)
	}
	f.config, f.signer = issuerTestConfig(t)
	// Native import's historical pool-backed key writer is not this operation.
	// Seed it without holding the scarce production pool, then prepare against
	// the actual MaxConns1 issuer pool before any owned resources are held.
	storeIssuerPush(f.ctx, t, f.h.ApplicationPool(), manager, &f.config)
	f.push, err = PrepareADEPushInputs(f.ctx, f.pool, manager, "com.apple.mgmt.fixture-topic")
	if err != nil {
		t.Fatal(err)
	}
	f.issuer, err = NewADEIssuer(f.pool, f.core, f.prep, f.v, f.config, f.signer, f.push)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// readback commits one synced device readback naming profile for SERIAL.
func (f *issuerFixture) readback(t *testing.T, profile string) {
	t.Helper()
	tx, e := f.store.BeginSync(f.ctx, f.binding)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Close(f.ctx)
	if e = tx.Reset(f.ctx); e != nil {
		t.Fatal(e)
	}
	s := ade.ProfileStatus("assigned")
	if e = tx.Apply(f.ctx, []ade.Device{{SerialNumber: "SERIAL", ProfileUUID: &profile, ProfileStatus: &s}}, time.Now()); e != nil {
		t.Fatal(e)
	}
	if e = tx.Commit(f.ctx, adesync.Cursor{Value: "issuer-readback", ObservedAt: time.Now()}); e != nil {
		t.Fatal(e)
	}
}

// defineAndAssign defines profile locally for macOS, assigns SERIAL to it
// through the real assignment path, and reads the assignment back.
func (f *issuerFixture) defineAndAssign(t *testing.T, profile, name string) {
	t.Helper()
	if err := f.store.PutDefinedProfile(f.ctx, f.binding, profile, adesync.Target{Platform: "macos", Major: 27}, ade.ProfileDefinition{ProfileName: name}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.sync.Assign(f.ctx, profile, []string{"SERIAL"}); err != nil {
		t.Fatal(err)
	}
	f.readback(t, profile)
}

func (f *issuerFixture) claims(t *testing.T, name string) machineinfo.VerifiedClaims {
	t.Helper()
	return f.verified(t, issuerPublic(t, name))
}

func (f *issuerFixture) verified(t *testing.T, raw []byte) machineinfo.VerifiedClaims {
	t.Helper()
	claims, e := f.v.Verify(f.ctx, raw)
	if e != nil {
		t.Fatalf("real Verify refused intended synthetic positive: %v", e)
	}
	if claims.Serial() != adefixture.Serial || claims.UDID() != adefixture.UDID {
		t.Fatal("unexpected signed claims")
	}
	return claims
}
func assertNoIssuerRows(t *testing.T, f *issuerFixture) {
	t.Helper()
	var n int
	if e := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM mdm_scep_challenges)+(SELECT count(*) FROM mdm_issued_profile_rights)+(SELECT count(*) FROM mdm_ade_profile_provenance)+(SELECT count(*) FROM mdm_ade_bridge_events)+(SELECT count(*) FROM mdm_ade_bridge_admissions)+(SELECT count(*) FROM mdm_ade_enrolment_bridges)`).Scan(&n); e != nil || n != 0 {
		t.Fatalf("partial issuer state %d %v", n, e)
	}
}
func assertIssuerOutput(t *testing.T, f *issuerFixture, p Profile) {
	t.Helper()
	assertIssuerOutputFor(t, f, p, "profile")
}

// assertIssuerOutputFor checks the delivered profile against the native and
// bridge reservation, which must name the provider profile intended.
func assertIssuerOutputFor(t *testing.T, f *issuerFixture, p Profile, intended string) {
	t.Helper()
	assertIssuerOutputForMachineInfo(t, f, p, intended, issuerPublic(t, "valid.cms"))
}

func assertIssuerOutputForMachineInfo(t *testing.T, f *issuerFixture, p Profile, intended string, raw []byte) {
	t.Helper()
	defer clear(p.Payload)
	defer clear(p.Signed)
	signed, e := pkcs7.Parse(p.Signed)
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AddCert(f.signer.authority.Root)
	if e = signed.VerifyWithChain(roots); e != nil || !bytes.Equal(signed.Content, p.Payload) {
		t.Fatalf("profile signature/content invalid %v", e)
	}
	var doc map[string]any
	if e = plist.Unmarshal(p.Payload, &doc); e != nil {
		t.Fatal(e)
	}
	var challenge string
	var rights uint64
	for _, item := range doc["PayloadContent"].([]any) {
		d := item.(map[string]any)
		switch d["PayloadType"] {
		case "com.apple.security.scep":
			challenge = d["PayloadContent"].(map[string]any)["Challenge"].(string)
		case "com.apple.mdm":
			switch v := d["AccessRights"].(type) {
			case uint64:
				rights = v
			case int:
				rights = uint64(v)
			}
		}
	}
	if challenge == "" || rights != AccessRights {
		t.Fatalf("native issued profile content missing rights=%d", rights)
	}
	digest := sha256.Sum256([]byte(challenge))
	var exact bool
	e = f.pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_scep_challenges s JOIN mdm_issued_profile_rights r ON r.challenge_sha256=s.digest JOIN mdm_ade_profile_provenance p ON p.challenge_sha256=s.digest JOIN mdm_ade_enrolment_bridges b ON b.challenge_sha256=s.digest WHERE s.digest=$1 AND s.consumed_at IS NULL AND r.rights_mask=$2 AND p.serial_number='SERIAL' AND p.claimed_udid=$4 AND p.intended_profile_uuid=$5 AND p.server_id='server' AND p.machineinfo_sha256=$3 AND b.state='reserved' AND b.revision=1)`, digest[:], rights, shaBytes(raw), adefixture.UDID, intended).Scan(&exact)
	if e != nil || !exact {
		t.Fatalf("delivered profile lacks actual native/core reservation: %v", e)
	}
	if doc["PayloadUUID"] == "profile" {
		t.Fatal("provider profile ID became emitted payload UUID")
	}
}
func shaBytes(b []byte) []byte { d := sha256.Sum256(b); return d[:] }

// The fixture verifier trusts the synthetic root and reads its clock from
// BREWMDM_ADE_FIXTURE_VERIFY_AT (machineinfo.FixtureClockVariable). The
// production verifier has neither a configurable trust root nor a
// configurable clock.
func TestADEEnrolFixtureMachineInfoRefusalTelemetry(t *testing.T) {
	const clock = "BREWMDM_ADE_FIXTURE_VERIFY_AT"
	t.Setenv(clock, "")
	f := newIssuerFixture(t)
	minimum, err := NewADEMinimumOS(f.pool, f.prep, f.v, "27.0")
	if err != nil {
		t.Fatal(err)
	}
	serve := func(t *testing.T, raw []byte, signer ProfileSigner, status int, refusal string) {
		t.Helper()
		h, err := NewADEHTTPHandler(ADEHTTPConfig{Pool: f.pool, Core: f.core, Preparation: f.prep, Verifier: f.v, Manager: f.manager, Topic: "com.apple.mgmt.fixture-topic", Profile: f.config, Signer: signer, Minimum: minimum})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		ctx, signals := obstest.CaptureDeviceSignals(ctx, t)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodPost, "/mdm/v1/ade/enroll", bytes.NewReader(raw)))
		if w.Code != status || w.Body.Len() != 0 || w.Header().Get("Cache-Control") != "no-store" || len(w.Header()) != 1 {
			t.Fatalf("public response changed: status=%d want=%d body length=%d", w.Code, status, w.Body.Len())
		}
		signals.RequireRefusals(t, "ade-enrol", refusal)
		signals.AssertPrivate(t, []byte("SERIAL"), []byte("private-refusal-udid"), []byte("private-refusal-leaf"), []byte("private-refusal-plist"), []byte("MachineInfo refused"), []byte("ADE bridge authority unavailable"))
	}
	for _, tc := range []struct {
		fixture, cause string
	}{
		{"refusal-signer-shape.cms", "machineinfo-cms-structure"},
		{"refusal-algorithm.cms", "machineinfo-algorithm"},
		{"refusal-chain.cms", "machineinfo-chain"},
		{"refusal-signature.cms", "machineinfo-signature"},
		{"refusal-plist.cms", "machineinfo-document"},
		{"refusal-budget.cms", "machineinfo-budget"},
	} {
		t.Run(tc.cause, func(t *testing.T) {
			serve(t, issuerPublic(t, tc.fixture), f.signer, http.StatusBadRequest, "machineinfo-verify/"+tc.cause)
		})
	}
	t.Run("the verified chain expires before the bridge commit recheck", func(t *testing.T) {
		leaf, err := x509.ParseCertificate(issuerPublic(t, "refusal-valid-leaf.der"))
		if err != nil {
			t.Fatal(err)
		}
		signer := issuerOutputSigner(func(ctx context.Context, payload []byte) ([]byte, error) {
			signed, err := f.signer.Sign(ctx, payload)
			// Only move the verifier clock, after reservation and signing. The
			// database, push and profile-signing clocks must stay current.
			t.Setenv(clock, leaf.NotAfter.Add(time.Second).Format(time.RFC3339))
			return signed, err
		})
		serve(t, issuerPublic(t, "valid.cms"), signer, http.StatusServiceUnavailable, "commit/machineinfo-chain")
	})
	assertNoIssuerRows(t, f)
}

// setupCapableMachineInfo signs both Setup Assistant capabilities as part of
// the MachineInfo document.
func setupCapableMachineInfo(t *testing.T, osVersion string) (*machineinfo.Verifier, []byte) {
	t.Helper()
	body := adefixture.Plist(adefixture.Serial, adefixture.UDID, adefixture.Product, osVersion)
	body = bytes.Replace(body, []byte("</dict>"), []byte(`<key>MDM_CAN_REQUEST_SOFTWARE_UPDATE</key><true/><key>MDM_CAN_REQUEST_PSSO_CONFIG</key><true/><key>SOFTWARE_UPDATE_DEVICE_ID</key><string>J274AP</string></dict>`), 1)
	return signIssuerMachineInfo(t, body)
}

func signIssuerMachineInfo(t *testing.T, body []byte) (*machineinfo.Verifier, []byte) {
	t.Helper()
	now := time.Now()
	root, rootKey := certificateAuthority(t, now, now.Add(24*time.Hour))
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: adefixture.LeafName},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, root, &key.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	data, err := pkcs7.NewSignedData(body)
	if err != nil {
		t.Fatal(err)
	}
	data.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	if err := data.AddSigner(leaf, key, pkcs7.SignerInfoConfig{}); err != nil {
		t.Fatal(err)
	}
	raw, err := data.Finish()
	if err != nil {
		t.Fatal(err)
	}
	v, err := machineinfo.NewFixtureVerifier(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}))
	if err != nil {
		t.Fatal(err)
	}
	return v, raw
}

func TestADEEnrolFixtureACMEMobileHardware(t *testing.T) {
	t.Setenv(machineinfo.FixtureClockVariable, "")
	for _, device := range []struct {
		model string
		chip  string
		want  int
	}{
		{"iPad7,11", "A10 Fusion", http.StatusServiceUnavailable},
		{"iPad8,1", "A12X Bionic", http.StatusOK},
	} {
		t.Run(device.chip, func(t *testing.T) {
			// The same OS can run on both SoCs. Only the hardware should change
			// whether the signed ADE request can receive an attested profile.
			verifier, raw := signIssuerMachineInfo(t, adefixture.Plist(adefixture.Serial, adefixture.UDID, device.model, "17.7"))
			f := newIssuerFixtureWithMachineInfo(t, verifier, raw)
			const profileID = "mobile-profile"
			if err := f.store.PutDefinedProfile(f.ctx, f.binding, profileID, adesync.Target{Platform: "ipados", Major: 17}, ade.ProfileDefinition{ProfileName: "Fixture iPad profile"}); err != nil {
				t.Fatal(err)
			}
			if _, err := f.sync.Assign(f.ctx, profileID, []string{adefixture.Serial}); err != nil {
				t.Fatal(err)
			}
			f.readback(t, profileID)
			if _, err := f.pool.Exec(f.ctx, `WITH actor AS (
 INSERT INTO users(id,state) VALUES(gen_random_uuid(),'active') RETURNING id), assigned AS (INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM actor
 ) INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at)
 SELECT 'mdm.enrolment.identityProtocol',to_jsonb('acme'::text),1,id,gen_random_uuid(),clock_timestamp() FROM actor`); err != nil {
				t.Fatal(err)
			}
			minimum, err := NewADEMinimumOS(f.pool, f.prep, f.v, "27.0")
			if err != nil {
				t.Fatal(err)
			}
			h, err := NewADEHTTPHandler(ADEHTTPConfig{Pool: f.pool, Core: f.core, Preparation: f.prep, Verifier: f.v, Manager: f.manager, Topic: "com.apple.mgmt.fixture-topic", Profile: f.config, Signer: f.signer, Minimum: minimum})
			if err != nil {
				t.Fatal(err)
			}
			const path = "/mdm/v1/ade/enroll"
			mux := http.NewServeMux()
			mux.Handle(path, h)
			ctx, signals := obstest.CaptureDeviceSignals(f.ctx, t)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodPost, path, bytes.NewReader(raw)))
			if w.Code != device.want {
				t.Fatalf("ADE profile status = %d, want %d for %s", w.Code, device.want, device.chip)
			}
			if device.want != http.StatusOK {
				if w.Body.Len() != 0 {
					t.Fatal("unsupported hardware received a profile or fallback")
				}
				signals.RequireRefusals(t, "ade-enrol", "profile-select/profile-platform-mismatch")
				assertNoIssuerRows(t, f)
				return
			}
			signed, err := pkcs7.Parse(w.Body.Bytes())
			if err != nil || !VerifyProfile(Profile{Payload: signed.Content, Signed: w.Body.Bytes()}, f.config.SigningChain, time.Now()) {
				t.Fatal("supported hardware did not receive an authentic enrolment profile", err)
			}
			content := dictionary(t, parsePlist(t, signed.Content))["PayloadContent"].([]any)
			identity := payload(t, content, "com.apple.security.acme")
			if identity["Attest"] != true || identity["HardwareBound"] != true || payload(t, content, "com.apple.mdm")["IdentityCertificateUUID"] != identity["PayloadUUID"] {
				t.Fatal("the signed MDM profile does not require an Apple-attested identity")
			}
		})
	}
}

func TestADEEnrolFixtureMinimumOSWithBothSetupCapabilities(t *testing.T) {
	t.Setenv(machineinfo.FixtureClockVariable, "")
	const observed = "26.4"
	verifier, raw := setupCapableMachineInfo(t, observed)
	f := newIssuerFixtureWithMachineInfo(t, verifier, raw)
	claims := f.verified(t, raw)
	setup := claims.SetupObservations()
	wantTrue := machineinfo.OptionalBool{Present: true, Value: true}
	if setup.CanRequestSoftwareUpdate != wantTrue || setup.CanRequestPSSOConfig != wantTrue {
		t.Fatal("signed setup capabilities must both be present and true")
	}
	snapshot := seedADEMinimumCatalogue(f.ctx, t, f.h.MigrationPool())
	pushRead, signCalls := false, 0
	signer := issuerOutputSigner(func(ctx context.Context, payload []byte) ([]byte, error) {
		signCalls++
		return f.signer.Sign(ctx, payload)
	})
	serve := func(t *testing.T, floor string) *httptest.ResponseRecorder {
		t.Helper()
		minimum, err := NewADEMinimumOS(f.pool, f.prep, f.v, floor)
		if err != nil {
			t.Fatal(err)
		}
		h, err := NewADEHTTPHandler(ADEHTTPConfig{Pool: f.pool, Core: f.core, Preparation: f.prep, Verifier: f.v, Manager: f.manager, Topic: "com.apple.mgmt.fixture-topic", Profile: f.config, Signer: signer, Minimum: minimum, Organization: func(context.Context) string { return "Example Ltd" }})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodPost, "/mdm/v1/ade/enroll", bytes.NewReader(raw)))
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("Cache-Control=%q, want no-store", w.Header().Get("Cache-Control"))
		}
		return w
	}

	// Arm after seeding: a read of the push selector would show the request
	// reached push preparation, even if it never committed issuance state.
	f.queries.arm("credential_kind='push-certificate'", func() { pushRead = true })
	const floor = "27.0"
	w := serve(t, floor)
	waitDeviceRefusal(t, f.pool, "SERIAL", "enroll", "minimum-os-update-required")
	var recorded bool
	if err := f.pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_ade_device_refusals WHERE server_id='server' AND serial_number='SERIAL' AND stage='enroll' AND cause='minimum-os-update-required')`).Scan(&recorded); err != nil || !recorded {
		t.Fatalf("missing verified floor refusal: %v", err)
	}
	if w.Code != http.StatusForbidden || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("below floor: status=%d content-type=%q, want 403 application/json", w.Code, w.Header().Get("Content-Type"))
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	const target = "27.0.1"
	details, _ := body["details"].(map[string]any)
	if len(body) != 2 || body["code"] != "com.apple.softwareupdate.required" || len(details) != 1 || details["OSVersion"] != target {
		t.Fatalf("unexpected software-update response: %s", w.Body)
	}
	slot := adeMinimumSlots(f.ctx, t, f.pool)["software-update-required"]
	if slot.minimum != floor || text(slot.observed) != observed || text(slot.target) != target || text(slot.snapshot) != snapshot.String() {
		t.Fatalf("refusal did not record the selected catalogue target and snapshot: %+v", slot)
	}
	if pushRead || signCalls != 0 {
		t.Fatalf("below-floor request read push inputs=%v, signing calls=%d", pushRead, signCalls)
	}
	assertNoIssuerRows(t, f)

	// Only the configured floor changes; the same signed request and local
	// assignment can take the normal enrolment path at equality.
	w = serve(t, observed)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/x-apple-aspen-config" {
		t.Fatalf("at floor: status=%d content-type=%q, want 200 enrolment profile", w.Code, w.Header().Get("Content-Type"))
	}
	if !pushRead || signCalls != 1 {
		t.Fatalf("at-floor request read push inputs=%v, signing calls=%d", pushRead, signCalls)
	}
	signed, err := pkcs7.Parse(w.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(signed.Content, []byte("<key>PayloadOrganization</key><string>Example Ltd</string>")) {
		t.Fatal("the issued profile does not name the organisation")
	}
	assertIssuerOutputForMachineInfo(t, f, Profile{Payload: signed.Content, Signed: w.Body.Bytes()}, "profile", raw)
}

// First fixture positive: the real retained claim expires while the actual
// final constraint flush waits, AFTER tentative profile construction/signing.
func TestADEIssuerFixtureExpiry(t *testing.T) {
	t.Parallel()
	f := newIssuerFixture(t)
	// The leaf must outlive the setup below and the issuer's walk to the
	// final flush (bounded at 3 s), then expire while that flush waits.
	short, shortLeaf, e := issuerFixtureSet(t).Short(time.Now(), 6*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	claims := f.verified(t, short)
	leaf, e := x509.ParseCertificate(shortLeaf)
	if e != nil {
		t.Fatal(e)
	}
	blocker, e := f.h.ApplicationPool().Begin(f.ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = blocker.Rollback(f.ctx) }()
	if _, e = blocker.Exec(f.ctx, `SELECT pg_advisory_xact_lock(84119001)`); e != nil {
		t.Fatal(e)
	}
	if _, e = f.h.MigrationPool().Exec(f.ctx, `CREATE FUNCTION issuer_fixture_wait() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock(84119001); RETURN NULL; END $$; CREATE CONSTRAINT TRIGGER issuer_fixture_wait AFTER INSERT ON mdm_ade_bridge_admissions DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION issuer_fixture_wait()`); e != nil {
		t.Fatal(e)
	}
	var pid int
	if e = f.pool.QueryRow(f.ctx, `SELECT pg_backend_pid()`).Scan(&pid); e != nil {
		t.Fatal(e)
	}
	type result struct {
		p Profile
		e error
	}
	done := make(chan result, 1)
	go func() { p, _, e := f.issuer.Issue(f.ctx, claims); done <- result{p, e} }()
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		if e = f.h.AdminPool().QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND wait_event_type='Lock' AND query ILIKE '%SET CONSTRAINTS ALL IMMEDIATE%')`, pid).Scan(&waiting); e != nil {
			t.Fatal(e)
		}
		if waiting {
			break
		}
		select {
		case <-timer.C:
			t.Fatal("final issuer flush wait not observed")
		case <-ticker.C:
		}
	}
	for time.Now().Before(leaf.NotAfter) {
		select {
		case <-f.ctx.Done():
			t.Fatal(f.ctx.Err())
		case <-ticker.C:
		}
	}
	if e = blocker.Commit(f.ctx); e != nil {
		t.Fatal(e)
	}
	select {
	case r := <-done:
		if r.e == nil || len(r.p.Payload) != 0 || len(r.p.Signed) != 0 {
			t.Fatal("expired claims released profile")
		}
	case <-f.ctx.Done():
		t.Fatal(f.ctx.Err())
	}
	assertNoIssuerRows(t, f)
}
func TestADEIssuerFixtureBoundary(t *testing.T) {
	t.Parallel()
	f := newIssuerFixture(t)
	claims := f.claims(t, "valid.cms")
	p, issued, e := f.issuer.Issue(f.ctx, claims)
	if e != nil {
		t.Fatal(e)
	}
	if !issued.Valid() {
		t.Fatalf("Issue returned platform %q, want a closed enrolment platform", issued)
	}
	assertIssuerOutput(t, f, p)
	if retry, _, e := f.issuer.Issue(f.ctx, claims); e == nil || len(retry.Signed) != 0 {
		t.Fatal("pending replay reissued bearer")
	}
}
func TestADEIssuerFixtureConfiguredProfileAndOwner(t *testing.T) {
	t.Parallel()
	f := newIssuerFixture(t)
	claims := f.claims(t, "valid.cms")
	// The readback's profile is the only candidate: a platform that does not
	// match the device refuses without falling back to another profile.
	if _, e := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_ade_profiles SET platform='ios' WHERE server_id='server' AND profile_uuid='profile'`); e != nil {
		t.Fatal(e)
	}
	if p, _, e := f.issuer.Issue(f.ctx, claims); e == nil || len(p.Signed) != 0 {
		t.Fatal("platform-mismatched readback profile admitted")
	}
	assertNoIssuerRows(t, f)
	if _, e := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_ade_profiles SET platform='macos' WHERE server_id='server' AND profile_uuid='profile'`); e != nil {
		t.Fatal(e)
	}
	foreign := issuerVerifier(t)
	other, e := foreign.Verify(f.ctx, issuerPublic(t, "valid.cms"))
	if e != nil {
		t.Fatal(e)
	}
	if p, _, e := f.issuer.Issue(f.ctx, other); e == nil || len(p.Signed) != 0 {
		t.Fatal("equal-policy foreign owner accepted")
	}
	assertNoIssuerRows(t, f)
	if p, _, e := f.issuer.Issue(context.Background(), claims); e == nil || len(p.Signed) != 0 {
		t.Fatal("unbounded context accepted")
	}
	f.config.CheckInURL.Host = "changed.example.invalid"
	// Mutating root's public chain slice or parsed metadata cannot change the
	// constructor-frozen DER authority. The real signer still signs its own cert.
	f.config.SigningChain[0].NotAfter = time.Now().Add(-time.Hour)
	f.config.SigningChain[0] = hierarchyFixture(t, 1).Certificate
	p, _, e := f.issuer.Issue(f.ctx, claims)
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(p.Payload, []byte("changed.example.invalid")) {
		t.Fatal("mutable root config alias retained")
	}
	assertIssuerOutput(t, f, p)
}
func TestADEIssuerFixtureRollbackAndCommit(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"deferred", "failed-before-send", "server-committed-ACK-lost"} {
		t.Run(mode, func(t *testing.T) {
			f := newIssuerFixture(t)
			var observed atomic.Bool
			if mode == "deferred" {
				if _, e := f.h.MigrationPool().Exec(f.ctx, `CREATE FUNCTION issuer_fixture_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic issuer deferred fault'; END $$; CREATE CONSTRAINT TRIGGER issuer_fixture_fault AFTER INSERT ON mdm_ade_bridge_admissions DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION issuer_fixture_fault()`); e != nil {
					t.Fatal(e)
				}
			} else {
				cfg := f.pool.Config()
				dial := cfg.ConnConfig.DialFunc
				cfg.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
					conn, e := dial(ctx, network, address)
					if e != nil {
						return nil, e
					}
					return &identityCommitSocket{Conn: conn, reader: bufio.NewReader(conn), lostACK: mode == "server-committed-ACK-lost", observed: &observed}, nil
				}
				pool, e := pgxpool.NewWithConfig(f.ctx, cfg)
				if e != nil {
					t.Fatal(e)
				}
				defer pool.Close()
				prep, e := ade.NewCredentialPreparation(pool, f.factory, f.factory.InstanceID())
				if e != nil {
					t.Fatal(e)
				}
				core, e := adebridge.NewBridgeCore(prep, f.v)
				if e != nil {
					t.Fatal(e)
				}
				push, e := PrepareADEPushInputs(f.ctx, pool, f.manager, "com.apple.mgmt.fixture-topic")
				if e != nil {
					t.Fatal(e)
				}
				f.issuer, e = NewADEIssuer(pool, core, prep, f.v, f.config, f.signer, push)
				if e != nil {
					t.Fatal(e)
				}
			}
			p, _, e := f.issuer.Issue(f.ctx, f.claims(t, "valid.cms"))
			if e == nil || len(p.Payload) != 0 || len(p.Signed) != 0 {
				t.Fatal("unconfirmed issuer commit released profile")
			}
			if mode != "deferred" && !observed.Load() {
				t.Fatal("owned physical commit not reached")
			}
			if mode != "server-committed-ACK-lost" {
				assertNoIssuerRows(t, f)
			} else {
				var n int
				if e = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_ade_profile_provenance p JOIN mdm_ade_enrolment_bridges b USING(challenge_sha256) JOIN mdm_issued_profile_rights r USING(challenge_sha256) JOIN mdm_scep_challenges s ON s.digest=p.challenge_sha256 WHERE b.state='reserved' AND r.rights_mask=8191 AND s.consumed_at IS NULL`).Scan(&n); e != nil || n != 1 {
					t.Fatal("lost ACK did not persist complete native reservation", e)
				}
			}
		})
	}
}
func TestADEIssuerFixtureProductionRejection(t *testing.T) {
	t.Log("publicRootVariant=production; synthetic-fixture must reject")
	v, e := machineinfo.NewVerifier()
	if e != nil {
		t.Fatal(e)
	}
	if _, e = v.Verify(t.Context(), issuerPublic(t, "valid.cms")); e == nil {
		t.Fatal("synthetic root accepted by normal production pin")
	}
}
