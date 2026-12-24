package adebridge

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type issuedWire func(*http.Request) (*http.Response, error)

func (f issuedWire) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type issuedFixture struct {
	h           *testdb.Harness
	pool        *pgxpool.Pool
	core        *BridgeCore
	preparation *ade.CredentialPreparation
	ctx         context.Context
	challenge   [32]byte
	der         []byte
	certificate [32]byte
}

// These component tests start from an already persisted reservation. They do
// not create VerifiedClaims or substitute for the separately guarded real-CMS
// reservation/HTTP fixture. The complete canonical schema is used, including
// actual ADE persistence, not an appended prototype or fabricated predecessor.
func newIssuedFixture(t *testing.T) *issuedFixture { return newIssuedFixtureWithAge(t, 0) }

func newIssuedFixtureWithAge(t *testing.T, age time.Duration) *issuedFixture {
	t.Helper()
	f := &issuedFixture{}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	t.Cleanup(cancel)
	f.ctx = ctx
	fragments, err := filepath.Glob("../../../db/schema/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{}
	for _, name := range fragments {
		raw, e := os.ReadFile(name) // #nosec G304 -- names come exclusively from the fixed canonical schema fixture glob.
		if e != nil {
			t.Fatal(e)
		}
		files[filepath.Base(name)] = &fstest.MapFile{Data: raw}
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
	f.pool, err = pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.pool.Close)
	var instance string
	if err = f.pool.QueryRow(ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	wrapping := sha256.Sum256([]byte("synthetic issued component wrapping material"))
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: wrapping[:]})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(f.pool), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = manager.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	factory, err := brewcrypto.NewTxCipherFactory(instance, keys)
	if err != nil {
		t.Fatal(err)
	}
	f.preparation, err = ade.NewCredentialPreparation(f.pool, factory, instance)
	if err != nil {
		t.Fatal(err)
	}
	custody, err := ade.NewPreparedTokenCustody(f.pool, f.preparation)
	if err != nil {
		t.Fatal(err)
	}
	wire := issuedWire(func(r *http.Request) (*http.Response, error) {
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
			t.Fatalf("unexpected fixture request: %s", r.URL.Path)
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	clientConfig := ade.ClientConfig{UserAgent: "BrewMDM issued component", Transport: wire}
	token, err := json.Marshal(map[string]string{"consumer_key": "synthetic", "consumer_secret": "synthetic", "access_token": "synthetic", "access_secret": "synthetic", "access_token_expiry": time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(token)
	if err = custody.Import(ctx, token, "", clientConfig); err != nil {
		t.Fatal(err)
	}
	coordinates, err := custody.Coordinates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	client, err := ade.NewClient(clientConfig, custody)
	if err != nil {
		t.Fatal(err)
	}
	if err = client.BindCredential(ctx, coordinates); err != nil {
		t.Fatal(err)
	}
	store, err := adesync.NewPostgresStore(f.pool)
	if err != nil {
		t.Fatal(err)
	}
	binding := adesync.Binding{ServerID: "server", CredentialVersion: coordinates.Version}
	readback := func() {
		tx, e := store.BeginSync(ctx, binding)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Close(ctx)
		if e = tx.Reset(ctx); e != nil {
			t.Fatal(e)
		}
		profile, status := "profile", ade.ProfileStatus("assigned")
		if e = tx.Apply(ctx, []ade.Device{{SerialNumber: "SERIAL", ProfileUUID: &profile, ProfileStatus: &status}}, time.Now()); e != nil {
			t.Fatal(e)
		}
		if e = tx.Commit(ctx, adesync.Cursor{Value: "fixture-readback", ObservedAt: time.Now()}); e != nil {
			t.Fatal(e)
		}
	}
	readback()
	if err = store.PutDefinedProfile(ctx, binding, "profile", adesync.Target{Platform: "macos", Major: 27}, ade.ProfileDefinition{ProfileName: "Fixture"}); err != nil {
		t.Fatal(err)
	}
	service, err := adesync.New(client, store, binding, "https://control.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.Assign(ctx, "profile", []string{"SERIAL"}); err != nil {
		t.Fatal(err)
	}
	readback()
	verifier, err := machineinfo.NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	f.core, err = NewBridgeCore(f.preparation, verifier)
	if err != nil {
		t.Fatal(err)
	}
	f.challenge = sha256.Sum256([]byte("persisted reservation fixture"))
	prepared, err := f.preparation.Prepare(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Close()
	tx, err := f.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = prepared.CompareResources(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if _, err = adesync.ReadBridgeAssignment(ctx, tx, binding, "SERIAL", "profile"); err != nil {
		t.Fatal(err)
	}
	evidence, err := currentAssignment(ctx, tx, prepared, "SERIAL", "profile")
	if err != nil {
		t.Fatal(err)
	}
	var reserved, deadline time.Time
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp(),clock_timestamp()+interval '15 minutes'`).Scan(&reserved, &deadline); err != nil {
		t.Fatal(err)
	}
	checked := reserved
	reserved = reserved.Add(-age)
	deadline = reserved.Add(15 * time.Minute)
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_scep_challenges(digest,expires_at) VALUES($1,$2);`, f.challenge[:], deadline); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask,issued_at) VALUES($1,8191,$2)`, f.challenge[:], reserved); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_profile_provenance(challenge_sha256,server_id,credential_reference,credential_version,intended_profile_uuid,serial_number,claimed_udid,signer_policy_id,machineinfo_sha256,machineinfo_signer_sha256,machineinfo_anchor_sha256,machineinfo_metadata,rights_mask,reserved_at,pending_deadline) VALUES($1,'server','postgres:mdm-ade-token',$2,'profile','SERIAL','UDID','brewmdm.ade.machineinfo.signed-claim-lineage.v1',$3,$3,$3,'{}',8191,$4,$5)`, f.challenge[:], coordinates.Version, sha256.New().Sum(nil), reserved, deadline); err != nil {
		t.Fatal(err)
	}
	post := projection{challenge: f.challenge, revision: 1, state: "reserved", updated: reserved}
	if err = insertEvent(ctx, tx, post, "reserved"); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_enrolment_bridges(challenge_sha256,server_id,serial_number,claimed_udid,revision,state,updated_at) VALUES($1,'server','SERIAL','UDID',1,'reserved',$2)`, f.challenge[:], reserved); err != nil {
		t.Fatal(err)
	}
	if err = insertAdmission(ctx, tx, origin{challenge: f.challenge}, 1, evidence, prepared.Facts().ExpiresAt, checked); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	f.der, err = x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	f.certificate = sha256.Sum256(f.der)
	return f
}

func (f *issuedFixture) begin(t *testing.T, level pgx.TxIsoLevel) (pgx.Tx, error) {
	t.Helper()
	tx, err := f.pool.BeginTx(f.ctx, pgx.TxOptions{IsoLevel: level})
	if err != nil {
		return nil, err
	}
	if err = mdmboundary.LockProfileLineage(f.ctx, tx, f.challenge[:]); err != nil {
		_ = tx.Rollback(f.ctx)
		return nil, err
	}
	return tx, nil
}

func (f *issuedFixture) record(t *testing.T, tx pgx.Tx) {
	t.Helper()
	cert, err := x509.ParseCertificate(f.der)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(f.ctx, `UPDATE mdm_scep_challenges SET consumed_at=clock_timestamp() WHERE digest=$1 AND consumed_at IS NULL`, f.challenge[:]); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(f.ctx, `INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at) VALUES($1,$2,$3)`, f.certificate[:], f.der, cert.NotAfter); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(f.ctx, `INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, f.certificate[:], f.challenge[:]); err != nil {
		t.Fatal(err)
	}
}

func TestCoreAcceptIssuedOneConnection(t *testing.T) {
	t.Parallel()
	f := newIssuedFixture(t)
	p, err := f.preparation.Prepare(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	tx, err := f.begin(t, pgx.ReadCommitted)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if err = f.core.AcceptIssued(f.ctx, tx, p, f.challenge, f.certificate); err != nil {
		t.Fatalf("eligible persisted reservation refused: %v", err)
	}
	f.record(t, tx)
	if err = f.core.RecheckInitial(f.ctx, tx, p, f.challenge); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	var revision, certificates, admissions int
	var state string
	if err = f.pool.QueryRow(f.ctx, `SELECT revision,state,(SELECT count(*) FROM mdm_issued_profile_identities WHERE challenge_sha256=$1),(SELECT count(*) FROM mdm_ade_bridge_admissions WHERE challenge_sha256=$1) FROM mdm_ade_enrolment_bridges WHERE challenge_sha256=$1`, f.challenge[:]).Scan(&revision, &state, &certificates, &admissions); err != nil {
		t.Fatal(err)
	}
	if revision != 2 || state != "reserved" || certificates != 1 || admissions != 2 {
		t.Fatalf("wrong committed initial tuple: %d %s %d %d", revision, state, certificates, admissions)
	}
	if f.pool.Stat().CanceledAcquireCount() != 0 {
		t.Fatal("core reacquired its sole connection")
	}
	p2, err := f.preparation.Prepare(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer p2.Close()
	tx2, err := f.begin(t, pgx.ReadCommitted)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx2.Rollback(f.ctx) }()
	if err = f.core.AcceptIssued(f.ctx, tx2, p2, f.challenge, f.certificate); err == nil {
		t.Fatal("committed issuance was reusable")
	}
}

// The prototype's FK/ledger shape checks do not establish signer validity,
// exact DER bytes or challenge consumption. The actual final core tail must.
func TestCoreAcceptIssuedFinalTail(t *testing.T) {
	t.Parallel()
	f := newIssuedFixture(t)
	for _, name := range []string{"unconsumed", "revoked", "different-DER", "future-certificate", "valid"} {
		t.Run(name, func(t *testing.T) {
			p, err := f.preparation.Prepare(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			tx, err := f.begin(t, pgx.ReadCommitted)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(f.ctx) }()
			attempt := *f
			if name == "future-certificate" || name == "different-DER" {
				key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if e != nil {
					t.Fatal(e)
				}
				template := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(2 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
				if name == "future-certificate" {
					template.NotBefore = time.Now().Add(time.Hour)
				}
				attempt.der, e = x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
				if e != nil {
					t.Fatal(e)
				}
				if name == "future-certificate" {
					attempt.certificate = sha256.Sum256(attempt.der)
				}
			}
			if err = f.core.AcceptIssued(f.ctx, tx, p, f.challenge, attempt.certificate); err != nil {
				t.Fatal(err)
			}
			attempt.record(t, tx)
			switch name {
			case "unconsumed":
				_, err = tx.Exec(f.ctx, `UPDATE mdm_scep_challenges SET consumed_at=NULL WHERE digest=$1`, f.challenge[:])
			case "revoked":
				_, err = tx.Exec(f.ctx, `UPDATE mdm_scep_identities SET revoked_at=clock_timestamp() WHERE certificate_sha256=$1`, f.certificate[:])
			}
			if err != nil {
				t.Fatal(err)
			}
			// Prove this is not merely a deferred shape failure.
			if _, err = tx.Exec(f.ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
				t.Fatalf("fixture failed storage shape instead of final authority: %v", err)
			}
			err = f.core.RecheckInitial(f.ctx, tx, p, f.challenge)
			if name == "valid" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("invalid final signer/challenge tuple accepted")
			}
		})
	}
}

func TestCoreAcceptIssuedCertificateExpiresAcrossPendingWait(t *testing.T) {
	t.Parallel()
	f := newIssuedFixture(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(3), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(3 * time.Second), KeyUsage: x509.KeyUsageDigitalSignature}
	f.der, err = x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	f.certificate = sha256.Sum256(f.der)
	certificate, err := x509.ParseCertificate(f.der)
	if err != nil {
		t.Fatal(err)
	}
	p, err := f.preparation.Prepare(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	blocker, err := f.h.ApplicationPool().BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(f.ctx) }()
	if _, err = blocker.Exec(f.ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "brewmdm.mdm-ade-bridge-udid/v1:UDID"); err != nil {
		t.Fatal(err)
	}
	tx, err := f.begin(t, pgx.ReadCommitted)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	var pid int32
	if err = tx.QueryRow(f.ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	if !time.Now().Before(certificate.NotAfter) {
		t.Fatal("short-lived fixture was not valid before admission")
	}
	done := make(chan struct{})
	var admissionError error
	go func() {
		defer close(done)
		admissionError = f.core.AcceptIssued(f.ctx, tx, p, f.challenge, f.certificate)
	}()
	// Always release the holder and join the query BEFORE its transaction is
	// rolled back, including assertion failures. No orphan query or busy conn.
	defer func() {
		_ = blocker.Rollback(f.ctx)
		select {
		case <-done:
		case <-f.ctx.Done():
		}
	}()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	waiting := false
	for !waiting {
		select {
		case <-done:
			t.Fatalf("admission did not wait on the actual pending key: %v", admissionError)
		case <-f.ctx.Done():
			t.Fatal("pending wait observation timed out")
		case <-ticker.C:
			if err = f.h.AdminPool().QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND wait_event_type='Lock' AND wait_event='advisory')`, pid).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
		}
	}
	if !time.Now().Before(certificate.NotAfter) {
		t.Fatal("expiry preceded the observed pending wait")
	}
	timer := time.NewTimer(time.Until(certificate.NotAfter.Add(50 * time.Millisecond)))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-f.ctx.Done():
		t.Fatal("bounded real-clock wait expired")
	}
	if err = blocker.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
		if admissionError != nil {
			t.Fatal(admissionError)
		}
	case <-f.ctx.Done():
		t.Fatal("admission did not finish after pending lock release")
	}
	f.record(t, tx)
	if _, err = tx.Exec(f.ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	if err = f.core.RecheckInitial(f.ctx, tx, p, f.challenge); err == nil {
		t.Fatal("certificate expired during actual pending wait but final tail admitted it")
	}
}

func TestCoreAcceptIssuedIsolationAndCurrentness(t *testing.T) {
	t.Parallel()
	f := newIssuedFixture(t)
	for _, name := range []string{"prior-RR-snapshot", "unknown-command", "absent-lineage", "positive-RC"} {
		t.Run(name, func(t *testing.T) {
			p, err := f.preparation.Prepare(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			level := pgx.ReadCommitted
			if name == "prior-RR-snapshot" {
				level = pgx.RepeatableRead
			}
			tx, err := f.begin(t, level)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(f.ctx) }()
			var snapshot string
			if err = tx.QueryRow(f.ctx, `SELECT pg_current_snapshot()::text`).Scan(&snapshot); err != nil {
				t.Fatal(err)
			}
			if name == "unknown-command" || name == "prior-RR-snapshot" {
				// The negative selector changes in a separately COMMITTED writer,
				// never an own-write illusion or clock-as-snapshot proxy.
				var id string
				if err = f.h.ApplicationPool().QueryRow(f.ctx, `INSERT INTO mdm_ade_assignment_intents(intent_id,server_id,credential_version,profile_uuid,serials,attempt) VALUES(gen_random_uuid(),'server','other-version','other',ARRAY['SERIAL'],1) RETURNING intent_id::text`).Scan(&id); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if _, e := f.h.MigrationPool().Exec(f.ctx, `DELETE FROM mdm_ade_assignment_intents WHERE intent_id=$1`, id); e != nil {
						t.Error(e)
					}
				})
			}
			if name == "absent-lineage" {
				if err = f.core.AcceptIssued(f.ctx, tx, p, [32]byte{1}, f.certificate); err == nil {
					t.Fatal("absent lineage admitted")
				}
				return
			}
			err = f.core.AcceptIssued(f.ctx, tx, p, f.challenge, f.certificate)
			if name == "positive-RC" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("unsupported isolation or committed uncertainty admitted")
			}
		})
	}
}
