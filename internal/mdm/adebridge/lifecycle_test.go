package adebridge

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
)

// Persisted authenticated/active preconditions ONLY. The exact H generation is
// produced with real UPDATE RETURNING in this fixture, not read back after an
// Authenticate commit. No raw Authenticate/CMS/HTTP or native actor is claimed.
func authenticatedPrecondition(t *testing.T) *issuedFixture {
	t.Helper()
	return authenticatedFromIssued(t, newIssuedFixture(t))
}
func authenticatedFromIssued(t *testing.T, f *issuedFixture) *issuedFixture {
	t.Helper()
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
		t.Fatal(err)
	}
	f.record(t, tx)
	if err = f.core.RecheckInitial(f.ctx, tx, p, f.challenge); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	p2, err := f.preparation.Prepare(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer p2.Close()
	tx2, err := f.lifecycleTx()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx2.Rollback(f.ctx) }()
	if _, err = tx2.Exec(f.ctx, `INSERT INTO mdm_devices(device_channel_id,serial_number) VALUES('UDID','SERIAL')`); err != nil {
		t.Fatal(err)
	}
	var generation uuid.UUID
	if err = tx2.QueryRow(f.ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id='UDID' RETURNING authentication_generation`).Scan(&generation); err != nil {
		t.Fatal(err)
	}
	if err = p2.CompareResources(f.ctx, tx2); err != nil {
		t.Fatal(err)
	}
	facts := p2.Facts()
	if _, err = adesync.ReadBridgeAssignment(f.ctx, tx2, adesync.Binding{ServerID: facts.ServerID, CredentialVersion: facts.Version}, "SERIAL", "profile"); err != nil {
		t.Fatal(err)
	}
	o, err := readOrigin(f.ctx, tx2, f.challenge, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx2.Exec(f.ctx, `UPDATE mdm_scep_identities SET device_channel_id='UDID' WHERE certificate_sha256=$1`, f.certificate[:]); err != nil {
		t.Fatal(err)
	}
	if _, err = tx2.Exec(f.ctx, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES('UDID',$1)`, f.certificate[:]); err != nil {
		t.Fatal(err)
	}
	var now time.Time
	if err = tx2.QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	post := o.projection
	post.revision++
	post.state = "authenticated"
	channel := "UDID"
	post.channel = &channel
	post.updated = now
	if err = advanceProjection(f.ctx, tx2, o.projection, post, "authenticated"); err != nil {
		t.Fatal(err)
	}
	evidence, err := currentAssignment(f.ctx, tx2, p2, "SERIAL", "profile")
	if err != nil {
		t.Fatal(err)
	}
	if err = insertAdmission(f.ctx, tx2, o.origin, post.revision, evidence, facts.ExpiresAt, now); err != nil {
		t.Fatal(err)
	}
	if _, err = tx2.Exec(f.ctx, `INSERT INTO mdm_ade_bridge_authentications(challenge_sha256,certificate_sha256,device_channel_id,authentication_generation,authenticated_at) VALUES($1,$2,'UDID',$3,$4)`, f.challenge[:], f.certificate[:], generation, now); err != nil {
		t.Fatal(err)
	}
	if err = tx2.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	return f
}
func (f *issuedFixture) lifecycleTx() (pgx.Tx, error) {
	tx, err := f.pool.BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, err
	}
	if err = mdmboundary.LockDeviceChannel(f.ctx, tx, "UDID"); err == nil {
		err = mdmboundary.LockProfileLineage(f.ctx, tx, f.challenge[:])
	}
	if err != nil {
		_ = tx.Rollback(f.ctx)
		return nil, err
	}
	return tx, nil
}
func tokenPrecondition(t *testing.T, f *issuedFixture, tx pgx.Tx, reuse bool) uuid.UUID {
	t.Helper()
	candidate := uuid.New()
	if reuse {
		if _, err := tx.Exec(f.ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type) VALUES($1,'UDID','UDID','device')`, candidate); err != nil {
			t.Fatal(err)
		}
		candidate = uuid.New()
	}
	var actual uuid.UUID
	if err := tx.QueryRow(f.ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,'UDID','UDID','device',true,'fixture-topic','fixture-magic','01',1) ON CONFLICT(normalised_id) DO UPDATE SET enabled=true,topic=EXCLUDED.topic,push_magic=EXCLUDED.push_magic,token_hex=EXCLUDED.token_hex,token_update_tally=1 RETURNING id`, candidate).Scan(&actual); err != nil {
		t.Fatal(err)
	}
	if reuse && actual == candidate {
		t.Fatal("fixture did not reuse actual upsert UUID")
	}
	if _, err := tx.Exec(f.ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask,issued_at) VALUES($1,8191,clock_timestamp())`, actual); err != nil {
		t.Fatal(err)
	}
	return actual
}
func activePrecondition(t *testing.T) (*issuedFixture, uuid.UUID) {
	t.Helper()
	f := authenticatedPrecondition(t)
	p, err := f.preparation.Prepare(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	tx, err := f.lifecycleTx()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if err = p.CompareResources(f.ctx, tx); err != nil {
		t.Fatal(err)
	}
	facts := p.Facts()
	if _, err = adesync.ReadBridgeAssignment(f.ctx, tx, adesync.Binding{ServerID: facts.ServerID, CredentialVersion: facts.Version}, "SERIAL", "profile"); err != nil {
		t.Fatal(err)
	}
	o, err := readOrigin(f.ctx, tx, f.challenge, true)
	if err != nil {
		t.Fatal(err)
	}
	id := tokenPrecondition(t, f, tx, false)
	var now time.Time
	if err = tx.QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	post := o.projection
	post.revision++
	post.state = "active"
	post.actual = &id
	post.updated = now
	if err = advanceProjection(f.ctx, tx, o.projection, post, "activated"); err != nil {
		t.Fatal(err)
	}
	e, err := currentAssignment(f.ctx, tx, p, "SERIAL", "profile")
	if err != nil {
		t.Fatal(err)
	}
	if err = insertAdmission(f.ctx, tx, o.origin, post.revision, e, facts.ExpiresAt, now); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	return f, id
}
func successorDER(t *testing.T, lifetime time.Duration) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(77), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(lifetime), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestCoreActivateAuthenticatedPrecondition(t *testing.T) {
	t.Parallel()
	f := authenticatedPrecondition(t)
	for _, reuse := range []bool{false, true} {
		t.Run(map[bool]string{false: "new-UUID", true: "reused-UUID"}[reuse], func(t *testing.T) {
			p, err := f.preparation.Prepare(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			tx, err := f.lifecycleTx()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(f.ctx) }()
			actual := tokenPrecondition(t, f, tx, reuse)
			if err = f.core.Activate(f.ctx, tx, p, f.certificate, "UDID", actual); err != nil {
				t.Fatalf("eligible authenticated precondition refused: %v", err)
			}
			if err = f.core.RecheckInitial(f.ctx, tx, p, f.challenge); err != nil {
				t.Fatal(err)
			}
			var id uuid.UUID
			var state string
			if err = tx.QueryRow(f.ctx, `SELECT actual_enrolment_id,state FROM mdm_ade_enrolment_bridges WHERE challenge_sha256=$1`, f.challenge[:]).Scan(&id, &state); err != nil {
				t.Fatal(err)
			}
			if id != actual || state != "active" {
				t.Fatal("bridge did not bind actual returned UUID")
			}
			// Entire provisional activation can be rolled back. No result is a grant.
			if err = tx.Rollback(f.ctx); err != nil {
				t.Fatal(err)
			}
			var n int
			if err = f.pool.QueryRow(f.ctx, `SELECT count(*) FROM mdm_enrolments`).Scan(&n); err != nil || n != 0 {
				t.Fatalf("provisional activation escaped outer rollback: %d %v", n, err)
			}
		})
	}
}
func TestCoreRenewActivePrecondition(t *testing.T) {
	t.Parallel()
	f, id := activePrecondition(t)
	der := successorDER(t, time.Hour)
	digest := sha256.Sum256(der)
	tx, err := f.lifecycleTx()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	m, err := f.core.Renew(f.ctx, tx, f.der, der)
	if err != nil {
		t.Fatalf("active predecessor refused: %v", err)
	}
	if err = f.core.RecheckMaintenance(f.ctx, tx, m); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	var actual uuid.UUID
	var challenge []byte
	if err = f.pool.QueryRow(f.ctx, `SELECT actual_enrolment_id,challenge_sha256 FROM mdm_ade_bridge_renewals WHERE successor_certificate_sha256=$1`, digest[:]).Scan(&actual, &challenge); err != nil {
		t.Fatal(err)
	}
	if actual != id || string(challenge) != string(f.challenge[:]) {
		t.Fatal("renewal rewrote origin or UUID")
	}
}
func TestCoreCheckOutAuthenticatedPrecondition(t *testing.T) {
	t.Parallel()
	f := authenticatedPrecondition(t)
	for _, row := range []bool{false, true} {
		t.Run(map[bool]string{false: "no-row", true: "disabled-prior-row"}[row], func(t *testing.T) {
			tx, err := f.lifecycleTx()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(f.ctx) }()
			if row {
				if _, err = tx.Exec(f.ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type) VALUES(gen_random_uuid(),'UDID','UDID','device')`); err != nil {
					t.Fatal(err)
				}
			}
			m, err := f.core.CheckOut(f.ctx, tx, f.der, "UDID")
			if err != nil {
				t.Fatalf("authenticated checkout refused: %v", err)
			}
			if err = f.core.RecheckMaintenance(f.ctx, tx, m); err != nil {
				t.Fatal(err)
			}
			var state string
			var id *uuid.UUID
			if err = tx.QueryRow(f.ctx, `SELECT state,actual_enrolment_id FROM mdm_ade_enrolment_bridges WHERE challenge_sha256=$1`, f.challenge[:]).Scan(&state, &id); err != nil {
				t.Fatal(err)
			}
			if state != "checked-out" || id != nil {
				t.Fatal("checkout fabricated activation UUID")
			}
		})
	}
}
