package enrol

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// seedActiveIssuer stores an active external issuer. Its connection is never
// opened here: these tests start after the operator's CA has answered.
func seedActiveIssuer(t *testing.T, f *identityFixture) uuid.UUID {
	t.Helper()
	issuer, owner := uuid.New(), uuid.New()
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_enrolment_issuers(id,kind,state,display_name,url_scheme,url_host,
 connection_dek_generation,connection_aad_version,connection_nonce,connection_ciphertext,connection_tag,
 trust_anchor_der,trust_anchor_sha256,trust_not_after,saved_by_user_id,saved_at,activated_by_user_id,activated_at)
VALUES($1,'external-scep','active','Fixture CA','https','ca.example.test',1,1,decode(repeat('00',12),'hex'),'\x01',decode(repeat('00',16),'hex'),
 '\x01',decode(repeat('00',32),'hex'),clock_timestamp()+interval '1 year',$2,clock_timestamp(),$2,clock_timestamp())`, issuer, owner); err != nil {
		t.Fatal(err)
	}
	return issuer
}

func (f *identityFixture) recordedUnder(t *testing.T, certificate *x509.Certificate, issuer uuid.UUID) bool {
	t.Helper()
	digest := sha256.Sum256(certificate.Raw)
	var identity, fact int
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM mdm_scep_identities i JOIN mdm_issued_profile_identities p USING(certificate_sha256) WHERE i.certificate_sha256=$1 AND i.issuer_id=$2),
 (SELECT count(*) FROM audit_events WHERE event_type='mdm.enrolment.external-identity-issued' AND subject_id=$2 AND data->>'certificateSha256'=encode($1,'hex'))`, digest[:], issuer).Scan(&identity, &fact); err != nil {
		t.Fatal(err)
	}
	if identity != fact {
		t.Fatalf("identities=%d and issuance facts=%d disagree", identity, fact)
	}
	return identity == 1
}

// The production identity store is the automated-enrolment one. It records a
// certificate from the operator's CA with the same checks as its own, for a
// profile delivered by automated enrolment and for one an Owner issued.
func TestProductionStoreRecordsAnExternalIdentityUnderItsIssuer(t *testing.T) {
	t.Parallel()
	f := newIdentityFixture(t)
	issuer := seedActiveIssuer(t, f)

	t.Run("a profile delivered by automated enrolment", func(t *testing.T) {
		if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_scep_challenges SET protocol='scep-external',issuer_id=$2 WHERE digest=$1`, f.digest[:], issuer); err != nil {
			t.Fatal(err)
		}
		certificate, err := f.authority.issue(certificateRequest(t, f.clientKey, "managed-device", f.challenge))
		if err != nil {
			t.Fatal(err)
		}
		for name, reserved := range map[string]tokenIssuer{"the built-in CA": {}, "another issuer": {external: uuid.New()}} {
			if accepted, err := f.store.consumeADE(f.ctx, f.challenge, certificate, nil, reserved); accepted || !errors.Is(err, ErrIdentityRefused) {
				t.Fatalf("%s consumed the token: %t, %v", name, accepted, err)
			}
		}
		if f.recordedUnder(t, certificate, issuer) {
			t.Fatal("a refused attempt recorded an identity")
		}
		if accepted, err := f.store.consumeADE(f.ctx, f.challenge, certificate, nil, tokenIssuer{external: issuer}); err != nil || !accepted {
			t.Fatalf("external identity refused: %t, %v", accepted, err)
		}
		if !f.recordedUnder(t, certificate, issuer) {
			t.Fatal("the identity is not recorded under its issuer")
		}
	})

	t.Run("a profile an Owner issued", func(t *testing.T) {
		tx, err := f.pool.Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(f.ctx) }()
		reserver := &fixedReserver{reservation: ExternalReservation{IssuerID: issuer, CAChallenge: externalTestChallenge}, active: true}
		issuance, _, err := reserveProfileIssuanceWith(f.ctx, tx, AccessRights, time.Now(), "scep", false, reserver)
		if err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
		// The CA's clock runs two minutes ahead, inside what the relay allows.
		certificate := selfSignedCertificate(t, time.Now().Add(time.Hour+2*time.Minute), f.clientKey, issuance.challenge)
		if accepted, err := f.store.ConsumeAndRecordExternal(f.ctx, strings.ToUpper(issuance.challenge)+"g", issuer, certificate); accepted || err != nil {
			t.Fatalf("a malformed token was accepted: %t, %v", accepted, err)
		}
		if accepted, err := f.store.ConsumeAndRecordExternal(f.ctx, issuance.challenge, issuer, certificate); err != nil || !accepted {
			t.Fatalf("external identity refused: %t, %v", accepted, err)
		}
		if !f.recordedUnder(t, certificate, issuer) {
			t.Fatal("the identity is not recorded under its issuer")
		}
		if accepted, _ := f.store.ConsumeAndRecordExternal(f.ctx, issuance.challenge, issuer, certificate); accepted {
			t.Fatal("a spent token was accepted again")
		}
	})
}

// recordWhileRetiring starts recording a certificate while the retirement of
// its issuer is still uncommitted, then commits the retirement. The recording
// must wait for it: a check that only read the issuer would still see it
// active.
func (f *identityFixture) recordWhileRetiring(t *testing.T, issuer uuid.UUID, record func() (bool, error)) (bool, error) {
	t.Helper()
	retirement, err := f.h.MigrationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = retirement.Rollback(f.ctx) }()
	if _, err := retirement.Exec(f.ctx, `UPDATE mdm_enrolment_issuers SET state='retired',retired_by_user_id=$2,retired_at=clock_timestamp() WHERE id=$1`, issuer, uuid.New()); err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		accepted bool
		err      error
	}
	recorded := make(chan outcome, 1)
	go func() {
		accepted, err := record()
		recorded <- outcome{accepted, err}
	}()
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
	for waiting := false; !waiting; {
		select {
		case result := <-recorded:
			t.Fatalf("the recording did not wait for the issuer's retirement: accepted=%t, %v", result.accepted, result.err)
		case <-f.ctx.Done():
			t.Fatal(f.ctx.Err())
		case <-poll.C:
			if err := f.h.AdminPool().QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1::int=ANY(pg_blocking_pids(pid)))`, int64(retirement.Conn().PgConn().PID())).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := retirement.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	result := <-recorded
	return result.accepted, result.err
}

// An issuer that is switched off or replaced after its CA answered, and before
// the certificate is recorded, gives the device no identity. The token is not
// spent.
func TestACertificateFromAnIssuerRetiredMidRequestIsNotRecorded(t *testing.T) {
	t.Parallel()
	f := newIdentityFixture(t)
	type recording func(context.Context, string, uuid.UUID, *x509.Certificate) (bool, error)
	automated := func(ctx context.Context, token string, issuer uuid.UUID, certificate *x509.Certificate) (bool, error) {
		return f.store.consumeADE(ctx, token, certificate, nil, tokenIssuer{external: issuer})
	}
	for _, row := range []struct {
		name      string
		delivered bool
		record    recording
	}{
		{"a profile delivered by automated enrolment", true, automated},
		{"a profile an Owner issued", false, f.store.ConsumeAndRecordExternal},
		{"a server without automated enrolment", false, NewPostgresIdentityStore(f.pool).ConsumeAndRecordExternal},
	} {
		t.Run(row.name, func(t *testing.T) {
			issuer := seedActiveIssuer(t, f)
			t.Cleanup(func() {
				// One issuer is active at a time, so a failed row must not hold the next one up.
				if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_enrolment_issuers SET state='retired',retired_by_user_id=$2,retired_at=clock_timestamp() WHERE id=$1 AND state='active'`, issuer, uuid.New()); err != nil {
					t.Error(err)
				}
			})
			token := f.challenge
			var certificate *x509.Certificate
			if row.delivered {
				if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_scep_challenges SET protocol='scep-external',issuer_id=$2 WHERE digest=$1`, f.digest[:], issuer); err != nil {
					t.Fatal(err)
				}
				var err error
				if certificate, err = f.authority.issue(certificateRequest(t, f.clientKey, "managed-device", token)); err != nil {
					t.Fatal(err)
				}
			} else {
				token = f.reserveExternal(t, issuer)
				certificate = selfSignedCertificate(t, time.Now(), f.clientKey, token)
			}

			accepted, err := f.recordWhileRetiring(t, issuer, func() (bool, error) { return row.record(f.ctx, token, issuer, certificate) })
			if accepted || err != nil {
				t.Fatalf("a certificate from an issuer retired meanwhile: accepted=%t, %v", accepted, err)
			}
			if accepted, err := row.record(f.ctx, token, issuer, certificate); accepted || err != nil {
				t.Fatalf("a certificate from a retired issuer: accepted=%t, %v", accepted, err)
			}
			if f.recordedUnder(t, certificate, issuer) {
				t.Fatal("a refused certificate is in the identity ledger")
			}
			digest := sha256.Sum256([]byte(token))
			var unspent bool
			if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT consumed_at IS NULL FROM mdm_scep_challenges WHERE digest=$1`, digest[:]).Scan(&unspent); err != nil || !unspent {
				t.Fatalf("the refusal spent the token: %v", err)
			}
		})
	}
}

// reserveExternal reserves a profile an Owner issues for this issuer.
func (f *identityFixture) reserveExternal(t *testing.T, issuer uuid.UUID) string {
	t.Helper()
	tx, err := f.pool.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	reserver := &fixedReserver{reservation: ExternalReservation{IssuerID: issuer, CAChallenge: externalTestChallenge}, active: true}
	issuance, _, err := reserveProfileIssuanceWith(f.ctx, tx, AccessRights, time.Now(), "scep", false, reserver)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	return issuance.challenge
}
