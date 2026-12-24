//go:build brewmdm_ade_fixture

// Synthetic MachineInfo comes from tools/adefixture, verified through machineinfo.NewFixtureVerifier.
// Run with -tags=http2legacy,brewmdm_ade_fixture; the gate compiles this file but does not run its tests.
package enrol

import (
	"bytes"
	"context"
	"crypto/x509"
	"testing"
	"time"
)

type issuerOutputSigner func(context.Context, []byte) ([]byte, error)

func (s issuerOutputSigner) Sign(ctx context.Context, p []byte) ([]byte, error) { return s(ctx, p) }

// Real Verify and native/core reservation are exercised for every case. Only
// the signing collaborator's returned bytes are faulty; no fake claims or
// preseeded positive issuer reservation supplies permission.
func TestADEIssuerFixtureSigningExpiry(t *testing.T) {
	t.Parallel()
	f := newIssuerFixture(t)
	claims := f.claims(t, "valid.cms")
	certificate, key := certificateAuthority(t, time.Now(), time.Now().Add(5*time.Second))
	f.signer = &issuerTestSigner{authority: SCEPAuthority{Certificate: certificate, Root: certificate, Key: key}}
	f.config.SigningChain = []*x509.Certificate{certificate}
	var err error
	f.issuer, err = NewADEIssuer(f.pool, f.core, f.prep, f.v, f.config, f.signer, f.push)
	if err != nil {
		t.Fatal(err)
	}
	blocker, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(f.ctx) }()
	if _, err = blocker.Exec(f.ctx, `SELECT pg_advisory_xact_lock(84119001)`); err != nil {
		t.Fatal(err)
	}
	if _, err = f.h.MigrationPool().Exec(f.ctx, `CREATE FUNCTION issuer_signing_wait() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock(84119001); RETURN NULL; END $$; CREATE CONSTRAINT TRIGGER issuer_signing_wait AFTER INSERT ON mdm_ade_bridge_admissions DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION issuer_signing_wait()`); err != nil {
		t.Fatal(err)
	}
	var pid int
	if err = f.pool.QueryRow(f.ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	type result struct {
		p   Profile
		err error
	}
	done := make(chan result, 1)
	go func() { p, _, err := f.issuer.Issue(f.ctx, claims); done <- result{p, err} }()
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		if err = f.h.AdminPool().QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND wait_event_type='Lock' AND query ILIKE '%SET CONSTRAINTS ALL IMMEDIATE%')`, pid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case r := <-done:
			t.Fatalf("issuance did not reach signing-expiry wait: %v", r.err)
		case <-timer.C:
			t.Fatal("signing-expiry constraint flush wait not observed")
		case <-ticker.C:
		}
	}
	if !time.Now().Before(certificate.NotAfter) {
		t.Fatal("signing certificate already expired before observed wait")
	}
	for time.Now().Before(certificate.NotAfter) {
		select {
		case <-f.ctx.Done():
			t.Fatal(f.ctx.Err())
		case <-ticker.C:
		}
	}
	if err = blocker.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		defer clear(r.p.Payload)
		defer clear(r.p.Signed)
		if r.err == nil || len(r.p.Payload) != 0 || len(r.p.Signed) != 0 {
			t.Error("expired signing certificate released a profile")
		}
	case <-f.ctx.Done():
		t.Fatal(f.ctx.Err())
	}
	assertNoIssuerRows(t, f)
}

func TestADEIssuerFixtureDeliveredCMS(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"stale", "foreign", "truncated", "non-CMS", "wrong-payload", "invalid-signature", "valid"} {
		t.Run(mode, func(t *testing.T) {
			f := newIssuerFixture(t)
			foreign := &issuerTestSigner{authority: hierarchyFixture(t, 1)}
			staleConfig := f.config
			staleConfig.Issuance = fixtureConfig(t).Issuance
			stale, err := Generate(f.ctx, staleConfig, f.signer)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(stale.Payload)
			defer clear(stale.Signed)
			called := false
			signer := issuerOutputSigner(func(ctx context.Context, payload []byte) ([]byte, error) {
				called = true
				switch mode {
				case "stale":
					return bytes.Clone(stale.Signed), nil
				case "foreign":
					return foreign.Sign(ctx, payload)
				case "non-CMS":
					return []byte("not a signed enrollment profile"), nil
				case "wrong-payload":
					return f.signer.Sign(ctx, append(bytes.Clone(payload), '\n'))
				}
				signed, e := f.signer.Sign(ctx, payload)
				if e != nil {
					return nil, e
				}
				switch mode {
				case "truncated":
					signed = signed[:len(signed)/2]
				case "invalid-signature":
					signed[len(signed)-1] ^= 1
				}
				return signed, nil
			})
			issuer, err := NewADEIssuer(f.pool, f.core, f.prep, f.v, f.config, signer, f.push)
			if err != nil {
				t.Fatal(err)
			}
			p, _, err := issuer.Issue(f.ctx, f.claims(t, "valid.cms"))
			defer clear(p.Payload)
			defer clear(p.Signed)
			if !called {
				t.Fatal("signer fault was not reached")
			}
			if mode == "valid" {
				if err != nil {
					t.Fatal(err)
				}
				assertIssuerOutput(t, f, p)
				return
			}
			if err == nil || len(p.Payload) != 0 || len(p.Signed) != 0 {
				t.Errorf("invalid delivered CMS committed/released: mode=%s err=%v payload=%d signed=%d", mode, err, len(p.Payload), len(p.Signed))
			}
			assertNoIssuerRows(t, f)
		})
	}
}
