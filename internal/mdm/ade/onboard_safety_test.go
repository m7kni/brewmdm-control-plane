package ade

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Hold the actual shared domain lock until an exchange guard is observed waiting
// on it, then until PostgreSQL's clock passes the exact sealed deadline. This
// observes service ordering, not a callback-only/client-only expiry proxy.
func contendPastDeadline(ctx context.Context, f *onboardFixture, cutoff time.Time, guard func(context.Context) error) error {
	blocker, err := f.h.ApplicationPool().Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = blocker.Rollback(ctx) }()
	if err = lockADEOnboarding(ctx, blocker); err != nil {
		return err
	}
	released := make(chan error, 1)
	go func() {
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		waiting := false
		for {
			var seen bool
			var now time.Time
			e := f.h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event='advisory' AND query LIKE '%pg_advisory_xact_lock(248159)%'),clock_timestamp()`).Scan(&seen, &now)
			if e != nil {
				released <- e
				return
			}
			if seen {
				waiting = true
			}
			if waiting && !now.Before(cutoff) {
				released <- blocker.Commit(ctx)
				return
			}
			select {
			case <-ctx.Done():
				released <- fmt.Errorf("contention was not observed before deadline: %w", ctx.Err())
				return
			case <-ticker.C:
			}
		}
	}()
	denied := guard(ctx)
	if e := <-released; e != nil {
		return e
	}
	return denied
}

func TestADEOnboardingExactDeadlineDuringGuardContention(t *testing.T) {
	for _, deadline := range []string{"token", "candidate"} {
		for denyAt := 1; denyAt <= 4; denyAt++ {
			t.Run(fmt.Sprintf("%s/exchange%d", deadline, denyAt), func(t *testing.T) {
				f := newOnboardFixture(t)
				start := startInitial(t, f)
				ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
				defer cancel()
				var now time.Time
				err := f.h.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now)
				if err != nil {
					t.Fatal(err)
				}
				now = now.UTC()
				cutoff := now.Add(3 * time.Second).Truncate(time.Second).Add(123456789 * time.Nanosecond)
				expiry := cutoff
				if deadline == "candidate" {
					expiry = now.Add(time.Hour)
				}
				raw := constructedADEToken(t, expiry)
				defer clear(raw)
				var candidateID *string
				if deadline == "candidate" {
					// A valid ceremony started fifteen minutes earlier; no lifetime is
					// shortened or deadline extended in the reader under test.
					tx, e := f.h.MigrationPool().Begin(ctx)
					if e != nil {
						t.Fatal(e)
					}
					defer func() { _ = tx.Rollback(ctx) }()
					repo, e := newOnboardingRepository(ctx, tx, f.manager)
					if e != nil {
						t.Fatal(e)
					}
					intent, _, e := repo.head(ctx, false)
					if e != nil {
						t.Fatal(e)
					}
					verified := cutoff.Add(-time.Duration(f.service.limits.CandidateSeconds) * time.Second)
					intent.CreatedAt = verified.Add(-time.Second)
					encoded, e := marshalOnboarding(intent)
					if e != nil {
						t.Fatal(e)
					}
					sealed, e := f.manager.SealADEOnboardingState(ctx, intent.RecordID, encoded)
					clear(encoded)
					if e != nil {
						t.Fatal(e)
					}
					if _, e = tx.Exec(ctx, `UPDATE mdm_ade_onboarding_records SET dek_generation=$2,aad_version=$3,nonce=$4,ciphertext=$5,tag=$6 WHERE record_id=$1`, intent.RecordID, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag); e != nil {
						t.Fatal(e)
					}
					id := uuid.NewString()
					p := onboardingCandidate{1, id, repo.instance, start.SessionID, intent.RecordID, intent.KeyID, nil, intent.CertificateDigest, digest([]byte("constructed upload")), raw, onboardingAccount(f.account), expiry, verified, cutoff, operationDigest("validate", uuid.NewString())}
					if e = insertOnboardingCandidate(ctx, tx, f.manager, p); e != nil {
						t.Fatal(e)
					}
					if e = tx.Commit(ctx); e != nil {
						t.Fatal(e)
					}
					candidateID = &id
					if err = f.service.authorized(ctx, f.owner, func(tx pgx.Tx, _ time.Time, _ *credentialOperation) error {
						r, e := newOnboardingRepository(ctx, tx, f.manager)
						if e != nil {
							return e
						}
						i, _, e := r.head(ctx, false)
						if e != nil {
							return e
						}
						p, e := r.candidate(ctx, id, *i)
						clear(p.Token)
						return e
					}); err != nil {
						t.Fatalf("constructed historical candidate is not authentic: %v", err)
					}
				}
				guards, dispatched := 0, 0
				f.service.config.VerifyCandidateAccount = NewOnboardingAccountVerifier(ClientConfig{
					UserAgent: "BrewMDM local deadline evidence",
					Transport: fixtureTransport(func(r *http.Request) (*http.Response, error) {
						if r.URL.Host != "mdmenrollment.apple.com" || r.URL.Scheme != "https" || r.Method != "GET" {
							t.Fatal("outside intercepted provider")
						}
						dispatched++
						switch dispatched {
						case 1, 3:
							if r.URL.Path != "/session" {
								t.Fatal("expected session")
							}
							return response(200, `{"auth_session_token":"CONSTRUCTED-SESSION"}`, ""), nil
						case 2:
							if r.URL.Path != "/account" {
								t.Fatal("expected account")
							}
							return response(401, `{}`, ""), nil
						default:
							return response(200, `{"server_uuid":"opaque-server","server_name":"synthetic server","admin_id":"synthetic account"}`, ""), nil
						}
					}),
				}, func(c ClientConfig, guard func(context.Context) error) ClientConfig {
					c.BeforeExchange = func(ctx context.Context) error {
						guards++
						if guards == denyAt {
							err := contendPastDeadline(ctx, f, cutoff, guard)
							t.Logf("contended guard outcome: %v", err)
							return err
						}
						err := guard(ctx)
						if err != nil {
							t.Logf("pre-contention guard %d outcome: %v", guards, err)
						}
						return err
					}
					return c
				})
				before := custodyCount(t, f)
				_, err = f.service.verifyAccount(ctx, f.owner, start.SessionID, raw, expiry, candidateID, nil)
				if !errors.Is(err, ErrOnboardingStale) {
					t.Fatalf("exact %s deadline during guard work admitted or denial lost: %v (guards=%d dispatch=%d)", deadline, err, guards, dispatched)
				}
				if guards != denyAt || dispatched != denyAt-1 || custodyCount(t, f) != before {
					t.Fatalf("subsequent transport/custody after expiry: guards=%d dispatch=%d", guards, dispatched)
				}
			})
		}
	}
}

func abandonEffects(t *testing.T, f *onboardFixture) string {
	t.Helper()
	var effects string
	err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT jsonb_build_array((SELECT count(*) FROM mdm_ade_onboarding_records),(SELECT row_to_json(h) FROM mdm_ade_onboarding_head h WHERE singleton),(SELECT count(*) FROM audit_events),(SELECT count(*) FROM outbox_events))::text`).Scan(&effects)
	if err != nil {
		t.Fatal(err)
	}
	return effects
}

func TestADEOnboardingAbandonAuthenticatesCurrentCustody(t *testing.T) {
	for name, sql := range map[string]string{
		"ciphertext":         `UPDATE mdm_ade_token_custody SET ciphertext=decode('01','hex')`,
		"expiry-projection":  `UPDATE mdm_instance_credentials SET expires_at=expires_at+interval '1 microsecond' WHERE credential_kind='ade-token'`,
		"server-projection":  `UPDATE mdm_instance_credentials SET server_uuid='tampered-server' WHERE credential_kind='ade-token'`,
		"non-key-provenance": `UPDATE mdm_ade_onboarding_candidates SET ciphertext=decode('01','hex')`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newOnboardFixture(t)
			initial := startInitial(t, f)
			p, upload := validatedCandidate(t, f, initial, time.Now().UTC().Add(time.Hour))
			defer clear(upload)
			activatePreview(t, f, initial, p, uuid.NewString())
			renew, err := f.service.Start(t.Context(), f.owner, OnboardingStartRequest{Mode: "renew"}, uuid.NewString())
			if err != nil {
				t.Fatal(err)
			}
			if _, err = f.h.MigrationPool().Exec(t.Context(), sql); err != nil {
				t.Fatal(err)
			}
			before, calls := abandonEffects(t, f), f.calls
			err = f.service.Abandon(t.Context(), f.owner, renew.SessionID, OnboardingAbandonRequest{renew.BaseVersion, true}, uuid.NewString())
			if !errors.Is(err, ErrCustodyUnavailable) {
				t.Fatalf("unauthenticated current custody allowed terminal abandonment: %v", err)
			}
			if abandonEffects(t, f) != before || f.calls != calls {
				t.Fatal("corrupt custody produced receipt/head/audit/outbox/provider effects")
			}
		})
	}
}

func TestADEOnboardingAbandonAllowsAuthenticStaleBase(t *testing.T) {
	f := newOnboardFixture(t)
	raw := constructedADEToken(t, time.Now().UTC().Add(time.Hour))
	defer clear(raw)
	if err := f.service.custody.Import(t.Context(), raw, "", custodyAccountFixture(t, f.account.ServerUUID, time.Now, nil)); err != nil {
		t.Fatal(err)
	}
	start, err := f.service.Start(t.Context(), f.owner, OnboardingStartRequest{Mode: "adopt-instance-key"}, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	preview, upload := validatedCandidate(t, f, start, time.Now().UTC().Add(2*time.Hour))
	defer clear(upload)
	// Simulate an independently installed authentic version, not corrupted or
	// missing ciphertext. This is not a host-import bypass path.
	tx, err := f.h.MigrationPool().Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	old := CredentialCoordinates{TokenCustodyReference, *start.BaseVersion}
	fixtureCustody, err := NewPostgresTokenCustody(f.h.ApplicationPool(), f.manager)
	if err != nil {
		t.Fatal(err)
	}
	b, err := fixtureCustody.loadBindingEnvelopeFrom(t.Context(), tx, old)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(b.Token)
	encoded, err := marshalOnboarding(b)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(encoded)
	id := uuid.NewString()
	sealed, err := f.manager.SealMDMADEToken(t.Context(), id, encoded)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(t.Context(), `INSERT INTO mdm_ade_token_custody(custody_id,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,$2,$3,$4,$5,$6)`, id, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(t.Context(), `UPDATE mdm_instance_credentials SET secret_version_locator=$1 WHERE credential_kind='ade-token'`, id); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	count, calls := custodyCount(t, f), f.calls
	if _, err = f.service.Validate(t.Context(), f.owner, start.SessionID, upload, uuid.NewString()); !errors.Is(err, ErrOnboardingStale) {
		t.Fatal("stale-base validation admitted")
	}
	if err = f.service.Activate(t.Context(), f.owner, start.SessionID, OnboardingActivateRequest{preview.CandidateID, preview.ServerUUID, preview.AccountHintChanged}, uuid.NewString()); !errors.Is(err, ErrOnboardingStale) {
		t.Fatal("stale-base activation admitted")
	}
	if custodyCount(t, f) != count || f.calls != calls {
		t.Fatal("stale base reached provider/custody")
	}
	if err = f.service.Abandon(t.Context(), f.owner, start.SessionID, OnboardingAbandonRequest{start.BaseVersion, true}, uuid.NewString()); err != nil {
		t.Fatalf("authentic stale base must remain abandonable: %v", err)
	}
	if custodyCount(t, f) != count+1 || f.calls != calls {
		t.Fatal("abandon destroyed custody or contacted provider")
	}
}
