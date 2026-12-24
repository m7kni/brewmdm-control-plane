package ade

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

func TestADEOnboardingLifetimeDebit(t *testing.T) {
	f := newOnboardFixture(t)
	ctx := t.Context()
	pool := f.h.ApplicationPool()
	otherPool, err := pgxpool.NewWithConfig(ctx, pool.Config())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(otherPool.Close)
	// Only the custody authentication output is synthetic. The admission still
	// compares the exact PostgreSQL transcript and checks Owner authority.
	instance := f.service.config.Preparation.instance
	var parserCalls, verifierCalls atomic.Int32
	verifier := func(context.Context, []byte, CredentialCoordinates, func(context.Context) error) (AccountIdentity, error) {
		verifierCalls.Add(1)
		return AccountIdentity{}, ErrOnboardingProviderUnavailable
	}
	worker := func(p *pgxpool.Pool) *OnboardingService {
		t.Helper()
		preparation, err := NewCredentialPreparation(p, f.service.config.Preparation.factory, instance)
		if err != nil {
			t.Fatal(err)
		}
		s, err := NewOnboardingService(OnboardingConfig{Enabled: true, Pool: p, Preparation: preparation, VerifyCandidateAccount: verifier})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	// Rows are opaque placeholders; no ADE key, upload encoding or provider
	// exchange is needed to drive the actual pre-parser boundary.
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	newKey := func() onboardingKeyPayload {
		t.Helper()
		id := uuid.NewString()
		exec(`INSERT INTO mdm_ade_onboarding_key_custody(key_id,dek_generation,aad_version,nonce,ciphertext,tag,created_at)
			VALUES($1,1,1,decode(repeat('00',12),'hex'),decode('00','hex'),decode(repeat('00',16),'hex'),clock_timestamp())`, id)
		return onboardingKeyPayload{KeyID: id, InstanceID: instance, CertificateDigest: digest([]byte(id)), PublicKeyDigest: digest([]byte("public:" + id))}
	}
	newSession := func(prior string, key onboardingKeyPayload) onboardingIntent {
		t.Helper()
		if prior != "" {
			exec(`INSERT INTO mdm_ade_onboarding_records(record_id,record_kind,intent_id,operation_digest,dek_generation,aad_version,nonce,ciphertext,tag)
				VALUES($1,'terminal',$2,$3,1,1,decode(repeat('00',12),'hex'),decode('00','hex'),decode(repeat('00',16),'hex'))`, uuid.NewString(), prior, digest([]byte("terminal:"+prior)))
		}
		id := uuid.NewString()
		exec(`INSERT INTO mdm_ade_onboarding_records(record_id,record_kind,intent_id,operation_digest,dek_generation,aad_version,nonce,ciphertext,tag)
			VALUES($1,'intent',$1,$2,1,1,decode(repeat('00',12),'hex'),decode('00','hex'),decode(repeat('00',16),'hex'))`, id, digest([]byte("intent:"+id)))
		exec(`INSERT INTO mdm_ade_onboarding_head(singleton,intent_id) VALUES(true,$1)
			ON CONFLICT (singleton) DO UPDATE SET intent_id=EXCLUDED.intent_id,terminal_id=NULL`, id)
		return onboardingIntent{RecordID: id, SessionID: uuid.NewString(), InstanceID: instance, Mode: "initial", KeyID: key.KeyID, CertificateDigest: key.CertificateDigest}
	}
	readDebit := func(ctx context.Context, key string) (int, error) {
		var n int
		err := f.h.AdminPool().QueryRow(ctx, `SELECT count(*) FROM mdm_ade_onboarding_attempts WHERE validate_key_id=$1`, key).Scan(&n)
		return n, err
	}
	assertDebit := func(key string, want int) {
		t.Helper()
		if got, err := readDebit(ctx, key); err != nil || got != want {
			t.Fatalf("committed debits = %d, want %d (read error: %v)", got, want, err)
		}
	}
	type commitFunc = func(pgx.Tx, context.Context) error
	call := func(s *OnboardingService, owner auth.Session, sessionID string, intent onboardingIntent, key onboardingKeyPayload, commit commitFunc, wantDebit int, reachVerifier bool) error {
		boundary := validationBoundary{
			prepare: func(ctx context.Context) (*PreparedCredential, error) {
				b, err := fetchCredentialBundle(ctx, s.config.Pool)
				if err != nil {
					return nil, err
				}
				p := &PreparedCredential{}
				p.state = &preparedCredentialState{owner: p, preparation: s.config.Preparation, ctx: ctx, purpose: credentialCeremony, bundle: b, view: credentialView{
					keys:    map[string]authenticatedValue[onboardingKeyPayload]{key.KeyID: {value: key}},
					intents: map[string]authenticatedValue[onboardingIntent]{intent.RecordID: {value: intent}},
				}}
				return p, nil
			},
			commit: commit,
			parse: func(ctx context.Context, _ auth.Session, _ string, _ []byte, snap onboardingSnapshot, bound onboardingKeyPayload) ([]byte, time.Time, error) {
				parserCalls.Add(1)
				n, err := readDebit(ctx, key.KeyID)
				if err != nil || n != wantDebit || bound.KeyID != key.KeyID || snap.intent.RecordID != intent.RecordID {
					return nil, time.Time{}, fmt.Errorf("parser reached without the expected committed key debit: got %d, want %d (read error %w)", n, wantDebit, err)
				}
				if reachVerifier {
					return []byte("inert parsed result"), snap.repo.prepared.state.bundle.observed.Add(time.Hour), nil
				}
				return nil, time.Time{}, ErrOnboardingUploadInvalid
			},
		}
		_, err := s.validate(ctx, owner, sessionID, []byte("inert upload"), uuid.NewString(), boundary)
		return err
	}
	first := worker(pool)
	key := newKey()
	i := newSession("", key)
	for n := 1; n <= 4; n++ {
		if err := call(first, f.owner, i.SessionID, i, key, pgx.Tx.Commit, n, false); !errors.Is(err, ErrOnboardingUploadInvalid) {
			t.Fatalf("admitted parser refusal %d: %v", n, err)
		}
	}
	// A successor session retains the same key, as renewal does. Recreate the
	// service independently; neither its process state nor the session owns the cap.
	i = newSession(i.RecordID, key)
	second := worker(otherPool)
	for n := 5; n <= 7; n++ {
		if err := call(second, f.owner, i.SessionID, i, key, pgx.Tx.Commit, n, false); !errors.Is(err, ErrOnboardingUploadInvalid) {
			t.Fatalf("same-key successor refusal %d: %v", n, err)
		}
	}
	ready := make(chan struct{})
	results := make(chan error, 2)
	for _, s := range []*OnboardingService{first, second} {
		go func() {
			<-ready
			results <- call(s, f.owner, i.SessionID, i, key, pgx.Tx.Commit, 8, false)
		}()
	}
	close(ready)
	var parsed, exhausted int
	for range 2 {
		switch err := <-results; {
		case errors.Is(err, ErrOnboardingUploadInvalid):
			parsed++
		case errors.Is(err, ErrOnboardingRateLimited):
			exhausted++
		default:
			t.Fatalf("competing validation: %v", err)
		}
	}
	if parsed != 1 || exhausted != 1 || parserCalls.Load() != 8 || verifierCalls.Load() != 0 {
		t.Fatal("competing workers did not share one remaining credit")
	}
	assertDebit(key.KeyID, 8)
	i = newSession(i.RecordID, key)
	if err := call(worker(pool), f.owner, i.SessionID, i, key, pgx.Tx.Commit, 8, true); !errors.Is(err, ErrOnboardingRateLimited) {
		t.Fatalf("exhausted retained key after restart and new session: %v", err)
	}
	assertDebit(key.KeyID, 8)

	rotated := newKey()
	i = newSession(i.RecordID, rotated)
	commitResultLost := errors.New("synthetic unconfirmed commit")
	for _, tc := range []struct {
		name   string
		finish commitFunc
		want   int
	}{
		{"rollback", pgx.Tx.Rollback, 0},
		{"acknowledgement-lost", pgx.Tx.Commit, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			finish := func(tx pgx.Tx, ctx context.Context) error {
				if err := tc.finish(tx, ctx); err != nil {
					return err
				}
				return commitResultLost
			}
			if err := call(second, f.owner, i.SessionID, i, rotated, finish, 0, true); !errors.Is(err, ErrCustodyUnavailable) {
				t.Fatalf("failed or ambiguous debit was not refused: %v", err)
			}
			assertDebit(rotated.KeyID, tc.want)
			if parserCalls.Load() != 8 || verifierCalls.Load() != 0 {
				t.Fatal("failed or uncertain debit reached upload processing")
			}
		})
	}
	if err := call(first, auth.Session{}, i.SessionID, i, rotated, pgx.Tx.Commit, 0, true); !errors.Is(err, ErrOnboardingForbidden) {
		t.Fatalf("unauthorised attempt: %v", err)
	}
	if err := call(first, f.owner, uuid.NewString(), i, rotated, pgx.Tx.Commit, 0, true); !errors.Is(err, ErrOnboardingStale) {
		t.Fatalf("non-pending session attempt: %v", err)
	}
	assertDebit(rotated.KeyID, 1)
	incompatible := worker(pool)
	incompatible.limits.ValidationsPerKey++
	if err := call(incompatible, f.owner, i.SessionID, i, rotated, pgx.Tx.Commit, 0, true); !errors.Is(err, ErrCustodyUnavailable) {
		t.Fatalf("incompatible policy was not refused: %v", err)
	}
	assertDebit(rotated.KeyID, 1)
	if err := call(first, f.owner, i.SessionID, i, rotated, pgx.Tx.Commit, 2, true); !errors.Is(err, ErrOnboardingProviderUnavailable) {
		t.Fatalf("replacement key did not reach the inert verifier: %v", err)
	}
	assertDebit(rotated.KeyID, 2)
	func() {
		if err := acquireOnboardingJob(); err != nil {
			t.Fatal("cannot reserve the synthetic busy slot")
		}
		defer releaseOnboardingJob()
		if err := call(first, f.owner, i.SessionID, i, rotated, pgx.Tx.Commit, 3, true); !errors.Is(err, ErrOnboardingRateLimited) {
			t.Fatalf("busy validation: %v", err)
		}
	}()
	if parserCalls.Load() != 9 || verifierCalls.Load() != 1 {
		t.Fatal("negative inputs reached processing or the positive verifier control did not run")
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_ade_onboarding_attempts(attempt_kind,session_id) VALUES('validate',$1)`, i.SessionID); err == nil {
		t.Fatal("schema admitted an unkeyed Validate from an older worker")
	}
	if _, err := f.h.MigrationPool().Exec(ctx, `DELETE FROM mdm_ade_onboarding_attempts WHERE validate_key_id=$1`, rotated.KeyID); err == nil {
		t.Fatal("schema permitted a refund of a committed debit")
	}
	assertDebit(rotated.KeyID, 3)
}
