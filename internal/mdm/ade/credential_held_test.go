package ade

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type heldSQLTrace struct{ queries atomic.Int64 }

func (trace *heldSQLTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	trace.queries.Add(1)
	return ctx
}
func (*heldSQLTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

type heldUnboundedContext struct{ context.Context }

func (heldUnboundedContext) Deadline() (time.Time, bool) { return time.Time{}, false }

type heldPoisonContext struct {
	context.Context
	value any
}

func (heldPoisonContext) Deadline() (time.Time, bool) { panic("invalid context Deadline was invoked") }
func (heldPoisonContext) Err() error                  { panic("invalid context Err was invoked") }

func heldOneConnection(t *testing.T, f *onboardFixture, repeatableDefault bool) (*pgxpool.Pool, *CredentialPreparation, *heldSQLTrace) {
	t.Helper()
	trace := &heldSQLTrace{}
	config := f.h.ApplicationPool().Config()
	config.MaxConns = 1
	config.MinConns = 0
	config.ConnConfig.Tracer = trace
	if repeatableDefault {
		config.ConnConfig.RuntimeParams["default_transaction_isolation"] = "repeatable read"
	}
	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	original := f.service.config.Preparation
	preparation, err := NewCredentialPreparation(pool, original.factory, original.InstanceID())
	if err != nil {
		t.Fatal(err)
	}
	return pool, preparation, trace
}

func TestCredentialHeldNormalAndArgumentRefusals(t *testing.T) {
	f := newOnboardFixture(t)
	seedPreparedHostToken(t, f)
	pool, preparation, trace := heldOneConnection(t, f, false)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	p, err := preparation.Prepare(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ceremony, material, err := preparation.prepare(ctx, credentialMaterialSelection{})
	material.close()
	if err != nil {
		t.Fatal(err)
	}
	defer ceremony.Close()
	closed, err := preparation.Prepare(ctx)
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	valueContext := credentialInterfaceContext{ctx, 1}
	valueHandle, err := preparation.Prepare(valueContext)
	if err != nil {
		t.Fatal(err)
	}
	defer valueHandle.Close()
	canceled, stop := context.WithCancel(ctx)
	canceledValue, err := preparation.Prepare(canceled)
	if err != nil {
		stop()
		t.Fatal(err)
	}
	defer canceledValue.Close()
	stop()
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	if _, err = tx.Exec(ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	// Deliberately no initial CompareResources prefix. This positive is a raw
	// resource observation, NOT proof of held locks, actor or delivery rights.
	before := trace.queries.Load()
	if err = p.CompareHeldResources(ctx, tx); err != nil {
		t.Fatalf("original normal observation refused: %v", err)
	}
	if trace.queries.Load() == before {
		t.Fatal("positive did not execute the real SQL observation")
	}
	if err = valueHandle.CompareHeldResources(valueContext, tx); err != nil {
		t.Fatalf("genuine comparable value-context refused: %v", err)
	}
	copied := *p
	for _, tc := range []struct {
		name  string
		value *PreparedCredential
		ctx   context.Context
		tx    pgx.Tx
	}{
		{"nil", nil, ctx, tx}, {"zero", new(PreparedCredential), ctx, tx}, {"copy", &copied, ctx, tx}, {"closed", closed, ctx, tx}, {"ceremony", ceremony, ctx, tx}, {"canceled", canceledValue, canceled, tx}, {"nil-tx", p, ctx, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			queries := trace.queries.Load()
			if err := tc.value.CompareHeldResources(tc.ctx, tc.tx); !errors.Is(err, ErrCustodyUnavailable) {
				t.Fatalf("invalid argument was not refused: %v", err)
			}
			if trace.queries.Load() != queries {
				t.Fatal("invalid argument reached SQL")
			}
		})
	}
	var typedNilTx *pgxpool.Tx
	queries := trace.queries.Load()
	if p.CompareHeldResources(ctx, typedNilTx) == nil || trace.queries.Load() != queries {
		t.Fatal("typed-nil transaction was not refused before SQL")
	}
	wrong, wrongCancel := context.WithCancel(ctx)
	defer wrongCancel()
	t.Run("foreign-context", func(t *testing.T) {
		queries := trace.queries.Load()
		if p.CompareHeldResources(wrong, tx) == nil || trace.queries.Load() != queries {
			t.Fatal("foreign context admitted or reached SQL")
		}
	})
	// Only malformed values are injected into retained state below. A valid
	// foreign value is a caller-identity negative, not malformed retained state.
	var typedNil *credentialInterfaceContext
	contexts := []struct {
		name  string
		value context.Context
	}{
		{"nil", nil}, {"typed-nil", typedNil},
		{"direct-slice", nonComparableCredentialContext{ctx, []byte{1}}},
		{"interface-map", credentialInterfaceContext{ctx, map[string]int{"synthetic": 1}}},
		{"interface-function", credentialInterfaceContext{ctx, func() {}}},
		{"nested", credentialInterfaceContext{ctx, struct{ inner any }{[]byte{1}}}},
		{"before-methods", heldPoisonContext{ctx, []byte{1}}},
	}
	for _, tc := range contexts {
		t.Run("context-"+tc.name, func(t *testing.T) {
			queries := trace.queries.Load()
			if p.CompareHeldResources(tc.value, tx) == nil {
				t.Fatal("invalid supplied context admitted")
			}
			original := p.state.ctx
			defer func() { p.state.ctx = original }()
			p.state.ctx = tc.value
			if p.CompareHeldResources(ctx, tx) == nil || p.CompareHeldResources(tc.value, tx) == nil {
				t.Fatal("malformed retained context admitted")
			}
			if trace.queries.Load() != queries {
				t.Fatal("context refusal occurred after SQL")
			}
		})
	}
	t.Run("unbounded-original-value", func(t *testing.T) {
		unbounded := heldUnboundedContext{ctx}
		original := p.state.ctx
		defer func() { p.state.ctx = original }()
		p.state.ctx = unbounded
		queries := trace.queries.Load()
		if p.CompareHeldResources(unbounded, tx) == nil || trace.queries.Load() != queries {
			t.Fatal("unbounded original context admitted or reached SQL")
		}
	})
	t.Run("copied-preparer", func(t *testing.T) {
		copyPreparation := *preparation
		original := p.state.preparation
		defer func() { p.state.preparation = original }()
		p.state.preparation = &copyPreparation
		queries := trace.queries.Load()
		if p.CompareHeldResources(ctx, tx) == nil || trace.queries.Load() != queries {
			t.Fatal("copied preparer admitted or reached SQL")
		}
	})
	if err = p.CompareHeldResources(ctx, tx); err != nil {
		t.Fatal("refusal controls invalidated original handle")
	}
}

func TestCredentialHeldActualIsolation(t *testing.T) {
	f := newOnboardFixture(t)
	seedPreparedHostToken(t, f)
	pool, preparation, _ := heldOneConnection(t, f, true)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	p, err := preparation.Prepare(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	// The pool default is deliberately RR, but actual explicit RC must succeed.
	rc, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	if err = p.CompareHeldResources(ctx, rc); err != nil {
		_ = rc.Rollback(ctx)
		t.Fatal(err)
	}
	_ = rc.Rollback(ctx)
	rr, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rr.Rollback(t.Context()) }()
	var isolation string
	var before, after int
	if rr.QueryRow(ctx, `SHOW transaction_isolation`).Scan(&isolation) != nil || isolation != "repeatable read" {
		t.Fatal("actual RR default not established")
	}
	if rr.QueryRow(ctx, `SELECT count(*) FROM mdm_ade_token_custody`).Scan(&before) != nil {
		t.Fatal("prior RR snapshot missing")
	}
	if _, err = f.h.MigrationPool().Exec(ctx, `INSERT INTO mdm_ade_token_custody(custody_id,dek_generation,aad_version,nonce,ciphertext,tag) SELECT $1,dek_generation,aad_version,nonce,ciphertext,tag FROM mdm_ade_token_custody LIMIT 1`, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	if rr.QueryRow(ctx, `SELECT count(*) FROM mdm_ade_token_custody`).Scan(&after) != nil || before != after {
		t.Fatal("RR snapshot did not retain the earlier committed shape")
	}
	if err = p.CompareHeldResources(ctx, rr); !errors.Is(err, ErrCustodyUnavailable) {
		t.Fatalf("actual prior RR snapshot not refused: %v", err)
	}
	if rr.QueryRow(ctx, `SHOW transaction_isolation`).Scan(&isolation) != nil || isolation != "repeatable read" {
		t.Fatal("held entry changed or aborted caller isolation")
	}
	if err = rr.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	current, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = current.Rollback(ctx) }()
	if err = p.CompareHeldResources(ctx, current); !errors.Is(err, ErrStaleImport) {
		t.Fatalf("fresh RC did not see newly committed full-set choice: %v", err)
	}
}

func TestCredentialHeldOriginalTranscriptAfterFlush(t *testing.T) {
	for _, choice := range []string{"envelope-revision", "wrapping-version", "onboarding-head", "credential-projection", "key-dependency", "new-token-row", "new-terminal", "new-candidate", "new-replay-choice"} {
		t.Run(choice, func(t *testing.T) {
			f := newOnboardFixture(t)
			seedPreparedHostToken(t, f)
			start, err := f.service.Start(t.Context(), f.owner, OnboardingStartRequest{Mode: "adopt-instance-key"}, uuid.NewString())
			if err != nil {
				t.Fatal(err)
			}
			preview, upload := validatedCandidate(t, f, start, time.Now().UTC().Add(time.Hour))
			defer clear(upload)
			// Fixture preparation only, before any caller transaction/resource locks.
			repo, err := newOnboardingRepository(t.Context(), f.h.ApplicationPool(), f.manager)
			if err != nil {
				t.Fatal(err)
			}
			intent, _, err := repo.head(t.Context(), false)
			if err != nil {
				t.Fatal(err)
			}
			candidate, err := repo.candidate(t.Context(), preview.CandidateID, *intent)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(candidate.Token)
			var now time.Time
			if f.h.ApplicationPool().QueryRow(t.Context(), `SELECT clock_timestamp()`).Scan(&now) != nil {
				t.Fatal("DB time unavailable")
			}
			now = now.UTC()
			candidate.CandidateID = uuid.NewString()
			candidate.OperationDigest = operationDigest("validate", uuid.NewString())
			candidate.VerifiedAt = now
			candidate.Deadline = now.Add(time.Duration(f.service.limits.CandidateSeconds) * time.Second)
			candidateRaw, err := marshalOnboarding(candidate)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(candidateRaw)
			candidateSealed, err := f.manager.SealADEOnboardingCandidate(t.Context(), candidate.CandidateID, candidateRaw)
			if err != nil {
				t.Fatal(err)
			}
			terminal := onboardingTerminal{1, uuid.NewString(), repo.instance, "terminal", intent.RecordID, intent.SessionID, intent.Mode, "abandoned", intentBaseVersion(*intent), intent.KeyID, now, operationDigest("abandon", uuid.NewString()), nil, nil, nil, false}
			terminalRaw, err := marshalOnboarding(terminal)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(terminalRaw)
			terminalSealed, err := f.manager.SealADEOnboardingState(t.Context(), terminal.RecordID, terminalRaw)
			if err != nil {
				t.Fatal(err)
			}
			other := *intent
			other.RecordID = uuid.NewString()
			other.SessionID = uuid.NewString()
			other.OperationDigest = operationDigest("start", uuid.NewString())
			otherRaw, err := marshalOnboarding(other)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(otherRaw)
			otherSealed, err := f.manager.SealADEOnboardingState(t.Context(), other.RecordID, otherRaw)
			if err != nil {
				t.Fatal(err)
			}
			pool, preparation, _ := heldOneConnection(t, f, false)
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			p, err := preparation.Prepare(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(t.Context()) }()
			if _, err = tx.Exec(ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
				t.Fatal(err)
			}
			if err = p.CompareHeldResources(ctx, tx); err != nil {
				t.Fatal(err)
			}
			mutation, err := f.h.MigrationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = mutation.Rollback(ctx) }()
			switch choice {
			case "envelope-revision":
				_, err = mutation.Exec(ctx, `UPDATE instance_dek_envelopes SET envelope_revision=envelope_revision+1`)
			case "wrapping-version":
				_, err = mutation.Exec(ctx, `UPDATE instance_dek_envelopes SET wrapping_key_version=wrapping_key_version+1`)
			case "onboarding-head":
				_, err = mutation.Exec(ctx, `DELETE FROM mdm_ade_onboarding_head`)
			case "credential-projection":
				_, err = mutation.Exec(ctx, `UPDATE mdm_instance_credentials SET server_name='changed synthetic projection' WHERE credential_kind='ade-token'`)
			case "key-dependency":
				_, err = mutation.Exec(ctx, `UPDATE mdm_ade_onboarding_key_custody SET tag=decode(repeat('00',16),'hex') WHERE key_id=$1`, intent.KeyID)
			case "new-token-row":
				_, err = mutation.Exec(ctx, `INSERT INTO mdm_ade_token_custody(custody_id,dek_generation,aad_version,nonce,ciphertext,tag) SELECT $1,dek_generation,aad_version,nonce,ciphertext,tag FROM mdm_ade_token_custody LIMIT 1`, uuid.NewString())
			case "new-terminal":
				_, err = mutation.Exec(ctx, `INSERT INTO mdm_ade_onboarding_records(record_id,record_kind,intent_id,operation_digest,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,'terminal',$2,$3,$4,$5,$6,$7,$8)`, terminal.RecordID, intent.RecordID, terminal.OperationDigest, terminalSealed.DEKGeneration, terminalSealed.AADVersion, terminalSealed.Nonce, terminalSealed.Ciphertext, terminalSealed.Tag)
				if err == nil {
					_, err = mutation.Exec(ctx, `UPDATE mdm_ade_onboarding_head SET terminal_id=$1`, terminal.RecordID)
				}
			case "new-candidate":
				_, err = mutation.Exec(ctx, `INSERT INTO mdm_ade_onboarding_candidates(candidate_id,intent_id,operation_digest,dek_generation,aad_version,nonce,ciphertext,tag,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, candidate.CandidateID, candidate.IntentID, candidate.OperationDigest, candidateSealed.DEKGeneration, candidateSealed.AADVersion, candidateSealed.Nonce, candidateSealed.Ciphertext, candidateSealed.Tag, adeExpiryDatabaseProjection(candidate.VerifiedAt))
			case "new-replay-choice":
				_, err = mutation.Exec(ctx, `INSERT INTO mdm_ade_onboarding_records(record_id,record_kind,intent_id,operation_digest,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,'intent',$1,$2,$3,$4,$5,$6,$7)`, other.RecordID, other.OperationDigest, otherSealed.DEKGeneration, otherSealed.AADVersion, otherSealed.Nonce, otherSealed.Ciphertext, otherSealed.Tag)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = mutation.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err = p.CompareHeldResources(ctx, tx); !errors.Is(err, ErrStaleImport) {
				t.Fatalf("changed original transcript was not refused after flush: %v", err)
			}
		})
	}
}

func TestCredentialHeldReadsThroughCompetingFences(t *testing.T) {
	for _, fence := range []string{"envelope-row", "onboarding-head-row", "credential-head-row", "ade-advisory"} {
		t.Run(fence, func(t *testing.T) {
			f := newOnboardFixture(t)
			seedPreparedHostToken(t, f)
			if _, err := f.service.Start(t.Context(), f.owner, OnboardingStartRequest{Mode: "adopt-instance-key"}, uuid.NewString()); err != nil {
				t.Fatal(err)
			}
			pool, preparation, _ := heldOneConnection(t, f, false)
			bounded, boundedCancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer boundedCancel()
			ctx, cancel := context.WithCancel(bounded)
			defer cancel()
			p, err := preparation.Prepare(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			blocker, err := f.h.MigrationPool().Begin(bounded)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = blocker.Rollback(bounded) }()
			switch fence {
			case "envelope-row":
				_, err = blocker.Exec(bounded, `SELECT instance_id FROM instance_dek_envelopes WHERE singleton FOR UPDATE`)
			case "onboarding-head-row":
				_, err = blocker.Exec(bounded, `SELECT intent_id FROM mdm_ade_onboarding_head WHERE singleton FOR UPDATE`)
			case "credential-head-row":
				_, err = blocker.Exec(bounded, `SELECT secret_version_locator FROM mdm_instance_credentials WHERE credential_kind='ade-token' FOR UPDATE`)
			case "ade-advisory":
				err = lockADEOnboarding(bounded, blocker)
			}
			if err != nil {
				t.Fatal(err)
			}
			initial, err := f.h.ApplicationPool().BeginTx(bounded, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = initial.Rollback(bounded) }()
			result := make(chan error, 1)
			go func() { result <- p.CompareResources(ctx, initial) }()
			ticker := time.NewTicker(5 * time.Millisecond)
			defer ticker.Stop()
			for {
				var blocked bool
				if err = f.h.AdminPool().QueryRow(bounded, `SELECT $1=ANY(pg_blocking_pids($2))`, blocker.Conn().PgConn().PID(), initial.Conn().PgConn().PID()).Scan(&blocked); err != nil {
					t.Fatal(err)
				}
				if blocked {
					break
				}
				select {
				case <-bounded.Done():
					t.Fatal("initial entry did not block on actual competing fence")
				case <-ticker.C:
				}
			}
			// A different raw caller tx, using the preparer's ONE-connection pool,
			// can observe while the original locking entry is actually blocked.
			// This intentionally proves no prefix/actor/outer-owner authority.
			held, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = held.Rollback(bounded) }()
			if _, err = held.Exec(ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
				t.Fatal(err)
			}
			if err = p.CompareHeldResources(ctx, held); err != nil {
				t.Fatalf("held observation reacquired competing %s: %v", fence, err)
			}
			if err = held.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			cancel()
			if err = <-result; err == nil {
				t.Fatal("initial locking entry did not cancel while fence remained held")
			}
		})
	}
}
