package ade

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func TestPreparedCredentialOnboardingChoicesAfterWait(t *testing.T) {
	for _, choice := range []string{"head-absence", "latest-candidate", "terminal-absence", "replay-absence", "key-provenance"} {
		t.Run(choice, func(t *testing.T) {
			f := newOnboardFixture(t)
			seedPreparedHostToken(t, f)
			start, err := f.service.Start(t.Context(), f.owner, OnboardingStartRequest{Mode: "adopt-instance-key"}, uuid.NewString())
			if err != nil {
				t.Fatal(err)
			}
			preview, upload := validatedCandidate(t, f, start, time.Now().UTC().Add(time.Hour))
			defer clear(upload)
			// Fixture-only legacy decoding/sealing runs before any held resources. The
			// actual request below uses only the closed production preparation port.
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
			candidate.CandidateID = uuid.NewString()
			candidate.OperationDigest = operationDigest("validate", uuid.NewString())
			var now time.Time
			if f.h.ApplicationPool().QueryRow(t.Context(), `SELECT clock_timestamp()`).Scan(&now) != nil {
				t.Fatal("DB instant missing")
			}
			now = now.UTC()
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
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			prepared, err := f.service.config.Preparation.Prepare(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer prepared.Close()
			blocker, err := f.h.MigrationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = blocker.Rollback(ctx) }()
			if err = lockADEOnboarding(ctx, blocker); err != nil {
				t.Fatal(err)
			}
			tx, err := f.h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			result := make(chan error, 1)
			go func() { result <- prepared.CompareResources(ctx, tx) }()
			waitForPreparedLock(ctx, t, f, tx.Conn().PgConn().PID())
			switch choice {
			case "head-absence":
				_, err = blocker.Exec(ctx, `DELETE FROM mdm_ade_onboarding_head`)
			case "latest-candidate":
				_, err = blocker.Exec(ctx, `INSERT INTO mdm_ade_onboarding_candidates(candidate_id,intent_id,operation_digest,dek_generation,aad_version,nonce,ciphertext,tag,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, candidate.CandidateID, candidate.IntentID, candidate.OperationDigest, candidateSealed.DEKGeneration, candidateSealed.AADVersion, candidateSealed.Nonce, candidateSealed.Ciphertext, candidateSealed.Tag, adeExpiryDatabaseProjection(candidate.VerifiedAt))
			case "terminal-absence":
				_, err = blocker.Exec(ctx, `INSERT INTO mdm_ade_onboarding_records(record_id,record_kind,intent_id,operation_digest,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,'terminal',$2,$3,$4,$5,$6,$7,$8)`, terminal.RecordID, intent.RecordID, terminal.OperationDigest, terminalSealed.DEKGeneration, terminalSealed.AADVersion, terminalSealed.Nonce, terminalSealed.Ciphertext, terminalSealed.Tag)
				if err == nil {
					_, err = blocker.Exec(ctx, `UPDATE mdm_ade_onboarding_head SET terminal_id=$1`, terminal.RecordID)
				}
			case "replay-absence":
				_, err = blocker.Exec(ctx, `INSERT INTO mdm_ade_onboarding_records(record_id,record_kind,intent_id,operation_digest,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,'intent',$1,$2,$3,$4,$5,$6,$7)`, other.RecordID, other.OperationDigest, otherSealed.DEKGeneration, otherSealed.AADVersion, otherSealed.Nonce, otherSealed.Ciphertext, otherSealed.Tag)
			case "key-provenance":
				_, err = blocker.Exec(ctx, `UPDATE mdm_ade_onboarding_key_custody SET tag=decode(repeat('00',16),'hex') WHERE key_id=$1`, intent.KeyID)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = blocker.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err = <-result; !errors.Is(err, ErrStaleImport) {
				t.Fatalf("changed onboarding choice accepted: %v", err)
			}
		})
	}
}

func TestPreparedCredentialRevokedOwnerDuringPreparationWait(t *testing.T) {
	f := newOnboardFixture(t)
	startInitial(t, f)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	blocker, err := f.h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(ctx) }()
	if _, err = blocker.Exec(ctx, `SELECT instance_id FROM instance_dek_envelopes FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		result OnboardingStartResult
		err    error
	}
	result := make(chan outcome, 1)
	go func() { r, e := f.service.Recover(ctx, f.owner); result <- outcome{r, e} }()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		var seen bool
		if err = f.h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE '%FROM instance_dek_envelopes%FOR SHARE%')`).Scan(&seen); err != nil {
			t.Fatal(err)
		}
		if seen {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("preparation resource wait not observed")
		case <-ticker.C:
		}
	}
	// This UPDATE would itself block if preparation retained its actor precheck.
	if _, err = blocker.Exec(ctx, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, f.owner.ID); err != nil {
		t.Fatal(err)
	}
	if err = blocker.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	got := <-result
	if !errors.Is(got.err, ErrOnboardingForbidden) || got.result.CertificatePEM != "" || got.result.SessionID != "" {
		t.Fatalf("revoked owner reused precheck after wait: %v", got.err)
	}
}
func TestPreparedCredentialLoadExpiryAfterWaitAndExpiredDiagnostics(t *testing.T) {
	f := newOnboardFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var now time.Time
	if f.h.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil {
		t.Fatal("DB time unavailable")
	}
	cutoff := now.UTC().Add(2 * time.Second)
	raw := constructedADEToken(t, cutoff)
	defer clear(raw)
	if err := f.service.custody.Import(ctx, raw, "", custodyAccountFixture(t, f.account.ServerUUID, time.Now, nil)); err != nil {
		t.Fatal(err)
	}
	coordinates, err := f.service.custody.Coordinates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := f.service.config.Preparation.Prepare(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Close()
	err = contendPastDeadline(ctx, f, cutoff, func(ctx context.Context) error {
		token, err := f.service.custody.Load(ctx, coordinates)
		if token != nil {
			token.Clear()
			t.Error("token escaped after DB expiry while waiting")
		}
		return err
	})
	if err == nil {
		t.Fatal("normal Load accepted exact expired token after resource wait")
	}
	if !f.service.config.Preparation.OwnsPrepared(prepared) {
		t.Fatal("metadata ownership unexpectedly became an expiry probe")
	}
	if p, err := f.service.config.Preparation.Prepare(ctx); err == nil || p != nil {
		if p != nil {
			p.Close()
		}
		t.Fatal("expired token yielded normal preparation")
	}
	if _, expiry, err := f.service.custody.AccountMetadata(ctx, coordinates); err != nil || !expiry.Equal(cutoff) {
		t.Fatalf("authentic expired diagnostic facts lost: %v", err)
	}
	if alarm, err := f.service.custody.ExpiryAlarm(ctx); err != nil || alarm == nil || !alarm.Expired {
		t.Fatal("authentic expired renewal alarm lost")
	}
}
