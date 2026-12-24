package ade

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestADEOnboardingStatusUsesAuthenticatedCreationOrder(t *testing.T) {
	f := newOnboardFixture(t)
	start := startInitial(t, f)
	repo, err := newOnboardingRepository(t.Context(), f.h.ApplicationPool(), f.manager)
	if err != nil {
		t.Fatal(err)
	}
	intent, _, err := repo.head(t.Context(), false)
	if err != nil || intent == nil {
		t.Fatal("pending intent unavailable")
	}
	expiry := time.Now().UTC().Add(time.Hour)
	raw := constructedADEToken(t, expiry)
	defer clear(raw)
	ids := []string{"ffffffff-ffff-4fff-bfff-ffffffffffff", "00000000-0000-4000-8000-000000000001"}
	for index, id := range ids {
		verified := intent.CreatedAt.Add(time.Duration(index+1) * time.Microsecond)
		p := onboardingCandidate{1, id, repo.instance, start.SessionID, intent.RecordID, intent.KeyID, nil, intent.CertificateDigest, digest([]byte(id)), raw, onboardingAccount(f.account), expiry, verified, verified.Add(time.Duration(f.service.limits.CandidateSeconds) * time.Second), operationDigest("validate", uuid.NewString())}
		tx, err := f.h.ApplicationPool().Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if err = insertOnboardingCandidate(t.Context(), tx, f.manager, p); err != nil {
			_ = tx.Rollback(t.Context())
			t.Fatal(err)
		}
		if err = tx.Commit(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	status, err := f.service.Status(t.Context(), f.owner)
	if err != nil || status.Candidate == nil || status.Candidate.CandidateID != ids[1] {
		t.Fatal("status selected random UUID order rather than newest authenticated candidate")
	}
	if _, err = f.h.MigrationPool().Exec(t.Context(), `UPDATE mdm_ade_onboarding_candidates SET created_at=created_at+interval '1 microsecond' WHERE candidate_id=$1`, ids[1]); err != nil {
		t.Fatal(err)
	}
	if _, err = f.service.Status(t.Context(), f.owner); !errors.Is(err, ErrCustodyUnavailable) {
		t.Fatal("tampered creation projection admitted")
	}
}
