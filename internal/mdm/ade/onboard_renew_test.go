package ade

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestADEOnboardingRenewContinuityAndHistoricalReplay(t *testing.T) {
	f := newOnboardFixture(t)
	start := startInitial(t, f)
	first, upload := validatedCandidate(t, f, start, time.Now().UTC().Add(time.Hour))
	defer clear(upload)
	firstOperation := uuid.NewString()
	activatePreview(t, f, start, first, firstOperation)
	old, err := f.service.custody.Coordinates(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.h.ApplicationPool().Exec(t.Context(), `UPDATE mdm_instance_credentials SET ade_cursor='constructed-old-cursor',ade_cursor_observed_at=clock_timestamp() WHERE credential_kind='ade-token'`); err != nil {
		t.Fatal(err)
	}
	renewed, err := f.service.Start(t.Context(), f.owner, OnboardingStartRequest{Mode: "renew"}, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	if renewed.CertificatePEM != start.CertificatePEM {
		t.Fatal("ordinary renewal rotated key")
	}
	f.account.ServerUUID = "different-opaque-server"
	raw := constructedADEToken(t, time.Now().UTC().Add(2*time.Hour))
	defer clear(raw)
	wrongServer := constructedOnboardingCMS(t, publicCert(t, renewed), raw, cmsFixtureOptions{})
	defer clear(wrongServer)
	if _, err = f.service.Validate(t.Context(), f.owner, renewed.SessionID, wrongServer, uuid.NewString()); !errors.Is(err, ErrServerChanged) {
		t.Fatal("same name different server admitted")
	}
	f.account.ServerUUID = first.ServerUUID
	f.account.ServerName = "renamed synthetic server"
	f.account.AccountHint = "changed synthetic account"
	// Another organisation: the hint change still needs the acknowledgment.
	f.account.OrgID = "other-synthetic-org"
	next, upload2 := validatedCandidate(t, f, renewed, time.Now().UTC().Add(2*time.Hour))
	defer clear(upload2)
	if !next.AccountHintChanged {
		t.Fatal("account hint change not projected")
	}
	calls, count := f.calls, custodyCount(t, f)
	err = f.service.Activate(t.Context(), f.owner, renewed.SessionID, OnboardingActivateRequest{next.CandidateID, next.ServerUUID, false}, uuid.NewString())
	if !errors.Is(err, ErrOnboardingAcknowledgment) || f.calls != calls || custodyCount(t, f) != count {
		t.Fatal("missing hint acknowledgment reached provider or writes")
	}
	activatePreview(t, f, renewed, next, uuid.NewString())
	current, err := f.service.custody.Coordinates(t.Context())
	if err != nil || current == old {
		t.Fatal("renewal did not rotate token record")
	}
	var cleared bool
	if f.h.ApplicationPool().QueryRow(t.Context(), `SELECT ade_cursor IS NULL AND ade_cursor_observed_at IS NULL FROM mdm_instance_credentials WHERE credential_kind='ade-token'`).Scan(&cleared) != nil || !cleared {
		t.Fatal("renewal did not clear both cursor fields")
	}
	calls, count = f.calls, custodyCount(t, f)
	activatePreview(t, f, start, first, firstOperation)
	if f.calls != calls || custodyCount(t, f) != count {
		t.Fatal("historical completion replay dispatched or mutated")
	}
	after, err := f.service.custody.Coordinates(t.Context())
	if err != nil || after != current {
		t.Fatal("historical replay rewound current version")
	}
}

func tokenRowOrgID(t *testing.T, f *onboardFixture) *string {
	t.Helper()
	var org *string
	if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT org_id FROM mdm_instance_credentials WHERE credential_kind='ade-token'`).Scan(&org); err != nil {
		t.Fatal(err)
	}
	return org
}

// On the onboarding route another admin of the same server and organisation
// needs no account-hint acknowledgment, because the devices stay with the same
// organisation; a missing org_id on either side cannot show that, so it still
// does. Review m3: activation stores org_id.
func TestADEOnboardingSameOrganisationRenewalAcknowledgment(t *testing.T) {
	f := newOnboardFixture(t)
	start := startInitial(t, f)
	first, upload := validatedCandidate(t, f, start, time.Now().UTC().Add(time.Hour))
	defer clear(upload)
	activatePreview(t, f, start, first, uuid.NewString())
	if org := tokenRowOrgID(t, f); org == nil || *org != "synthetic-org" {
		t.Fatalf("activation stored org_id %v", org)
	}
	renew := func(hint, org string) (OnboardingStartResult, OnboardingPreview) {
		t.Helper()
		started, err := f.service.Start(t.Context(), f.owner, OnboardingStartRequest{Mode: "renew"}, uuid.NewString())
		if err != nil {
			t.Fatal(err)
		}
		f.account.AccountHint, f.account.OrgID = hint, org
		preview, raw := validatedCandidate(t, f, started, time.Now().UTC().Add(2*time.Hour))
		clear(raw)
		return started, preview
	}
	// Another admin, same organisation: no acknowledgment, and supplying one
	// is refused like any acknowledgment that does not match the preview.
	started, preview := renew("another synthetic admin", "synthetic-org")
	if preview.AccountHintChanged {
		t.Fatal("same-organisation admin change asked for acknowledgment")
	}
	if err := f.service.Activate(t.Context(), f.owner, started.SessionID, OnboardingActivateRequest{preview.CandidateID, preview.ServerUUID, true}, uuid.NewString()); !errors.Is(err, ErrOnboardingAcknowledgment) {
		t.Fatal("an unneeded acknowledgment was accepted", err)
	}
	activatePreview(t, f, started, preview, uuid.NewString())
	if org := tokenRowOrgID(t, f); org == nil || *org != "synthetic-org" {
		t.Fatalf("same-organisation renewal stored org_id %v", org)
	}
	// A response without org_id under another admin needs it, and stores no org.
	started, preview = renew("third synthetic admin", "")
	if !preview.AccountHintChanged {
		t.Fatal("an admin change without org_id did not ask for acknowledgment")
	}
	activatePreview(t, f, started, preview, uuid.NewString())
	if org := tokenRowOrgID(t, f); org != nil {
		t.Fatalf("an account without org_id stored org_id %q", *org)
	}
	// The prior row now has no org_id, so the next admin change needs it too.
	started, preview = renew("fourth synthetic admin", "synthetic-org")
	if !preview.AccountHintChanged {
		t.Fatal("an admin change over a row without org_id did not ask for acknowledgment")
	}
	activatePreview(t, f, started, preview, uuid.NewString())
}

func TestADEOnboardingAdoptsUnknownInstanceKey(t *testing.T) {
	f := newOnboardFixture(t)
	raw := constructedADEToken(t, time.Now().UTC().Add(time.Hour))
	defer clear(raw)
	if err := f.service.custody.Import(t.Context(), raw, "", custodyAccountFixture(t, f.account.ServerUUID, time.Now, nil)); err != nil {
		t.Fatal(err)
	}
	adopted, err := f.service.Start(t.Context(), f.owner, OnboardingStartRequest{Mode: "adopt-instance-key"}, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	candidate, upload := validatedCandidate(t, f, adopted, time.Now().UTC().Add(2*time.Hour))
	defer clear(upload)
	activatePreview(t, f, adopted, candidate, uuid.NewString())
	var keys int
	if f.h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM mdm_ade_onboarding_key_custody`).Scan(&keys) != nil || keys != 1 {
		t.Fatal("adoption did not generate exactly one instance-only key")
	}
}
