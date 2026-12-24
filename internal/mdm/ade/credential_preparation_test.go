package ade

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

// A real Start, not a synthetic callback, must finish using exactly one
// connection. The legacy key/state seal stack acquires again while its owned
// actor/ADE transaction holds that sole connection.
func TestADECredentialPreparationOneConnectionStart(t *testing.T) {
	f := newOnboardFixture(t)
	config := f.h.ApplicationPool().Config()
	config.MaxConns = 1
	config.MinConns = 0
	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var instance string
	if pool.QueryRow(t.Context(), `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance) != nil {
		t.Fatal("instance missing")
	}
	wrapping := sha256.Sum256([]byte("onboarding synthetic wrapping material"))
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: wrapping[:]})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(pool), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = manager.Prepare(t.Context()); err != nil {
		t.Fatal(err)
	}
	factory, err := brewcrypto.NewTxCipherFactory(instance, keys)
	if err != nil {
		t.Fatal(err)
	}
	preparation, err := NewCredentialPreparation(pool, factory, instance)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewOnboardingService(OnboardingConfig{Enabled: true, Pool: pool, Preparation: preparation, VerifyCandidateAccount: f.service.config.VerifyCandidateAccount})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	before := pool.Stat().EmptyAcquireCount()
	canceledBefore := pool.Stat().CanceledAcquireCount()
	result, err := service.Start(ctx, f.owner, OnboardingStartRequest{Mode: "initial"}, uuid.NewString())
	if err != nil {
		t.Fatalf("production Start did not complete with MaxConns=1: %v; empty acquire delta=%d canceled acquire delta=%d", err, pool.Stat().EmptyAcquireCount()-before, pool.Stat().CanceledAcquireCount()-canceledBefore)
	}
	if result.CertificatePEM == "" || result.SessionID == "" {
		t.Fatal("committed Start did not return its certificate")
	}
	f.service = service
	if recovered, e := service.Recover(t.Context(), f.owner); e != nil || recovered.CertificatePEM != result.CertificatePEM {
		t.Fatalf("one-connection recover: %v", e)
	}
	if _, e := service.Status(t.Context(), f.owner); e != nil {
		t.Fatal(e)
	}
	// Exercise all four real client guards, including 401 refresh and retry.
	originalVerifier := service.config.VerifyCandidateAccount
	guards, dispatch := 0, 0
	service.config.VerifyCandidateAccount = localGuardedVerifier(t, func(ctx context.Context, g func(context.Context) error) error { guards++; return g(ctx) }, &dispatch)
	candidateToken := constructedADEToken(t, time.Now().UTC().Add(time.Hour))
	defer clear(candidateToken)
	upload := constructedOnboardingCMS(t, publicCert(t, result), candidateToken, cmsFixtureOptions{})
	defer clear(upload)
	validationIdem := uuid.NewString()
	preview, e := service.Validate(t.Context(), f.owner, result.SessionID, upload, validationIdem)
	if e != nil {
		t.Fatal(e)
	}
	if guards != 4 || dispatch != 4 {
		t.Fatalf("retry path not exercised: guards=%d dispatch=%d", guards, dispatch)
	}
	if _, e := service.Validate(t.Context(), f.owner, result.SessionID, upload, validationIdem); e != nil {
		t.Fatal(e)
	}
	service.config.VerifyCandidateAccount = originalVerifier
	activation := uuid.NewString()
	activatePreview(t, f, result, preview, activation)
	activatePreview(t, f, result, preview, activation)
	coordinates, e := service.custody.Coordinates(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	token, e := service.custody.Load(t.Context(), coordinates)
	if e != nil {
		t.Fatal(e)
	}
	token.Clear()
	if _, _, e = service.custody.AccountMetadata(t.Context(), coordinates); e != nil {
		t.Fatal(e)
	}
	if alarm, e := service.custody.ExpiryAlarm(t.Context()); e != nil || alarm == nil {
		t.Fatalf("one-connection alarm: %v", e)
	}
	if _, e = service.Status(t.Context(), f.owner); e != nil {
		t.Fatal(e)
	}
	renew, e := service.Start(t.Context(), f.owner, OnboardingStartRequest{Mode: "renew"}, uuid.NewString())
	if e != nil {
		t.Fatal(e)
	}
	abandon := uuid.NewString()
	for attempt := 0; attempt < 2; attempt++ {
		if e = service.Abandon(t.Context(), f.owner, renew.SessionID, OnboardingAbandonRequest{renew.BaseVersion, true}, abandon); e != nil {
			t.Fatal(e)
		}
	}
	// Explicit lost-key rotation is not a cached normal grant, and its new
	// successor must not recursively depend on reopening that lost prior key.
	assertRetained := makePriorOnboardingKeyUnusable(t, f, result.SessionID, preview.CandidateID, coordinates.Version)
	if denied, e := service.custody.Load(t.Context(), coordinates); e == nil || denied != nil {
		denied.Clear()
		t.Fatal("lost-key history became normal token authority")
	}
	checkCtx, checkCancel := context.WithTimeout(t.Context(), 10*time.Second)
	if denied, e := preparation.Prepare(checkCtx); e == nil || denied != nil {
		if denied != nil {
			denied.Close()
		}
		checkCancel()
		t.Fatal("lost-key rotation history became normal prepared authority")
	}
	checkCancel()
	rotation := startUnusableKeyRotation(t, f)
	rotated, rotationUpload := validatedCandidate(t, f, rotation, time.Now().UTC().Add(2*time.Hour))
	defer clear(rotationUpload)
	activatePreview(t, f, rotation, rotated, uuid.NewString())
	current, e := service.custody.Coordinates(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	successor, e := service.custody.Load(t.Context(), current)
	if e != nil {
		t.Fatal(e)
	}
	successor.Clear()
	assertRetained()
	raw := constructedADEToken(t, time.Now().UTC().Add(2*time.Hour))
	defer clear(raw)
	if e = service.custody.ImportWithOptions(t.Context(), raw, ImportOptions{AcknowledgeAccountHintChange: true}, custodyAccountFixture(t, f.account.ServerUUID, time.Now, nil)); e != nil {
		t.Fatalf("one-connection host import: %v", e)
	}
	if pool.Stat().CanceledAcquireCount() != canceledBefore {
		t.Fatal("converted lifecycle attempted a nested/canceled acquisition")
	}
}
