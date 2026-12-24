package endpoint_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
)

type verifier func(context.Context, endpoint.ProofExpectation) error

func (v verifier) Verify(ctx context.Context, expected endpoint.ProofExpectation) error {
	return v(ctx, expected)
}

func TestLockedProofVerifierReceivesOnlyServerReconstructedExpectation(t *testing.T) {
	want := endpoint.ProofExpectation{InstanceID: "instance", Purpose: "device-session", DeviceID: "device", KeyID: "key", PublicKey: []byte{9}, ChallengeID: "challenge", ChallengeDigest: []byte{1}, BodyDigest: []byte{2}, Method: "POST", Route: "/agent/v1/authentication/session", IssuedAtUnix: 1, ExpiresAtUnix: 2}
	called := false
	if err := endpoint.VerifyLockedProof(context.Background(), verifier(func(_ context.Context, got endpoint.ProofExpectation) error {
		called = true
		if got.InstanceID != want.InstanceID || got.Purpose != want.Purpose || got.DeviceID != want.DeviceID || got.KeyID != want.KeyID || !bytes.Equal(got.PublicKey, want.PublicKey) || got.ChallengeID != want.ChallengeID || !bytes.Equal(got.ChallengeDigest, want.ChallengeDigest) || !bytes.Equal(got.BodyDigest, want.BodyDigest) || got.Method != want.Method || got.Route != want.Route || got.IssuedAtUnix != want.IssuedAtUnix || got.ExpiresAtUnix != want.ExpiresAtUnix {
			t.Fatalf("expectation = %#v, want %#v", got, want)
		}
		return nil
	}), want); err != nil {
		t.Fatalf("VerifyLockedProof() error = %v", err)
	}
	if !called {
		t.Fatal("verifier was not called")
	}
	withoutInstance := want
	withoutInstance.InstanceID = ""
	if err := endpoint.VerifyLockedProof(context.Background(), verifier(func(context.Context, endpoint.ProofExpectation) error {
		t.Fatal("verifier must not run for an unbound instance")
		return nil
	}), withoutInstance); !errors.Is(err, endpoint.ErrProofRejected) {
		t.Fatalf("unbound instance failure = %v, want generic rejection", err)
	}
	if err := endpoint.VerifyLockedProof(context.Background(), verifier(func(context.Context, endpoint.ProofExpectation) error { return errors.New("bad signature") }), want); !errors.Is(err, endpoint.ErrProofRejected) {
		t.Fatalf("failure = %v, want generic rejection", err)
	}
}
