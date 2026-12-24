// Package endpoint freezes the request-local verifier boundary used by device
// authority. Persistence receives only this callback, never a raw challenge,
// signature, token, or request body.
package endpoint

import (
	"context"
	"errors"
)

var ErrProofRejected = errors.New("device proof was rejected")

// ProofExpectation is reconstructed by the server from locked authority
// state. It intentionally contains no caller-controlled proof bytes.
type ProofExpectation struct {
	InstanceID      string
	Purpose         string
	DeviceID        string
	KeyID           string
	PublicKey       PublicKey
	ChallengeID     string
	ChallengeDigest ChallengeDigest
	BodyDigest      BodyDigest
	Method          string
	Route           string
	IssuedAtUnix    int64
	ExpiresAtUnix   int64
}

// ProofVerifier is the sole pending protocol-v2 adapter. Implementations own
// raw signature decoding and P-256 verification; callers receive a boolean
// result only and cannot persist raw proof material through this boundary.
type ProofVerifier interface {
	Verify(context.Context, ProofExpectation) error
}

// VerifyLockedProof keeps protocol verification inside the locked authority
// operation while collapsing verifier failures to one non-enumerating result.
func VerifyLockedProof(ctx context.Context, verifier ProofVerifier, expected ProofExpectation) error {
	if verifier == nil || expected.InstanceID == "" || expected.Purpose == "" || expected.DeviceID == "" || expected.KeyID == "" || len(expected.PublicKey) == 0 || expected.ChallengeID == "" || len(expected.ChallengeDigest) == 0 || len(expected.BodyDigest) == 0 || expected.Method == "" || expected.Route == "" || expected.IssuedAtUnix >= expected.ExpiresAtUnix {
		return ErrProofRejected
	}
	if err := verifier.Verify(ctx, expected); err != nil {
		return ErrProofRejected
	}
	return nil
}
