package endpoint

import (
	"context"
)

type EnrollmentCommitmentExpectation struct {
	InstanceID            string
	DeviceID              string
	KeyID                 string
	PublicKey             PublicKey
	ChallengeID           string
	ChallengeDigest       ChallengeDigest
	BodyDigest            BodyDigest
	Platform              string
	HomebrewPrefix        string
	DeviceIdentityCustody string // Empty unless the claim requires commitment v2.
	Commitment            EnrollmentPolicyCommitment
	Method                string
	Route                 string
	IssuedAtUnix          int64
	ExpiresAtUnix         int64
}

type EnrollmentCommitmentVerifier interface {
	VerifyEnrollmentCommitment(context.Context, EnrollmentCommitmentExpectation) error
}

func VerifyLockedEnrollmentCommitment(ctx context.Context, verifier EnrollmentCommitmentVerifier, expected EnrollmentCommitmentExpectation) error {
	if verifier == nil || expected.InstanceID == "" || expected.DeviceID == "" || expected.KeyID == "" || len(expected.PublicKey) == 0 || expected.ChallengeID == "" || len(expected.ChallengeDigest) == 0 || len(expected.BodyDigest) == 0 || expected.Platform == "" || expected.HomebrewPrefix == "" || expected.Commitment.DeviceAuthorityVersion <= 0 || expected.Commitment.ExpectedPolicyKeyEpoch == nil || *expected.Commitment.ExpectedPolicyKeyEpoch <= 0 || expected.Method == "" || expected.Route == "" || expected.IssuedAtUnix < 0 || expected.IssuedAtUnix >= expected.ExpiresAtUnix {
		return ErrProofRejected
	}
	if err := verifier.VerifyEnrollmentCommitment(ctx, expected); err != nil {
		return ErrProofRejected
	}
	return nil
}
