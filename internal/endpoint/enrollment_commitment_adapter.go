package endpoint

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"

	"github.com/m7kni/brewmdm-protocol/go/enrollmentcommitment"
)

type EnrollmentCommitmentV1Verifier struct {
	submission enrollmentcommitment.Submission
}

func NewEnrollmentCommitmentVerifier(submission enrollmentcommitment.Submission) *EnrollmentCommitmentV1Verifier {
	owned := submission
	if submission.ExpectedPolicyKeyEpoch != nil {
		epoch := *submission.ExpectedPolicyKeyEpoch
		owned.ExpectedPolicyKeyEpoch = &epoch
	}
	return &EnrollmentCommitmentV1Verifier{submission: owned}
}

func (verifier *EnrollmentCommitmentV1Verifier) VerifyEnrollmentCommitment(_ context.Context, expected EnrollmentCommitmentExpectation) error {
	if verifier == nil || expected.DeviceIdentityCustody != "" {
		return errors.New("invalid enrollment commitment")
	}
	envelope, err := commitmentEnvelope(verifier.submission, uint8(enrollmentcommitment.DeviceEnrollmentCommitmentV1ProtocolVersion), expected)
	if err != nil {
		return err
	}
	verified, err := enrollmentcommitment.VerifySignature(base64.RawURLEncoding.EncodeToString(expected.PublicKey), verifier.submission.Signature, envelope)
	if err != nil || !verified {
		return errors.New("invalid enrollment commitment")
	}
	return nil
}

// EnrollmentCommitmentV2Verifier checks a commitment that also signs the key
// custody. It accepts only a claim that requires one.
type EnrollmentCommitmentV2Verifier struct {
	submission enrollmentcommitment.SubmissionV2
}

func NewEnrollmentCommitmentV2Verifier(submission enrollmentcommitment.SubmissionV2) *EnrollmentCommitmentV2Verifier {
	owned := submission
	if submission.ExpectedPolicyKeyEpoch != nil {
		epoch := *submission.ExpectedPolicyKeyEpoch
		owned.ExpectedPolicyKeyEpoch = &epoch
	}
	return &EnrollmentCommitmentV2Verifier{submission: owned}
}

func (verifier *EnrollmentCommitmentV2Verifier) VerifyEnrollmentCommitment(_ context.Context, expected EnrollmentCommitmentExpectation) error {
	if verifier == nil || expected.DeviceIdentityCustody == "" || verifier.submission.DeviceIdentityCustody != expected.DeviceIdentityCustody {
		return errors.New("invalid enrollment commitment")
	}
	envelope, err := commitmentEnvelope(verifier.submission.Submission, enrollmentcommitment.DeviceEnrollmentCommitmentV2ProtocolVersion, expected)
	if err != nil {
		return err
	}
	verified, err := enrollmentcommitment.VerifySignatureV2(base64.RawURLEncoding.EncodeToString(expected.PublicKey), verifier.submission.Signature,
		enrollmentcommitment.SignedEnvelopeV2{SignedEnvelope: envelope, DeviceIdentityCustody: expected.DeviceIdentityCustody})
	if err != nil || !verified {
		return errors.New("invalid enrollment commitment")
	}
	return nil
}

// commitmentEnvelope is what the device must have signed. It comes from the
// locked claim and challenge, after the submission is checked against them. The
// raw challenge is the submission's own, checked by its stored digest.
func commitmentEnvelope(submission enrollmentcommitment.Submission, version uint8, expected EnrollmentCommitmentExpectation) (enrollmentcommitment.SignedEnvelope, error) {
	if expected.IssuedAtUnix < 0 || expected.ExpiresAtUnix < 0 || expected.Commitment.DeviceAuthorityVersion <= 0 {
		return enrollmentcommitment.SignedEnvelope{}, errors.New("invalid enrollment commitment")
	}
	if uint64(expected.Commitment.DeviceAuthorityVersion) > enrollmentcommitment.DeviceEnrollmentCommitmentV1MaximumSafeInteger {
		return enrollmentcommitment.SignedEnvelope{}, errors.New("invalid enrollment commitment")
	}
	expectedEpoch, ok := enrollmentCommitmentEpoch(expected.Commitment.ExpectedPolicyKeyEpoch)
	if !ok || !equalEnrollmentCommitmentEpoch(submission.ExpectedPolicyKeyEpoch, expectedEpoch) {
		return enrollmentcommitment.SignedEnvelope{}, errors.New("invalid enrollment commitment")
	}
	if submission.MessageType != "enrollment-commitment-submission" || submission.ProtocolVersion != version || submission.DeviceAuthorityVersion != uint64(expected.Commitment.DeviceAuthorityVersion) {
		return enrollmentcommitment.SignedEnvelope{}, errors.New("invalid enrollment commitment")
	}
	rawChallenge, err := base64.RawURLEncoding.Strict().DecodeString(submission.Challenge)
	if err != nil || uint64(len(rawChallenge)) != enrollmentcommitment.DeviceEnrollmentCommitmentV1ChallengeBytes || uint64(len(expected.ChallengeDigest)) != enrollmentcommitment.DeviceEnrollmentCommitmentV1DigestBytes {
		return enrollmentcommitment.SignedEnvelope{}, errors.New("invalid enrollment commitment")
	}
	challengeDigest := sha256.Sum256(rawChallenge)
	if subtle.ConstantTimeCompare(challengeDigest[:], expected.ChallengeDigest) != 1 {
		return enrollmentcommitment.SignedEnvelope{}, errors.New("invalid enrollment commitment")
	}
	encode := base64.RawURLEncoding.EncodeToString
	envelope := enrollmentcommitment.SignedEnvelope{
		ProtocolVersion:        version,
		InstanceID:             expected.InstanceID,
		ProofKind:              enrollmentcommitment.DeviceEnrollmentCommitmentV1ProofKind,
		Challenge:              submission.Challenge,
		ChallengeID:            expected.ChallengeID,
		DeviceID:               expected.DeviceID,
		KeyID:                  expected.KeyID,
		DeviceAuthorityVersion: uint64(expected.Commitment.DeviceAuthorityVersion),
		ExpectedPolicyKeyEpoch: expectedEpoch,
		Platform:               expected.Platform,
		HomebrewPrefix:         expected.HomebrewPrefix,
		Method:                 expected.Method,
		RegisteredRoute:        expected.Route,
		IssuedAt:               uint64(expected.IssuedAtUnix),
		ExpiresAt:              uint64(expected.ExpiresAtUnix),
		BodyDigest:             encode(expected.BodyDigest),
	}
	if submission.ChallengeID != envelope.ChallengeID || submission.DeviceID != envelope.DeviceID || submission.KeyID != envelope.KeyID || submission.Platform != envelope.Platform || submission.HomebrewPrefix != envelope.HomebrewPrefix || submission.BodyDigest != envelope.BodyDigest {
		return enrollmentcommitment.SignedEnvelope{}, errors.New("invalid enrollment commitment")
	}
	return envelope, nil
}

func enrollmentCommitmentEpoch(epoch *int64) (*uint64, bool) {
	if epoch == nil {
		return nil, true
	}
	if *epoch <= 0 || uint64(*epoch) > enrollmentcommitment.DeviceEnrollmentCommitmentV1MaximumSafeInteger {
		return nil, false
	}
	value := uint64(*epoch)
	return &value, true
}

func equalEnrollmentCommitmentEpoch(left, right *uint64) bool {
	if (left == nil) != (right == nil) {
		return false
	}
	return left == nil || *left == *right
}
