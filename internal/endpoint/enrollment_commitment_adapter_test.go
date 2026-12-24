package endpoint_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math/big"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentcommitment"
)

func TestEnrollmentCommitmentVerifierAcceptsExactLockedSubmission(t *testing.T) {
	expected, submission := signedEnrollmentCommitment(t, int64(enrollmentcommitment.DeviceEnrollmentCommitmentV1FormatVersion))

	if err := endpoint.VerifyLockedEnrollmentCommitment(context.Background(), endpoint.NewEnrollmentCommitmentVerifier(submission), expected); err != nil {
		t.Fatalf("valid enrollment commitment: %v", err)
	}
}

func TestEnrollmentCommitmentVerifierOwnsNullableEpochInput(t *testing.T) {
	expected, submission := signedEnrollmentCommitment(t, int64(enrollmentcommitment.DeviceEnrollmentCommitmentV1FormatVersion))
	verifier := endpoint.NewEnrollmentCommitmentVerifier(submission)
	*submission.ExpectedPolicyKeyEpoch++

	if err := endpoint.VerifyLockedEnrollmentCommitment(context.Background(), verifier, expected); err != nil {
		t.Fatalf("caller mutation changed admitted enrollment commitment: %v", err)
	}
}

func TestEnrollmentCommitmentVerifierRejectsAuthorityFloorSubstitution(t *testing.T) {
	expected, submission := signedEnrollmentCommitment(t, int64(enrollmentcommitment.DeviceEnrollmentCommitmentV1FormatVersion))
	submission.DeviceAuthorityVersion++

	if err := endpoint.VerifyLockedEnrollmentCommitment(context.Background(), endpoint.NewEnrollmentCommitmentVerifier(submission), expected); err == nil {
		t.Fatal("substituted authority floor was accepted")
	}
}

func TestEnrollmentCommitmentVerifierDistinguishesNullAndPresentEpochFloors(t *testing.T) {
	expected, submission := signedEnrollmentCommitment(t, 0)
	if err := endpoint.NewEnrollmentCommitmentVerifier(submission).VerifyEnrollmentCommitment(context.Background(), expected); err != nil {
		t.Fatalf("valid null epoch commitment: %v", err)
	}

	epoch := uint64(enrollmentcommitment.DeviceEnrollmentCommitmentV1FormatVersion)
	submission.ExpectedPolicyKeyEpoch = &epoch
	if err := endpoint.NewEnrollmentCommitmentVerifier(submission).VerifyEnrollmentCommitment(context.Background(), expected); err == nil {
		t.Fatal("present epoch substituted for null was accepted")
	}
}

func TestEnrollmentCommitmentVerifierRejectsLockedEnvelopeSubstitution(t *testing.T) {
	expected, submission := signedEnrollmentCommitment(t, int64(enrollmentcommitment.DeviceEnrollmentCommitmentV1FormatVersion))
	otherDigest := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x7f}, int(enrollmentcommitment.DeviceEnrollmentCommitmentV1DigestBytes)))
	otherChallenge := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x7f}, int(enrollmentcommitment.DeviceEnrollmentCommitmentV1ChallengeBytes)))
	otherSignature := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x7f}, int(enrollmentcommitment.DeviceEnrollmentCommitmentV1SignatureBytes)))

	for name, mutate := range map[string]func(*enrollmentcommitment.Submission){
		"challenge": func(value *enrollmentcommitment.Submission) { value.Challenge = otherChallenge },
		"challenge identity": func(value *enrollmentcommitment.Submission) {
			value.ChallengeID = "51111111-1111-4111-8111-111111111111"
		},
		"device identity": func(value *enrollmentcommitment.Submission) {
			value.DeviceID = "52222222-2222-4222-8222-222222222222"
		},
		"key identity": func(value *enrollmentcommitment.Submission) {
			value.KeyID = "53333333-3333-4333-8333-333333333333"
		},
		"body digest": func(value *enrollmentcommitment.Submission) { value.BodyDigest = otherDigest },
		"platform":    func(value *enrollmentcommitment.Submission) { value.Platform = "linux" },
		"prefix":      func(value *enrollmentcommitment.Submission) { value.HomebrewPrefix = "/home/linuxbrew/.linuxbrew" },
		"signature":   func(value *enrollmentcommitment.Submission) { value.Signature = otherSignature },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := submission
			mutate(&candidate)
			if err := endpoint.VerifyLockedEnrollmentCommitment(context.Background(), endpoint.NewEnrollmentCommitmentVerifier(candidate), expected); err == nil {
				t.Fatal("substitution was accepted")
			}
		})
	}
}

func TestLockedEnrollmentCommitmentCollapsesVerifierErrors(t *testing.T) {
	expected, submission := signedEnrollmentCommitment(t, int64(enrollmentcommitment.DeviceEnrollmentCommitmentV1FormatVersion))
	submission.Signature = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x7f}, int(enrollmentcommitment.DeviceEnrollmentCommitmentV1SignatureBytes)))

	if err := endpoint.VerifyLockedEnrollmentCommitment(context.Background(), endpoint.NewEnrollmentCommitmentVerifier(submission), expected); !errors.Is(err, endpoint.ErrProofRejected) {
		t.Fatalf("verification error = %v, want exact collapsed rejection", err)
	}
}

func signedEnrollmentCommitment(t *testing.T, epoch int64) (endpoint.EnrollmentCommitmentExpectation, enrollmentcommitment.Submission) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	rawChallenge := bytes.Repeat([]byte{0x31}, int(enrollmentcommitment.DeviceEnrollmentCommitmentV1ChallengeBytes))
	challengeDigest := sha256.Sum256(rawChallenge)
	bodyDigest := bytes.Repeat([]byte{0x42}, int(enrollmentcommitment.DeviceEnrollmentCommitmentV1DigestBytes))
	authority := int64(enrollmentcommitment.DeviceEnrollmentCommitmentV1FormatVersion)
	commitment := endpoint.EnrollmentPolicyCommitment{DeviceAuthorityVersion: authority}
	var wireEpoch *uint64
	if epoch > 0 {
		commitment.ExpectedPolicyKeyEpoch = &epoch
		value := uint64(epoch)
		wireEpoch = &value
	}
	expected := endpoint.EnrollmentCommitmentExpectation{
		InstanceID:      "11111111-1111-4111-8111-111111111111",
		DeviceID:        "22222222-2222-4222-8222-222222222222",
		KeyID:           "33333333-3333-4333-8333-333333333333",
		PublicKey:       publicKey,
		ChallengeID:     "44444444-4444-4444-8444-444444444444",
		ChallengeDigest: challengeDigest[:],
		BodyDigest:      bodyDigest,
		Platform:        "macos",
		HomebrewPrefix:  "/opt/homebrew",
		Commitment:      commitment,
		Method:          enrollmentcommitment.DeviceEnrollmentCommitmentV1Method,
		Route:           enrollmentcommitment.DeviceEnrollmentCommitmentV1RegisteredRoute,
		IssuedAtUnix:    int64(enrollmentcommitment.DeviceEnrollmentCommitmentV1FormatVersion),
		ExpiresAtUnix:   int64(enrollmentcommitment.DeviceEnrollmentCommitmentV1FormatVersion + enrollmentcommitment.DeviceEnrollmentCommitmentV1ProtocolVersion),
	}
	envelope := enrollmentcommitment.SignedEnvelope{
		ProtocolVersion:        uint8(enrollmentcommitment.DeviceEnrollmentCommitmentV1ProtocolVersion),
		InstanceID:             expected.InstanceID,
		ProofKind:              enrollmentcommitment.DeviceEnrollmentCommitmentV1ProofKind,
		Challenge:              base64.RawURLEncoding.EncodeToString(rawChallenge),
		ChallengeID:            expected.ChallengeID,
		DeviceID:               expected.DeviceID,
		KeyID:                  expected.KeyID,
		DeviceAuthorityVersion: uint64(authority),
		ExpectedPolicyKeyEpoch: wireEpoch,
		Platform:               expected.Platform,
		HomebrewPrefix:         expected.HomebrewPrefix,
		Method:                 expected.Method,
		RegisteredRoute:        expected.Route,
		IssuedAt:               uint64(enrollmentcommitment.DeviceEnrollmentCommitmentV1FormatVersion),
		ExpiresAt:              uint64(enrollmentcommitment.DeviceEnrollmentCommitmentV1FormatVersion + enrollmentcommitment.DeviceEnrollmentCommitmentV1ProtocolVersion),
		BodyDigest:             base64.RawURLEncoding.EncodeToString(bodyDigest),
	}
	signed, err := enrollmentcommitment.BuildSignedBytes(envelope)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(signed)
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if s.Cmp(new(big.Int).Rsh(new(big.Int).Set(key.Params().N), 1)) > 0 {
		s.Sub(key.Params().N, s)
	}
	width := int(enrollmentcommitment.DeviceEnrollmentCommitmentV1SignatureBytes / 2)
	rawSignature := make([]byte, int(enrollmentcommitment.DeviceEnrollmentCommitmentV1SignatureBytes))
	r.FillBytes(rawSignature[:width])
	s.FillBytes(rawSignature[width:])
	submission := enrollmentcommitment.Submission{
		MessageType:            "enrollment-commitment-submission",
		ProtocolVersion:        envelope.ProtocolVersion,
		Challenge:              envelope.Challenge,
		ChallengeID:            envelope.ChallengeID,
		DeviceID:               envelope.DeviceID,
		KeyID:                  envelope.KeyID,
		DeviceAuthorityVersion: envelope.DeviceAuthorityVersion,
		ExpectedPolicyKeyEpoch: wireEpoch,
		Platform:               envelope.Platform,
		HomebrewPrefix:         envelope.HomebrewPrefix,
		BodyDigest:             envelope.BodyDigest,
		Signature:              base64.RawURLEncoding.EncodeToString(rawSignature),
	}
	return expected, submission
}
