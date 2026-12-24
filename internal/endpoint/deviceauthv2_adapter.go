package endpoint

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"

	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

// CompactProofSubmission is the only caller-controlled material admitted to
// the concrete verifier. The raw challenge is bound to its locked digest;
// remaining signed authority is reconstructed from locked state.
type CompactProofSubmission struct {
	Challenge   string
	ChallengeID string
	DeviceID    string
	KeyID       string
	BodyDigest  string
	Signature   string
}

type DeviceAuthV2Verifier struct{ submission CompactProofSubmission }

func NewDeviceAuthV2Verifier(submission CompactProofSubmission) *DeviceAuthV2Verifier {
	return &DeviceAuthV2Verifier{submission: submission}
}

func (verifier *DeviceAuthV2Verifier) Verify(_ context.Context, expected ProofExpectation) error {
	if verifier == nil || expected.IssuedAtUnix < 0 || expected.ExpiresAtUnix < 0 {
		return errors.New("invalid proof")
	}
	proofKind, ok := v2ProofKind(expected.Purpose)
	if !ok {
		return errors.New("invalid proof")
	}
	encode := base64.RawURLEncoding.EncodeToString
	rawChallenge, err := base64.RawURLEncoding.Strict().DecodeString(verifier.submission.Challenge)
	if err != nil || len(rawChallenge) != int(deviceauthv2.DeviceAuthenticationV2ChallengeBytes) || len(expected.ChallengeDigest) != sha256.Size {
		return errors.New("invalid proof")
	}
	challengeDigest := sha256.Sum256(rawChallenge)
	if subtle.ConstantTimeCompare(challengeDigest[:], expected.ChallengeDigest) != 1 {
		return errors.New("invalid proof")
	}
	envelope := deviceauthv2.SignedEnvelope{
		ProtocolVersion: uint8(deviceauthv2.DeviceAuthenticationV2ProtocolVersion),
		InstanceID:      expected.InstanceID, ProofKind: proofKind,
		Challenge: verifier.submission.Challenge, ChallengeID: expected.ChallengeID,
		DeviceID: expected.DeviceID, KeyID: expected.KeyID, Method: expected.Method,
		RegisteredRoute: expected.Route, IssuedAt: uint64(expected.IssuedAtUnix),
		ExpiresAt: uint64(expected.ExpiresAtUnix), BodyDigest: encode(expected.BodyDigest),
	}
	if verifier.submission.ChallengeID != envelope.ChallengeID || verifier.submission.DeviceID != envelope.DeviceID || verifier.submission.KeyID != envelope.KeyID {
		return errors.New("invalid proof")
	}
	if verifier.submission.BodyDigest != envelope.BodyDigest {
		return errors.New("invalid proof")
	}
	if _, err := deviceauthv2.BuildSignedBytes(envelope); err != nil {
		return errors.New("invalid proof")
	}
	publicKey := encode(expected.PublicKey)
	verified, err := deviceauthv2.VerifySignature(publicKey, verifier.submission.Signature, envelope)
	if err != nil || !verified || len(expected.PublicKey) == 0 {
		return errors.New("invalid proof")
	}
	return nil
}

func v2ProofKind(purpose string) (string, bool) {
	switch purpose {
	case "claim-possession", "claim-consumption":
		return "enrollment-key-possession", true
	case "device-session":
		return "device-session", true
	default:
		return "", false
	}
}
