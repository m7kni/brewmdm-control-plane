package endpoint_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

func TestDeviceAuthV2VerifierUsesOnlyLockedEnvelopeAuthority(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	rawChallenge := bytes.Repeat([]byte{7}, int(deviceauthv2.DeviceAuthenticationV2ChallengeBytes))
	challengeDigest := sha256.Sum256(rawChallenge)
	expected := endpoint.ProofExpectation{InstanceID: "10000000-0000-4000-8000-000000000001", Purpose: "device-session", DeviceID: "20000000-0000-4000-8000-000000000001", KeyID: "30000000-0000-4000-8000-000000000001", PublicKey: publicKey, ChallengeID: "40000000-0000-4000-8000-000000000001", ChallengeDigest: challengeDigest[:], BodyDigest: make([]byte, deviceauthv2.DeviceAuthenticationV2DigestBytes), Method: "POST", Route: "/agent/v1/authentication/session", IssuedAtUnix: 1, ExpiresAtUnix: 2}
	envelope := deviceauthv2.SignedEnvelope{ProtocolVersion: uint8(deviceauthv2.DeviceAuthenticationV2ProtocolVersion), InstanceID: expected.InstanceID, ProofKind: "device-session", Challenge: base64.RawURLEncoding.EncodeToString(rawChallenge), ChallengeID: expected.ChallengeID, DeviceID: expected.DeviceID, KeyID: expected.KeyID, Method: expected.Method, RegisteredRoute: expected.Route, IssuedAt: 1, ExpiresAt: 2, BodyDigest: base64.RawURLEncoding.EncodeToString(expected.BodyDigest)}
	signed, err := deviceauthv2.BuildSignedBytes(envelope)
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
	width := int(deviceauthv2.DeviceAuthenticationV2SignatureBytes / 2)
	raw := make([]byte, int(deviceauthv2.DeviceAuthenticationV2SignatureBytes))
	r.FillBytes(raw[:width])
	s.FillBytes(raw[width:])
	submission := endpoint.CompactProofSubmission{Challenge: envelope.Challenge, ChallengeID: expected.ChallengeID, DeviceID: expected.DeviceID, KeyID: expected.KeyID, BodyDigest: envelope.BodyDigest, Signature: base64.RawURLEncoding.EncodeToString(raw)}
	if err := endpoint.VerifyLockedProof(context.Background(), endpoint.NewDeviceAuthV2Verifier(submission), expected); err != nil {
		t.Fatalf("valid proof: %v", err)
	}
	substitutedDigest := make([]byte, deviceauthv2.DeviceAuthenticationV2DigestBytes)
	substitutedDigest[0] = 1
	for _, candidate := range []struct {
		name       string
		bodyDigest string
	}{
		{name: "missing body digest", bodyDigest: ""},
		{name: "substituted body digest", bodyDigest: base64.RawURLEncoding.EncodeToString(substitutedDigest)},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			proof := submission
			proof.BodyDigest = candidate.bodyDigest
			if err := endpoint.VerifyLockedProof(context.Background(), endpoint.NewDeviceAuthV2Verifier(proof), expected); err == nil {
				t.Fatal("invalid body digest was accepted")
			}
		})
	}
	for _, candidate := range []struct {
		name      string
		challenge string
	}{
		{name: "missing challenge", challenge: ""},
		{name: "substituted challenge", challenge: base64.RawURLEncoding.EncodeToString(make([]byte, deviceauthv2.DeviceAuthenticationV2ChallengeBytes))},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			proof := submission
			proof.Challenge = candidate.challenge
			if err := endpoint.VerifyLockedProof(context.Background(), endpoint.NewDeviceAuthV2Verifier(proof), expected); err == nil {
				t.Fatal("invalid challenge was accepted")
			}
		})
	}
	bad := submission
	bad.DeviceID = "50000000-0000-4000-8000-000000000001"
	if err := endpoint.VerifyLockedProof(context.Background(), endpoint.NewDeviceAuthV2Verifier(bad), expected); err == nil {
		t.Fatal("substituted device was accepted")
	}
	for name, mutate := range map[string]func(*endpoint.ProofExpectation, *endpoint.CompactProofSubmission){
		"instance": func(expectation *endpoint.ProofExpectation, _ *endpoint.CompactProofSubmission) {
			expectation.InstanceID = "60000000-0000-4000-8000-000000000001"
		},
		"route": func(expectation *endpoint.ProofExpectation, _ *endpoint.CompactProofSubmission) {
			expectation.Route = "/agent/v1/enrollment/complete"
		},
		"body": func(expectation *endpoint.ProofExpectation, _ *endpoint.CompactProofSubmission) {
			expectation.BodyDigest[0]++
		},
		"key": func(expectation *endpoint.ProofExpectation, _ *endpoint.CompactProofSubmission) {
			expectation.PublicKey[0]++
		},
		"signature": func(_ *endpoint.ProofExpectation, candidate *endpoint.CompactProofSubmission) {
			candidate.Signature = base64.RawURLEncoding.EncodeToString(make([]byte, deviceauthv2.DeviceAuthenticationV2SignatureBytes))
		},
		"noncanonical": func(_ *endpoint.ProofExpectation, candidate *endpoint.CompactProofSubmission) {
			candidate.Signature += "="
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidateExpected := expected
			candidateExpected.BodyDigest = append([]byte(nil), expected.BodyDigest...)
			candidateExpected.PublicKey = append([]byte(nil), expected.PublicKey...)
			candidate := submission
			mutate(&candidateExpected, &candidate)
			if err := endpoint.VerifyLockedProof(context.Background(), endpoint.NewDeviceAuthV2Verifier(candidate), candidateExpected); err == nil {
				t.Fatal("invalid proof was accepted")
			}
		})
	}
	highS := new(big.Int).Sub(key.Params().N, s)
	highRaw := make([]byte, int(deviceauthv2.DeviceAuthenticationV2SignatureBytes))
	r.FillBytes(highRaw[:width])
	highS.FillBytes(highRaw[width:])
	highSubmission := submission
	highSubmission.Signature = base64.RawURLEncoding.EncodeToString(highRaw)
	if err := endpoint.VerifyLockedProof(context.Background(), endpoint.NewDeviceAuthV2Verifier(highSubmission), expected); err == nil {
		t.Fatal("high-S proof was accepted")
	}
	digestEnvelope := envelope
	digestEnvelope.Challenge = base64.RawURLEncoding.EncodeToString(expected.ChallengeDigest)
	digestSigned, err := deviceauthv2.BuildSignedBytes(digestEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	digestSignedHash := sha256.Sum256(digestSigned)
	r, s, err = ecdsa.Sign(rand.Reader, key, digestSignedHash[:])
	if err != nil {
		t.Fatal(err)
	}
	if s.Cmp(new(big.Int).Rsh(new(big.Int).Set(key.Params().N), 1)) > 0 {
		s.Sub(key.Params().N, s)
	}
	r.FillBytes(raw[:width])
	s.FillBytes(raw[width:])
	digestSubmission := submission
	digestSubmission.Signature = base64.RawURLEncoding.EncodeToString(raw)
	if err := endpoint.VerifyLockedProof(context.Background(), endpoint.NewDeviceAuthV2Verifier(digestSubmission), expected); err == nil {
		t.Fatal("signature over stored challenge digest was accepted")
	}
}

func TestDeviceAuthV2VerifierBindsProofSubmissionBodyDigestForEnrollmentProofs(t *testing.T) {
	for _, purpose := range []string{"claim-possession", "claim-consumption"} {
		t.Run(purpose, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			publicKey, err := key.PublicKey.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			digest := make([]byte, deviceauthv2.DeviceAuthenticationV2DigestBytes)
			for index := range digest {
				digest[index] = byte(index + 1)
			}
			rawChallenge := bytes.Repeat([]byte{9}, int(deviceauthv2.DeviceAuthenticationV2ChallengeBytes))
			challengeDigest := sha256.Sum256(rawChallenge)
			expected := endpoint.ProofExpectation{
				InstanceID:      "10000000-0000-4000-8000-000000000001",
				Purpose:         purpose,
				DeviceID:        "20000000-0000-4000-8000-000000000001",
				KeyID:           "30000000-0000-4000-8000-000000000001",
				PublicKey:       publicKey,
				ChallengeID:     "40000000-0000-4000-8000-000000000001",
				ChallengeDigest: challengeDigest[:],
				BodyDigest:      digest,
				Method:          "POST",
				Route:           "/agent/v1/enrollment/complete",
				IssuedAtUnix:    1,
				ExpiresAtUnix:   2,
			}
			envelope := deviceauthv2.SignedEnvelope{
				ProtocolVersion: uint8(deviceauthv2.DeviceAuthenticationV2ProtocolVersion),
				InstanceID:      expected.InstanceID,
				ProofKind:       "enrollment-key-possession",
				Challenge:       base64.RawURLEncoding.EncodeToString(rawChallenge),
				ChallengeID:     expected.ChallengeID,
				DeviceID:        expected.DeviceID,
				KeyID:           expected.KeyID,
				Method:          expected.Method,
				RegisteredRoute: expected.Route,
				IssuedAt:        1,
				ExpiresAt:       2,
				BodyDigest:      base64.RawURLEncoding.EncodeToString(expected.BodyDigest),
			}
			signed, err := deviceauthv2.BuildSignedBytes(envelope)
			if err != nil {
				t.Fatal(err)
			}
			signedDigest := sha256.Sum256(signed)
			r, s, err := ecdsa.Sign(rand.Reader, key, signedDigest[:])
			if err != nil {
				t.Fatal(err)
			}
			if s.Cmp(new(big.Int).Rsh(new(big.Int).Set(key.Params().N), 1)) > 0 {
				s.Sub(key.Params().N, s)
			}
			width := int(deviceauthv2.DeviceAuthenticationV2SignatureBytes / 2)
			raw := make([]byte, int(deviceauthv2.DeviceAuthenticationV2SignatureBytes))
			r.FillBytes(raw[:width])
			s.FillBytes(raw[width:])
			wire, err := json.Marshal(map[string]any{
				"messageType":     "proof-submission",
				"protocolVersion": deviceauthv2.DeviceAuthenticationV2ProtocolVersion,
				"challenge":       envelope.Challenge,
				"challengeId":     expected.ChallengeID,
				"deviceId":        expected.DeviceID,
				"keyId":           expected.KeyID,
				"bodyDigest":      envelope.BodyDigest,
				"signature":       base64.RawURLEncoding.EncodeToString(raw),
			})
			if err != nil {
				t.Fatal(err)
			}
			transport, err := deviceauthv2.DecodeDeviceAuthenticationTransportV2(wire)
			if err != nil {
				t.Fatalf("decode client-shaped proof submission: %v", err)
			}
			submission := endpoint.CompactProofSubmission{
				Challenge:   transport["challenge"].(string),
				ChallengeID: transport["challengeId"].(string),
				DeviceID:    transport["deviceId"].(string),
				KeyID:       transport["keyId"].(string),
				BodyDigest:  transport["bodyDigest"].(string),
				Signature:   transport["signature"].(string),
			}
			if err := endpoint.VerifyLockedProof(context.Background(), endpoint.NewDeviceAuthV2Verifier(submission), expected); err != nil {
				t.Fatalf("valid enrollment proof submission: %v", err)
			}

			for _, candidate := range []struct {
				name       string
				bodyDigest string
			}{
				{name: "missing body digest", bodyDigest: ""},
				{name: "substituted body digest", bodyDigest: base64.RawURLEncoding.EncodeToString(make([]byte, deviceauthv2.DeviceAuthenticationV2DigestBytes))},
			} {
				t.Run(candidate.name, func(t *testing.T) {
					proof := submission
					proof.BodyDigest = candidate.bodyDigest
					if err := endpoint.VerifyLockedProof(context.Background(), endpoint.NewDeviceAuthV2Verifier(proof), expected); err == nil {
						t.Fatal("invalid body digest was accepted")
					}
				})
			}
		})
	}
}
