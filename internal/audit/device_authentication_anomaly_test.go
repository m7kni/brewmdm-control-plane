package audit

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestDeviceAuthenticationAnomalyPayloadIsClosedAndContainsOnlyInvestigationFacts(t *testing.T) {
	t.Parallel()
	deviceID := "11111111-1111-4111-8111-111111111111"
	keyID := "22222222-2222-4222-8222-222222222222"
	challengeID := "33333333-3333-4333-8333-333333333333"
	operationID := "44444444-4444-4444-8444-444444444444"

	tests := []struct {
		name        string
		new         func() (Entry, error)
		class       DeviceAuthenticationAnomalyClass
		ceremony    string
		expected    string
		observed    string
		disposition DeviceAuthenticationAnomalyDisposition
		challenge   any
		operation   any
	}{
		{
			name: "unbound session challenge",
			new: func() (Entry, error) {
				return NewDeviceSessionAuthenticationAnomaly(DeviceAuthenticationSessionChallengeUnbound, DeviceAuthenticationAnomalyRefused, deviceID, keyID, challengeID)
			},
			class: DeviceAuthenticationSessionChallengeUnbound, ceremony: "device-session",
			expected: "challenge-bound-to-device-key", observed: "challenge-not-bound-to-device-key",
			disposition: DeviceAuthenticationAnomalyRefused, challenge: challengeID,
		},
		{
			name: "terminal session challenge",
			new: func() (Entry, error) {
				return NewDeviceSessionAuthenticationAnomaly(DeviceAuthenticationSessionChallengeTerminal, DeviceAuthenticationAnomalyRefused, deviceID, keyID, challengeID)
			},
			class: DeviceAuthenticationSessionChallengeTerminal, ceremony: "device-session",
			expected: "challenge-pending", observed: "challenge-terminal",
			disposition: DeviceAuthenticationAnomalyRefused, challenge: challengeID,
		},
		{
			name: "expired session challenge",
			new: func() (Entry, error) {
				return NewDeviceSessionAuthenticationAnomaly(DeviceAuthenticationSessionChallengeExpired, DeviceAuthenticationAnomalyTolerated, deviceID, keyID, challengeID)
			},
			class: DeviceAuthenticationSessionChallengeExpired, ceremony: "device-session",
			expected: "challenge-unexpired", observed: "challenge-expired",
			disposition: DeviceAuthenticationAnomalyTolerated, challenge: challengeID,
		},
		{
			name: "invalid session challenge state",
			new: func() (Entry, error) {
				return NewDeviceSessionAuthenticationAnomaly(DeviceAuthenticationSessionChallengeStateInvalid, DeviceAuthenticationAnomalyRefused, deviceID, keyID, challengeID)
			},
			class: DeviceAuthenticationSessionChallengeStateInvalid, ceremony: "device-session",
			expected: "challenge-state-valid", observed: "challenge-state-invalid",
			disposition: DeviceAuthenticationAnomalyRefused, challenge: challengeID,
		},
		{
			name: "invalid session proof",
			new: func() (Entry, error) {
				return NewDeviceSessionAuthenticationAnomaly(DeviceAuthenticationSessionProofVerificationFailed, DeviceAuthenticationAnomalyRefused, deviceID, keyID, challengeID)
			},
			class: DeviceAuthenticationSessionProofVerificationFailed, ceremony: "device-session",
			expected: "proof-valid", observed: "proof-invalid",
			disposition: DeviceAuthenticationAnomalyRefused, challenge: challengeID,
		},
		{
			name: "invalid current-key rotation proof",
			new: func() (Entry, error) {
				return NewDeviceRotationAuthenticationAnomaly(DeviceAuthenticationRotationCurrentProofVerificationFailed, DeviceAuthenticationAnomalyRefused, deviceID, keyID, operationID)
			},
			class: DeviceAuthenticationRotationCurrentProofVerificationFailed, ceremony: "device-key-rotation",
			expected: "current-key-proof-valid", observed: "current-key-proof-invalid",
			disposition: DeviceAuthenticationAnomalyRefused, operation: operationID,
		},
		{
			name: "invalid proposed-key rotation proof",
			new: func() (Entry, error) {
				return NewDeviceRotationAuthenticationAnomaly(DeviceAuthenticationRotationProposedProofVerificationFailed, DeviceAuthenticationAnomalyRefused, deviceID, keyID, operationID)
			},
			class: DeviceAuthenticationRotationProposedProofVerificationFailed, ceremony: "device-key-rotation",
			expected: "proposed-key-proof-valid", observed: "proposed-key-proof-invalid",
			disposition: DeviceAuthenticationAnomalyRefused, operation: operationID,
		},
		{
			name: "invalid current and proposed-key rotation proofs",
			new: func() (Entry, error) {
				return NewDeviceRotationAuthenticationAnomaly(DeviceAuthenticationRotationProofsVerificationFailed, DeviceAuthenticationAnomalyRefused, deviceID, keyID, operationID)
			},
			class: DeviceAuthenticationRotationProofsVerificationFailed, ceremony: "device-key-rotation",
			expected: "current-and-proposed-key-proofs-valid", observed: "current-and-proposed-key-proofs-invalid",
			disposition: DeviceAuthenticationAnomalyRefused, operation: operationID,
		},
		{
			name: "enrolment with the key of an active endpoint",
			new: func() (Entry, error) {
				return NewDeviceEnrolmentKeyHeldAnomaly(deviceID, keyID, challengeID)
			},
			class: DeviceAuthenticationEnrolmentKeyHeld, ceremony: "device-enrolment",
			expected: "key-not-held-by-active-endpoint", observed: "key-held-by-active-endpoint",
			disposition: DeviceAuthenticationAnomalyRefused, challenge: challengeID,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			entry, err := test.new()
			if err != nil {
				t.Fatal(err)
			}
			record, err := postgresEvent(entry)
			if err != nil {
				t.Fatal(err)
			}
			if record.eventType != string(DeviceAuthenticationAnomaly) || record.actor.Valid || record.actorDevice.Valid || !record.subject.Valid || uuid.UUID(record.subject.Bytes).String() != deviceID {
				t.Fatalf("anomaly record identity = %#v", record)
			}
			var got map[string]any
			if err := json.Unmarshal(record.data, &got); err != nil {
				t.Fatalf("decode anomaly data: %v", err)
			}
			want := map[string]any{
				"schemaVersion": float64(1),
				"anomalyClass":  string(test.class),
				"ceremony":      test.ceremony,
				"expected":      test.expected,
				"observed":      test.observed,
				"disposition":   string(test.disposition),
				"deviceId":      deviceID,
				"keyId":         keyID,
				"challengeId":   test.challenge,
				"operationId":   test.operation,
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("anomaly data = %#v, want %#v", got, want)
			}
			for _, forbidden := range []string{"signature", "publicKey", "token", "digest", "requestBody", "error", "credential"} {
				if strings.Contains(string(record.data), forbidden) {
					t.Fatalf("anomaly data contains forbidden credential field %q: %s", forbidden, record.data)
				}
			}
		})
	}
}

func TestDeviceAuthenticationAnomalyConstructorsRejectOpenOrCredentialMaterial(t *testing.T) {
	t.Parallel()
	deviceID := "11111111-1111-4111-8111-111111111111"
	keyID := "22222222-2222-4222-8222-222222222222"
	relatedID := "33333333-3333-4333-8333-333333333333"
	invalidIdentifier := "credential-material-must-not-enter-audit"

	if _, err := NewDeviceSessionAuthenticationAnomaly("open-class", DeviceAuthenticationAnomalyRefused, deviceID, keyID, relatedID); err == nil {
		t.Fatal("session anomaly accepted an open class")
	}
	if _, err := NewDeviceRotationAuthenticationAnomaly(DeviceAuthenticationRotationCurrentProofVerificationFailed, "open-disposition", deviceID, keyID, relatedID); err == nil {
		t.Fatal("rotation anomaly accepted an open disposition")
	}
	if _, err := NewDeviceRotationAuthenticationAnomaly(DeviceAuthenticationRotationCurrentProofVerificationFailed, DeviceAuthenticationAnomalyTolerated, deviceID, keyID, relatedID); err == nil {
		t.Fatal("rotation proof failure accepted a tolerated disposition")
	}
	for name, values := range map[string][3]string{
		"device":           {invalidIdentifier, keyID, relatedID},
		"key":              {deviceID, invalidIdentifier, relatedID},
		"related identity": {deviceID, keyID, invalidIdentifier},
	} {
		values := values
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := NewDeviceSessionAuthenticationAnomaly(DeviceAuthenticationSessionProofVerificationFailed, DeviceAuthenticationAnomalyRefused, values[0], values[1], values[2]); err == nil {
				t.Fatal("session anomaly accepted credential material through an identity field")
			}
			if _, err := NewDeviceRotationAuthenticationAnomaly(DeviceAuthenticationRotationCurrentProofVerificationFailed, DeviceAuthenticationAnomalyRefused, values[0], values[1], values[2]); err == nil {
				t.Fatal("rotation anomaly accepted credential material through an identity field")
			}
		})
	}
}
