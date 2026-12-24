package httpapi

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Like the existing MDM handler fixtures, compare every fresh response field
// with the committed capture, normalizing only independently checked volatile
// public identities and clocks. Never remove unknown fields or manufacture
// missing keys: a producer shape change must reach the strict client tests.
func assertADEApplicationCapture(t *testing.T, name string, wire []byte, userID, enrolmentID, requestID string, operationDate, identityExpiry time.Time) {
	t.Helper()
	expectedWire, err := os.ReadFile(filepath.Join("testdata", "ade-read", name)) // #nosec G304 -- names are closed capture cases in the application-router test.
	if err != nil {
		t.Fatal(err)
	}
	var actual, expected map[string]any
	if json.Unmarshal(wire, &actual) != nil || json.Unmarshal(expectedWire, &expected) != nil {
		t.Fatal("invalid captured object")
	}
	switch name {
	case "session.json":
		adeCaptureIdentity(t, actual, expected, "userId", userID)
		adeCaptureTime(t, actual, expected, "idleExpiresAt")
		adeCaptureTime(t, actual, expected, "absoluteExpiresAt")
	case "unavailable.json":
		adeCaptureIdentity(t, actual, expected, "requestId", requestID)
	case "enrolment-detail.json":
		a, aok := actual["enrolment"].(map[string]any)
		e, eok := expected["enrolment"].(map[string]any)
		if aok && eok {
			adeCaptureIdentity(t, a, e, "enrolmentId", enrolmentID)
			adeCaptureTime(t, a, e, "createdAt")
			adeCaptureTime(t, a, e, "lastSeenAt")
		}
		a, aok = actual["declarativeChannel"].(map[string]any)
		e, eok = expected["declarativeChannel"].(map[string]any)
		if !aok || !eok {
			t.Fatal("capture lacks the exact enrolment's declarative channel")
		}
		adeCaptureIdentity(t, a, e, "enrolmentId", enrolmentID)
		a, aok = actual["identity"].(map[string]any)
		e, eok = expected["identity"].(map[string]any)
		if aok && eok {
			text, _ := a["expiresAt"].(string)
			expiry, err := time.Parse(time.RFC3339Nano, text)
			if err != nil || identityExpiry.IsZero() || !expiry.Equal(identityExpiry) {
				t.Fatal("identity expiry differs from the fixture's issued certificate")
			}
			adeCaptureTime(t, a, e, "expiresAt")
		}
	default:
		adeCaptureTime(t, actual, expected, "asOf")
		a, aok := actual["sync"].(map[string]any)
		e, eok := expected["sync"].(map[string]any)
		if aok && eok {
			adeCaptureTime(t, a, e, "startedAt")
			adeCaptureTime(t, a, e, "completedAt")
		}
		if devices, ok := actual["devices"].([]any); ok {
			want, ok := expected["devices"].([]any)
			if ok && len(devices) == len(want) {
				for i, device := range devices {
					adeCaptureRecord(t, device, want[i], enrolmentID, operationDate)
				}
			}
		}
		if device, ok := actual["device"].(map[string]any); ok {
			adeCaptureRecord(t, device, expected["device"], enrolmentID, operationDate)
		}
	}
	if !reflect.DeepEqual(actual, expected) {
		t.Fatalf("fresh application capture %s changed shape/value; response bodies withheld; regenerate only after reviewing intended wire changes", name)
	}
}
func adeCaptureRecord(t *testing.T, actual, expected any, enrolmentID string, operationDate time.Time) {
	t.Helper()
	a, aok := actual.(map[string]any)
	e, eok := expected.(map[string]any)
	if !aok || !eok {
		return
	}
	operation, aok := a["lastSyncOp"].(map[string]any)
	wantOperation, eok := e["lastSyncOp"].(map[string]any)
	if aok && eok {
		text, ok := operation["date"].(string)
		if !ok {
			t.Fatal("missing provider operation date")
		}
		date, err := time.Parse(time.RFC3339Nano, text)
		if err != nil || operationDate.IsZero() || !date.Equal(operationDate) {
			t.Fatal("operation date differs from the actual provider fixture input")
		}
		adeCaptureTime(t, operation, wantOperation, "date")
	}
	ae, aok := a["enrollment"].(map[string]any)
	ee, eok := e["enrollment"].(map[string]any)
	if !aok || !eok {
		return
	}
	active, aok := ae["active"].(map[string]any)
	wantActive, eok := ee["active"].(map[string]any)
	if aok && eok {
		adeCaptureIdentity(t, active, wantActive, "enrolmentId", enrolmentID)
		adeCaptureTime(t, active, wantActive, "activatedAt")
	}
	pending, aok := ae["pending"].(map[string]any)
	wantPending, eok := ee["pending"].(map[string]any)
	if aok && eok {
		adeCaptureTime(t, pending, wantPending, "reservedAt")
		adeCaptureTime(t, pending, wantPending, "deadline")
	}
}
func adeCaptureIdentity(t *testing.T, actual, expected map[string]any, key, current string) {
	t.Helper()
	value, ok := actual[key].(string)
	if !ok || value != current {
		t.Fatalf("%s is not the actual fixture identity", key)
	}
	for _, candidate := range []any{value, expected[key]} {
		text, ok := candidate.(string)
		if !ok {
			t.Fatalf("%s is not a captured UUID", key)
		}
		id, err := uuid.Parse(text)
		if err != nil || id == uuid.Nil || id.String() != text {
			t.Fatalf("%s is not a canonical nonzero UUID", key)
		}
	}
	actual[key] = expected[key]
}
func adeCaptureTime(t *testing.T, actual, expected map[string]any, key string) {
	t.Helper()
	value, exists := actual[key]
	want, wantExists := expected[key]
	if !exists || !wantExists {
		t.Fatalf("missing captured clock %s", key)
	}
	if value == nil && want == nil {
		return
	}
	for _, candidate := range []any{value, want} {
		text, ok := candidate.(string)
		if !ok {
			t.Fatalf("%s changed nullable clock presence/type", key)
		}
		at, err := time.Parse(time.RFC3339Nano, text)
		if err != nil || at.IsZero() {
			t.Fatalf("%s is not a valid nonzero clock", key)
		}
	}
	actual[key] = want
}
