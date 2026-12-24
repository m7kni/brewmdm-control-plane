package httpapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/activationlock"
)

// BMC-0355: the console tells each reveal refusal apart by status and public
// code. A clone-flagged passkey is a 403 with its own code; a missing
// capability or any other refused assertion stays the generic forbidden; a
// replaced escrow is a 409.
func TestActivationLockRevealRefusalsAreDistinct(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{"missing capability or refused assertion", activationlock.ErrForbidden, http.StatusForbidden, "forbidden"},
		{"replaced escrow", activationlock.ErrConflict, http.StatusConflict, "invalid-state"},
		{"no escrowed code", activationlock.ErrNotFound, http.StatusConflict, "invalid-state"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			recorder := httptest.NewRecorder()
			writeActivationLockFailure(recorder, test.err)
			var body map[string]any
			if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if recorder.Code != test.status || body["error"] != test.code || recorder.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("status=%d body=%v, want %d %q", recorder.Code, body, test.status, test.code)
			}
			if body["retryable"] != false || body["requestId"] == nil || body["cause"] == nil {
				t.Fatalf("failure metadata missing: %v", body)
			}
		})
	}
}

// #4330: a request refused because the device cannot take organisation-linked
// Activation Lock names one closed reason in cause, with no identifier, while
// the same sentinel without a reason stays the generic conflict.
func TestActivationLockServerUnavailableRefusalNamesClosedReason(t *testing.T) {
	t.Parallel()
	// The console recognises these wire values in this order.
	want := []activationlock.ServerUnavailableReason{
		"apple-business-not-connected", "device-not-eligible", "device-not-linked", "enrolment-inactive",
	}
	if got := activationlock.ServerUnavailableReasons(); !slices.Equal(got, want) {
		t.Fatalf("server unavailable reasons = %v, want %v", got, want)
	}
	for _, reason := range want {
		t.Run(string(reason), func(t *testing.T) {
			t.Parallel()
			recorder := httptest.NewRecorder()
			writeActivationLockFailure(recorder, fmt.Errorf("enable: %w", &activationlock.ServerUnavailableError{Reason: reason}))
			var body map[string]any
			if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if recorder.Code != http.StatusConflict || body["error"] != "invalid-state" || body["cause"] != string(reason) || body["retryable"] != false {
				t.Fatalf("status=%d body=%v, want 409 invalid-state cause %q", recorder.Code, body, reason)
			}
		})
	}
	recorder := httptest.NewRecorder()
	writeActivationLockFailure(recorder, activationlock.ErrServerBindingStale)
	if recorder.Code != http.StatusConflict || !strings.Contains(recorder.Body.String(), "The request conflicts with current state.") {
		t.Fatalf("a binding refusal with no reason = %d %s", recorder.Code, recorder.Body.String())
	}
	document := map[string]any{"paths": map[string]any{}}
	addMDMActivationLockOpenAPI(document)
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	for _, reason := range want {
		if !strings.Contains(string(encoded), `"`+string(reason)+`"`) {
			t.Fatalf("OpenAPI status schema omits reason %q", reason)
		}
	}
}

// The console e2e fixtures serve this value-free status for the shared iPhone
// enrolment. It is the server's own Status encoding, so a renamed or added
// field fails here before a browser proof can pass against a stale shape.
func TestActivationLockStatusConsoleFixture(t *testing.T) {
	t.Parallel()
	ptr := func(value time.Time) *time.Time { return &value }
	platform, enabled := "ios", false
	status := activationlock.Status{
		EnrolmentID:              uuid.MustParse("11111111-1111-4111-8111-111111111111"),
		Custody:                  "escrowed",
		Platform:                 &platform,
		WindowStartedAt:          ptr(time.Date(2026, 10, 13, 9, 0, 0, 0, time.UTC)),
		WindowEndsAt:             ptr(time.Date(2026, 10, 28, 9, 0, 0, 0, time.UTC)),
		LastRequestedAt:          ptr(time.Date(2026, 10, 13, 9, 5, 0, 0, time.UTC)),
		EscrowedAt:               ptr(time.Date(2026, 10, 13, 9, 6, 0, 0, time.UTC)),
		EscrowCurrent:            true,
		ActivationLockEnabled:    &enabled,
		ActivationLockObservedAt: ptr(time.Date(2026, 10, 13, 10, 0, 0, 0, time.UTC)),
	}
	encoded, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join("testdata", "mdm-enrolment-read", "activation-lock.json")
	if os.Getenv("UPDATE_MDM_ENROLMENT_READ_FIXTURES") == "1" {
		if err := os.WriteFile(filename, append(encoded, '\n'), 0600); err != nil {
			t.Fatal(err)
		}
	}
	fixture, err := os.ReadFile(filename) // #nosec G304 -- fixed fixture path.
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.TrimSpace(fixture), encoded) {
		t.Fatalf("activation-lock.json differs from the server Status encoding:\n got %s\nwant %s", fixture, encoded)
	}
}
