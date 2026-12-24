package servicecert

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/micromdm/plist"
)

func errorChain(t *testing.T, entries ...map[string]any) []byte {
	t.Helper()
	chain := make([]any, 0, len(entries))
	for _, entry := range entries {
		chain = append(chain, entry)
	}
	raw, err := plist.Marshal(map[string]any{"Status": "Error", "CommandUUID": uuid.NewString(), "ErrorChain": chain})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Only an MCSCEPErrorDomain code that means the CA could not be reached or gave
// no usable answer is issuer unavailability; a device-side SCEP fault, another
// domain or an unreadable result is a plain failure.
func TestIssuerUnavailabilityReadsOnlyIssuerFaults(t *testing.T) {
	install := map[string]any{"ErrorDomain": "MCInstallationErrorDomain", "ErrorCode": 4001, "LocalizedDescription": "The profile could not be installed."}
	for _, code := range []int{22002, 22003, 22005, 22006, 22013} {
		if !issuerUnavailable(errorChain(t, install, map[string]any{"ErrorDomain": "MCSCEPErrorDomain", "ErrorCode": code})) {
			t.Errorf("code %d: not issuer unavailability", code)
		}
	}
	for name, raw := range map[string][]byte{
		"key generation": errorChain(t, install, map[string]any{"ErrorDomain": "MCSCEPErrorDomain", "ErrorCode": 22001}),
		"identity store": errorChain(t, install, map[string]any{"ErrorDomain": "MCSCEPErrorDomain", "ErrorCode": 22008}),
		"other domain":   errorChain(t, map[string]any{"ErrorDomain": "NSURLErrorDomain", "ErrorCode": 22005}),
		"no chain":       errorChain(t),
		"empty":          nil,
		"not a plist":    []byte("not a plist"),
	} {
		if issuerUnavailable(raw) {
			t.Errorf("%s: read as issuer unavailability", name)
		}
	}
}

// An expired certificate reads as expired whatever the latest cause; an
// issuer fault on a renewal keeps the installed fallback and states when the
// sweep retries; a first install the issuer refused is not retried
// automatically.
func TestStateOfOrdersIssuerUnavailability(t *testing.T) {
	enrolment := uuid.New()
	installedAt := time.Date(2026, 8, 1, 10, 0, 0, 0, time.UTC)
	failedAt := installedAt.Add(80 * 24 * time.Hour)
	installed := deliveryRow{enrolment: enrolment, generation: 1, revision: 1, reason: "install", outcome: "installed", outcomeAt: &installedAt, validity: 90, renewal: 14}
	renewal := deliveryRow{enrolment: enrolment, generation: 2, revision: 1, reason: "renewal", outcome: "failed", outcomeAt: &failedAt, validity: 90, renewal: 14, issuerFault: true}

	state := stateOf([]deliveryRow{installed, renewal}, failedAt, time.Hour)
	if state.State != StateIssuerUnavailable || state.InstalledAt == nil || !state.InstalledAt.Equal(installedAt) || state.NextRetryAt == nil || !state.NextRetryAt.Equal(failedAt.Add(time.Hour)) {
		t.Fatalf("renewal issuer fault = %+v", state)
	}
	if expired := stateOf([]deliveryRow{installed, renewal}, installedAt.Add(91*24*time.Hour), time.Hour); expired.State != StateExpired || expired.NextRetryAt == nil {
		t.Fatalf("expired = %+v", expired)
	}
	renewal.issuerFault = false
	if failed := stateOf([]deliveryRow{installed, renewal}, failedAt, time.Hour); failed.State != StateRenewalFailed || failed.NextRetryAt == nil {
		t.Fatalf("device-side renewal failure = %+v", failed)
	}
	first := deliveryRow{enrolment: enrolment, generation: 1, revision: 1, reason: "install", outcome: "failed", outcomeAt: &installedAt, validity: 90, renewal: 14, issuerFault: true}
	if refused := stateOf([]deliveryRow{first}, failedAt, time.Hour); refused.State != StateIssuerUnavailable || refused.NextRetryAt != nil || refused.InstalledAt != nil {
		t.Fatalf("first install issuer fault = %+v", refused)
	}
	first.issuerFault = false
	if refused := stateOf([]deliveryRow{first}, failedAt, time.Hour); refused.State != StateInstallFailed {
		t.Fatalf("first install failure = %+v", refused)
	}
}
