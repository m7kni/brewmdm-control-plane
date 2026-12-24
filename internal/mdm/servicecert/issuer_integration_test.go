package servicecert_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/servicecert"
)

// errorDescriptionCanary is device-reported error text. It must never reach a
// delivery state.
const errorDescriptionCanary = "ISSUER-ERROR-TEXT-CANARY-4b19"

// scepError answers one InstallProfile with an Error whose ErrorChain names a
// MCSCEPErrorDomain code, as an Apple device does when its SCEP request fails.
func (f *fixture) scepError(t *testing.T, enrolment uuid.UUID, commandUUID string, code int) {
	t.Helper()
	raw := `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CommandUUID</key><string>` + commandUUID + `</string><key>Status</key><string>Error</string>` +
		`<key>ErrorChain</key><array><dict><key>ErrorCode</key><integer>4001</integer><key>ErrorDomain</key><string>MCInstallationErrorDomain</string><key>LocalizedDescription</key><string>` + errorDescriptionCanary + `</string></dict>` +
		`<dict><key>ErrorCode</key><integer>` + itoa(code) + `</integer><key>ErrorDomain</key><string>MCSCEPErrorDomain</string><key>LocalizedDescription</key><string>` + errorDescriptionCanary + `</string></dict></array></dict></plist>`
	if _, err := f.queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{CommandUUID: commandUUID, Status: "Error", Raw: []byte(raw)}); err != nil {
		t.Fatal(err)
	}
}

func itoa(value int) string {
	raw, _ := json.Marshal(value)
	return string(raw)
}

// stateJSON is one enrolment's delivery state as the list route serialises it,
// with the configuration's own keys.
func (f *fixture) stateJSON(t *testing.T, enrolment uuid.UUID) (map[string]any, map[string]any) {
	t.Helper()
	summaries, err := f.service.List(f.ctx, f.owner)
	if err != nil || len(summaries) != 1 {
		t.Fatalf("list = %v, %v", summaries, err)
	}
	raw, err := json.Marshal(summaries[0])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), errorDescriptionCanary) {
		t.Fatal("device error text reached the delivery state")
	}
	var summary map[string]any
	if err := json.Unmarshal(raw, &summary); err != nil {
		t.Fatal(err)
	}
	for _, item := range summary["deliveries"].([]any) {
		if delivery := item.(map[string]any); delivery["enrolmentId"] == enrolment.String() {
			return summary, delivery
		}
	}
	t.Fatal("no delivery state")
	return nil, nil
}

// BMC-0206.07 AC1/AC2: the configuration states its delivery channel; a
// device's report that the external CA was unreachable or answered unusably
// reads as issuer-unavailable, on a first install (queued again by the Owner)
// and on a renewal (the installed certificate stays in service and the sweep
// states when it retries). A device-side SCEP fault stays a plain failure.
func TestIssuerUnavailabilityIsAnActionableState(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	mac := f.enrol(t, "mac-channel", "macos", "Mac", "macOS")
	if _, err := f.service.Save(f.ctx, f.owner, "lab-network", servicecert.Input{Settings: settings(), Challenge: []byte(canary), RecoveryBoundaryAcknowledged: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", mac.String(), false); err != nil {
		t.Fatal(err)
	}
	first, _ := f.deliver(t, mac)
	f.scepError(t, mac, first, 22005)
	summary, state := f.stateJSON(t, mac)
	if summary["channel"] != "device" {
		t.Errorf("configuration channel = %v", summary["channel"])
	}
	if state["state"] != "issuer-unavailable" || state["nextRetryAt"] != nil || state["installedAt"] != nil {
		t.Fatalf("first install refused by an unreachable CA = %v", state)
	}
	if queued := f.reconcile(t); queued != 0 {
		t.Fatalf("a failed first install was retried automatically: %d", queued)
	}

	// The Owner queues it again once the CA is back; the device installs it.
	if _, err := f.service.Deliver(f.ctx, f.owner, "lab-network", mac.String(), false); err != nil {
		t.Fatal(err)
	}
	second, _ := f.deliver(t, mac)
	f.result(t, mac, second, "Acknowledged")
	if queued := f.reconcile(t); queued != 0 {
		t.Fatalf("renewal queued outside the window: %d", queued)
	}

	// Inside the renewal window the CA answers unusably: the installed
	// certificate stays the fallback and the retry time is stated.
	f.age(t, "77 days")
	if queued := f.reconcile(t); queued != 1 {
		t.Fatalf("renewals queued = %d", queued)
	}
	renewal, _ := f.deliver(t, mac)
	f.scepError(t, mac, renewal, 22013)
	f.reconcile(t)
	_, state = f.stateJSON(t, mac)
	if state["state"] != "issuer-unavailable" || state["installedAt"] == nil || state["expiresAt"] == nil {
		t.Fatalf("renewal refused by the CA = %v", state)
	}
	retryAt, err := time.Parse(time.RFC3339Nano, toString(state["nextRetryAt"]))
	if err != nil {
		t.Fatalf("nextRetryAt = %v (%v)", state["nextRetryAt"], err)
	}
	var failedAt time.Time
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT outcome_at FROM mdm_service_certificate_deliveries WHERE enrolment_id=$1 AND generation=3`, mac).Scan(&failedAt); err != nil {
		t.Fatal(err)
	}
	if !retryAt.Equal(failedAt.Add(time.Duration(f.service.Limits().RenewalRetrySeconds) * time.Second)) { // #nosec G115 -- bounded below MaxInt32 by the limits reader.
		t.Fatalf("nextRetryAt %v, failed at %v", retryAt, failedAt)
	}

	// After the retry interval the renewal is queued again; a device-side
	// key-generation fault is a plain renewal failure, not the issuer.
	f.age(t, "2 hours")
	if queued := f.reconcile(t); queued != 1 {
		t.Fatalf("retry queued = %d", queued)
	}
	retry, _ := f.deliver(t, mac)
	f.scepError(t, mac, retry, 22001)
	f.reconcile(t)
	if _, state = f.stateJSON(t, mac); state["state"] != servicecert.StateRenewalFailed || state["nextRetryAt"] == nil {
		t.Fatalf("device-side renewal fault = %v", state)
	}
	f.assertNoCanary(t, "final")
}

func toString(value any) string {
	text, _ := value.(string)
	return text
}
