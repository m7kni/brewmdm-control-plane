package deviceread

import (
	"encoding/json"
	"strings"
	"testing"

	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

func lockBool(value bool) *bool { return &value }

func lockMac(version, enrolment string, supervisionKnown, supervised, ade bool) mdmschema.Target {
	return mdmschema.Target{OS: "macOS", OSVersion: version, Channel: "device", Enrollment: enrolment, Scope: "system", Platform: "macos", ModelFamily: "Mac", SupervisionKnown: supervisionKnown, Supervised: supervised, ADE: ade}
}

type lockWant struct{ support, reason string }

func assertLockReport(t *testing.T, label string, report LockReport, want lockWant) {
	t.Helper()
	assertLockVerdict(t, label, LockVerdict{Support: report.Support, Reason: report.Reason}, want)
}

func assertLockVerdict(t *testing.T, label string, got LockVerdict, want lockWant) {
	t.Helper()
	if got.Support != want.support {
		t.Fatalf("%s support = %q, want %q (reason %v)", label, got.Support, want.support, got.Reason)
	}
	switch {
	case want.reason == "" && got.Reason != nil:
		t.Fatalf("%s reason = %q, want none", label, *got.Reason)
	case want.reason != "" && (got.Reason == nil || *got.Reason != want.reason):
		t.Fatalf("%s reason = %v, want %q", label, got.Reason, want.reason)
	}
}

func TestLockStateJSONCarriesNoIdentifiers(t *testing.T) {
	state := ProjectLockState(LockEvidence{Active: true, Target: lockMac("27.0", "supervised", true, true, true), AppleSilicon: lockBool(true)})
	encoded, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"recoveryLock":{"support":"supported","reason":null,"enabled":null,"observedAt":null},"activationLock":{"support":"supported","reason":null,"enabled":null,"observedAt":null,"bypassEscrow":{"support":"supported","reason":null}},"evidence":{"platform":"macos","appleSilicon":true,"supervised":true,"enrolmentMode":"supervised","ade":true}}`
	if string(encoded) != want {
		t.Fatalf("lock state JSON = %s", encoded)
	}
	for _, forbidden := range []string{"serial", "udid", "token", "password", "code"} {
		if strings.Contains(strings.ToLower(string(encoded)), forbidden) {
			t.Fatalf("lock state JSON mentions %q", forbidden)
		}
	}
}

func TestDecodeLockFactOnlyReadsBooleans(t *testing.T) {
	for raw, want := range map[string]*bool{"true": lockBool(true), "false": lockBool(false), "null": nil, `"true"`: nil, "1": nil, "{}": nil, "": nil} {
		got := decodeLockFact(json.RawMessage(raw))
		if (got == nil) != (want == nil) || got != nil && *got != *want {
			t.Fatalf("decodeLockFact(%q) = %v, want %v", raw, got, want)
		}
	}
}
