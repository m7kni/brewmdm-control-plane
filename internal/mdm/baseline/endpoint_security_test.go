package baseline

import (
	"strings"
	"testing"
)

// No row of the current revision carries the endpoint-security agent row that
// revision 2026.10.1 had, by family, reason or review trigger.
func TestEndpointSecurityExceptionIsRemoved(t *testing.T) {
	m := current(t)
	for _, row := range m.Rows {
		if row.Family == "endpoint-security-agent" {
			t.Errorf("%s: the endpoint-security-agent exception family is still in the manifest", row.Key)
		}
		if row.Exception == nil {
			continue
		}
		for _, field := range []string{row.Exception.Reason, row.Exception.Review} {
			if strings.Contains(field, "endpoint-security-owner-exception") || strings.Contains(field, "endpoint-security-exception") {
				t.Errorf("%s still carries the endpoint-security exception wording %q", row.Key, field)
			}
		}
	}
	for _, key := range []string{"laptop/endpoint-security-preferences", "laptop/endpoint-security-onboarding"} {
		row, ok := m.Row(key)
		if !ok || !row.Delivers() || row.Disposition != DispositionSupported {
			t.Errorf("%s is not an authorable supported row: %+v", key, row)
		}
	}
}

// The server keeps the agent removed as explicit thinned-server-posture
// exclusions, with the server-role review trigger and no exception wording.
func TestServerEndpointSecurityRemovalIsAThinnedPostureExclusion(t *testing.T) {
	m := current(t)
	for _, key := range []string{"server/endpoint-security-preferences", "server/endpoint-security-onboarding"} {
		row, ok := m.Row(key)
		if !ok || row.Disposition != DispositionScopedException || row.Delivers() {
			t.Fatalf("%s is not an explicit exclusion: %+v", key, row)
		}
		if row.Exception.Desired != DesiredAbsent || row.Exception.Reason != "server-endpoint-security-removed" || row.Exception.Review != "server-role-change" {
			t.Errorf("%s exclusion = %+v", key, row.Exception)
		}
	}
	// The other recorded exclusions stay explicit.
	for key, reason := range map[string]string{
		"server/disk-encryption": "server-encryption-owner-decision",
		"server/content-caching": "server-content-caching-removed",
	} {
		if row, ok := m.Row(key); !ok || row.Exception == nil || row.Exception.Reason != reason || row.Delivers() {
			t.Errorf("%s exclusion lost: %+v", key, row)
		}
	}
	power, _ := m.Row("server/power")
	lock, _ := m.Row("server/screen-lock")
	if !power.Delivers() || !lock.Delivers() {
		t.Errorf("server no-sleep/no-lock rows lost: %+v %+v", power, lock)
	}
}

// The previous revision stays published and unchanged; the new one withdraws
// the exception rows and adds the endpoint-security rows.
func TestRevisionDiffRemovesTheExceptionRows(t *testing.T) {
	previous, err := Published("2026.10.1")
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"laptop/endpoint-security-agent", "server/endpoint-security-agent"} {
		row, ok := previous.Row(key)
		if !ok || row.Exception == nil {
			t.Fatalf("published 2026.10.1 lost %s: a published revision is immutable", key)
		}
	}
	diff, err := Diff(previous, current(t))
	if err != nil {
		t.Fatal(err)
	}
	text := string(diff)
	for _, want := range []string{
		`"key": "laptop/endpoint-security-agent"`, `"key": "server/endpoint-security-agent"`,
		`"key": "laptop/endpoint-security-preferences"`, `"key": "laptop/endpoint-security-onboarding"`,
		`"key": "server/endpoint-security-preferences"`, `"key": "server/endpoint-security-onboarding"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("diff lacks %s", want)
		}
	}
	if strings.Count(text, `"change": "withdrawn"`) != 2 || strings.Count(text, `"change": "added"`) != 4 {
		t.Errorf("diff is not exactly two withdrawn and four added rows:\n%s", text)
	}
}
