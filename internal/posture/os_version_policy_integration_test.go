package posture

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestCheckPolicyOSVersionBoundsUseTheReportedOSWithoutACatalogue(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	for _, platform := range []struct{ name, family, product string }{
		{"macos", "Mac", "Mac14,2"},
		{"ios", "iPhone", "iPhone15,2"},
	} {
		t.Run(platform.name, func(t *testing.T) {
			cases := []struct {
				name, version string
				state         RuleState
				reason        Reason
			}{
				{"below minimum", "27.9", RuleNonCompliant, ReasonValueMismatch},
				{"at minimum", "27.10.0", RuleCompliant, ReasonSatisfied},
				{"above minimum", "27.10.1", RuleCompliant, ReasonSatisfied},
				{"at maximum", "27.12", RuleCompliant, ReasonSatisfied},
				{"above maximum", "27.12.1", RuleNonCompliant, ReasonValueMismatch},
				{"absent", "", RuleUnknown, ReasonFactMissing},
				{"invalid", "unreadable", RuleUnknown, ReasonFactInvalid},
			}
			ids := make([]uuid.UUID, 0, len(cases))
			for _, tc := range cases {
				id := p.device(deviceSeed{platform: platform.name, family: platform.family, lastSeen: time.Minute})
				if tc.version != "" {
					p.osWitness(id, platform.product, tc.version)
				}
				ids = append(ids, id)
			}
			group := p.group(platform.name+" range", ids)
			request := CheckPolicyRequest{Name: "OS range", Platform: platform.name, RuleIDs: []string{"os-current"}, GroupIDs: []string{group.String()}}
			// Decode onto the existing request so the hosted base proof compiles
			// with these new members absent and fails on the resulting verdict.
			if err := json.Unmarshal([]byte(`{"minimumOSVersion":"27.10","maximumOSVersion":"27.12"}`), &request); err != nil {
				t.Fatal(err)
			}
			if _, err := p.service.CreateCheckPolicy(t.Context(), p.owner, request); err != nil {
				t.Fatal(err)
			}
			for i, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					view, err := p.service.Device(t.Context(), p.reader, ids[i].String())
					if err != nil {
						t.Fatal(err)
					}
					rule := ruleOf(t, view.Device, "os-current")
					if rule.State != tc.state || rule.Reason != tc.reason || string(view.Device.Verdict.State) != string(tc.state) {
						t.Fatalf("OS %q: rule %s/%s, device %s, want %s/%s", tc.version, rule.State, rule.Reason, view.Device.Verdict.State, tc.state, tc.reason)
					}
					wire, err := json.Marshal(rule)
					if err != nil {
						t.Fatal(err)
					}
					var result struct {
						MinimumOSVersion string
						MaximumOSVersion string
						Evidence         []struct{ OSVersion string }
					}
					if err := json.Unmarshal(wire, &result); err != nil {
						t.Fatal(err)
					}
					if result.MinimumOSVersion != "27.10" || result.MaximumOSVersion != "27.12" {
						t.Fatalf("required OS range absent from device read: %s", wire)
					}
					if tc.state != RuleUnknown && (len(result.Evidence) != 1 || result.Evidence[0].OSVersion != tc.version) {
						t.Fatalf("observed OS version absent from device read: %s", wire)
					}
				})
			}
		})
	}
}

func TestCheckPolicyOSVersionRevisionRestoresCatalogueFallback(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := t.Context()
	mac := p.device(macSeed("true"))
	p.currentMacOS(mac)
	p.osWitness(mac, "Mac14,2", "26.7.1")
	group := p.group("Held Macs", []uuid.UUID{mac})
	fallback := CheckPolicyRequest{Name: "Held release", Platform: "macos", RuleIDs: []string{"os-current"}, GroupIDs: []string{group.String()}}
	fixed := fallback
	if err := json.Unmarshal([]byte(`{"minimumOSVersion":"26.7"}`), &fixed); err != nil {
		t.Fatal(err)
	}
	policy, err := p.service.CreateCheckPolicy(ctx, p.owner, fixed)
	if err != nil {
		t.Fatal(err)
	}
	if rule := p.osCurrent(mac); rule.State != RuleCompliant {
		t.Fatalf("fixed minimum did not replace the catalogue requirement: %+v", rule)
	}
	fallback.ExpectedRevision = 1
	if _, err := p.service.UpdateCheckPolicy(ctx, p.owner, policy.ID, fallback); err != nil {
		t.Fatal(err)
	}
	if rule := p.osCurrent(mac); rule.State != RuleNonCompliant || rule.Reason != ReasonValueMismatch {
		t.Fatalf("clearing the fixed minimum did not restore the catalogue requirement: %+v", rule)
	}
	detail, err := p.service.CheckPolicy(ctx, p.reader, policy.ID)
	if err != nil {
		t.Fatal(err)
	}
	history, err := json.Marshal(detail.History)
	if err != nil || len(detail.History) != 2 || strings.Count(string(history), `"minimumOSVersion":"26.7"`) != 1 {
		t.Fatalf("the threshold did not stay in its original revision: %s (%v)", history, err)
	}
}

func TestCheckPolicyOSVersionOverlapsKeepEveryRequirement(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	mac := p.device(macSeed("true"))
	p.osWitness(mac, "Mac14,2", "26.7.1")
	group := p.group("Overlapping Mac policies", []uuid.UUID{mac})
	create := func(name, bounds string) {
		t.Helper()
		request := CheckPolicyRequest{Name: name, Platform: "macos", RuleIDs: []string{"os-current"}, GroupIDs: []string{group.String()}}
		if err := json.Unmarshal([]byte(bounds), &request); err != nil {
			t.Fatal(err)
		}
		if _, err := p.service.CreateCheckPolicy(t.Context(), p.owner, request); err != nil {
			t.Fatal(err)
		}
	}
	create("First range", `{"minimumOSVersion":"26.5","maximumOSVersion":"27.3"}`)
	create("Second range", `{"minimumOSVersion":"26.7","maximumOSVersion":"28"}`)
	if rule := p.osCurrent(mac); rule.State != RuleCompliant {
		t.Fatalf("device satisfies both configured ranges: %+v", rule)
	}
	create("Catalogue currency", `{}`)
	if rule := p.osCurrent(mac); rule.State != RuleUnknown || rule.Reason != ReasonReferenceMissing {
		t.Fatalf("the unconfigured policy still needs the catalogue: %+v", rule)
	}
	p.osWitness(mac, "Mac14,2", "26.6")
	if rule := p.osCurrent(mac); rule.State != RuleNonCompliant {
		t.Fatalf("a missing catalogue does not erase a fixed failure: %+v", rule)
	}
	p.osWitness(mac, "Mac14,2", "27.4")
	if rule := p.osCurrent(mac); rule.State != RuleNonCompliant {
		t.Fatalf("the other policy's maximum still holds: %+v", rule)
	}
	p.currentMacOS(mac)
	p.osWitness(mac, "Mac14,2", "26.7.1")
	if rule := p.osCurrent(mac); rule.State != RuleNonCompliant {
		t.Fatalf("the configured bounds do not override an overlapping catalogue requirement: %+v", rule)
	}
}

func TestCheckPolicyOSVersionBoundsRefuseInvalidSettings(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	for _, tc := range []struct {
		name, body, rule string
	}{
		{"malformed", `{"minimumOSVersion":"27.beta"}`, "os-current"},
		{"reversed", `{"minimumOSVersion":"27.10","maximumOSVersion":"27.9"}`, "os-current"},
		{"maximum without minimum", `{"maximumOSVersion":"27.10"}`, "os-current"},
		{"oversized", `{"minimumOSVersion":"1234567890123456789012345678901234567890"}`, "os-current"},
		{"OS check not selected", `{"minimumOSVersion":"27.10"}`, "firewall"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := CheckPolicyRequest{Name: "Rejected range", Platform: "macos", RuleIDs: []string{tc.rule}}
			if err := json.Unmarshal([]byte(tc.body), &request); err != nil {
				t.Fatal(err)
			}
			if _, err := p.service.CreateCheckPolicy(t.Context(), p.owner, request); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("invalid setting accepted: %v", err)
			}
		})
	}
}
