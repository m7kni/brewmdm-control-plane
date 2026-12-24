package posture

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestRetiredMacOSRulesLeaveLivePostureButKeepExceptionHistory(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := t.Context()
	mac := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Minute, factAge: time.Hour, facts: goodMacFacts("true")})
	const oldRule = "password-required"
	exception := uuid.New()
	p.exec(`INSERT INTO posture_exceptions(id,enrolment_id,policy_id,rule_id,granted_by,granted_at,expires_at)
		VALUES($1,$2,'macos',$3,$4,clock_timestamp()-interval '2 days',clock_timestamp()-interval '1 day')`,
		exception, mac, oldRule, uuid.MustParse(p.owner.UserID))

	view, err := p.service.Device(ctx, p.reader, mac.String())
	if err != nil {
		t.Fatal(err)
	}
	list, err := p.service.ListCheckPolicies(ctx, p.reader)
	if err != nil {
		t.Fatal(err)
	}
	isOffered := func(platform, ruleID string) bool {
		for _, entry := range list.Platforms {
			if entry.Platform == platform {
				return slices.ContainsFunc(entry.Checks, func(check CheckEntry) bool { return check.ID == ruleID })
			}
		}
		return false
	}
	for _, id := range []string{"gatekeeper-app-source", oldRule, "password-expiration"} {
		if view.Policy.RuleKnown(id) || isOffered("macos", id) || slices.ContainsFunc(view.Device.Verdict.Rules, func(result RuleResult) bool { return result.RuleID == id }) {
			t.Errorf("retired check %s is still offered, in the current macOS policy or in the verdict", id)
		}
		if _, err := p.service.SetRuleSwitch(ctx, p.owner, "macos", id, true); !errors.Is(err, ErrNotFound) {
			t.Errorf("switch for retired check %s = %v, want not found", id, err)
		}
	}
	for _, id := range []string{"passcode-required", "passcode-compliance"} {
		if !isOffered("ios", id) {
			t.Errorf("iOS and iPadOS check %s is no longer offered", id)
		}
	}
	if len(view.Exceptions) != 1 || view.Exceptions[0].ID != exception.String() || view.Exceptions[0].RuleID != oldRule || view.Exceptions[0].State != "expired" {
		t.Fatalf("historical exception = %+v", view.Exceptions)
	}
	// Removing unanswered checks does not turn a missing observation for a
	// real check into a pass.
	if got := ruleOf(t, view.Device, "os-current"); got.State != RuleUnknown || got.Reason != ReasonReferenceMissing {
		t.Fatalf("OS currency without a reference = %+v", got)
	}
}
