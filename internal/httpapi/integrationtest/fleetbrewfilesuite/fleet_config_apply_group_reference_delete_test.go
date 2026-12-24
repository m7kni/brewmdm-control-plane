package fleetbrewfilesuite

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
)

func TestFleetConfigApplyHTTPRefusesOrdinaryRuleReferenceDelete(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	source := f.consoleGroup("Delete source", f.endpoint())
	dependent := f.consoleGroup("Delete dependent outside the apply scope")
	set := func(rule groups.Rule) {
		t.Helper()
		if err := f.groups.SetRule(f.ctx, groups.SetRuleInput{UserID: f.owner.UserID, SessionID: f.owner.ID, GroupID: dependent, Rule: rule}); err != nil {
			t.Fatalf("save ordinary group rule: %v", err)
		}
	}
	set(groups.Rule{Not: &groups.Rule{Predicate: &groups.Predicate{Fact: "device_group", Op: "present", Value: source}}})
	key := "imported-staticgroup-" + source
	bundle := f.bundle(fleetconfig.Scope{Mode: "partial", Keys: []string{key, "other-group"}},
		applyResource{"StaticGroup", key, nil},
		applyResource{"StaticGroup", "other-group", staticSpec("Other group")})
	plan := f.planOf(bundle)
	if got := actions(plan); got[key] != "delete" || got["other-group"] != "create" || len(got) != 2 {
		t.Fatalf("expected an explicit delete plus a valid create in the same apply, got %v", got)
	}
	before := f.witness("")
	response := f.post("apply", f.apply.Secret, "rule-reference-delete-refused", applyBody(bundle, plan), nil)
	requireApplyError(t, response, http.StatusConflict, "resource-in-use")
	if f.witness("") != before {
		t.Fatal("refused apply changed a domain, audit or receipt row")
	}

	set(groups.Rule{Predicate: &groups.Predicate{Fact: "platform", Op: "equals", Value: "macos"}})
	response = f.post("apply", f.apply.Secret, "rule-reference-delete-cleared", applyBody(bundle, f.planOf(bundle)), nil)
	if response.Code != http.StatusOK {
		t.Fatalf("apply after removing the reference = %d %s; want 200", response.Code, response.Body)
	}
	var receipt fleetconfig.ApplyReceipt
	if err := json.Unmarshal(response.Body.Bytes(), &receipt); err != nil || len(receipt.Mutations) != 2 {
		t.Fatalf("expected receipt for both changes: %s, %v", response.Body, err)
	}
	mutations := map[string]string{}
	for _, mutation := range receipt.Mutations {
		mutations[mutation.Key] = mutation.Action
	}
	if mutations[key] != "delete" || mutations["other-group"] != "create" {
		t.Fatalf("unexpected receipt mutations: %v", mutations)
	}
	if _, err := f.groups.Read(f.ctx, f.owner.UserID, f.owner.ID, source); !errors.Is(err, groups.ErrNotFound) {
		t.Fatalf("read after committed deletion: wanted not found, got %v", err)
	}
}

// A rollout setting names its target group by value, so the apply path must
// refuse to delete a target just as the console does.
func TestFleetConfigApplyHTTPRefusesDeletingAnAgentRolloutTarget(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	source := f.consoleGroup("Rollout source")
	target := f.consoleGroup("Rollout target")
	if _, err := f.groups.SaveAgentRollout(f.ctx, f.owner, source, true, &target, 0); err != nil {
		t.Fatalf("turn the rollout on: %v", err)
	}
	sourceKey, targetKey := "imported-staticgroup-"+source, "imported-staticgroup-"+target
	bundle := f.bundle(fleetconfig.Scope{Mode: "partial", Keys: []string{targetKey}}, applyResource{"StaticGroup", targetKey, nil})
	before := f.witness("")
	response := f.post("apply", f.apply.Secret, "rollout-target-delete-refused", applyBody(bundle, f.planOf(bundle)), nil)
	requireApplyError(t, response, http.StatusConflict, "resource-in-use")
	if f.witness("") != before {
		t.Fatal("refused apply changed a domain, audit or receipt row")
	}

	// One apply may remove the rollout's own group together with its target.
	bundle = f.bundle(fleetconfig.Scope{Mode: "partial", Keys: []string{sourceKey, targetKey}},
		applyResource{"StaticGroup", sourceKey, nil},
		applyResource{"StaticGroup", targetKey, nil})
	response = f.post("apply", f.apply.Secret, "rollout-pair-delete", applyBody(bundle, f.planOf(bundle)), nil)
	if response.Code != http.StatusOK {
		t.Fatalf("apply deleting the rollout group and its target = %d %s; want 200", response.Code, response.Body)
	}
}
