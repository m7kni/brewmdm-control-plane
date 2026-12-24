package groups

import (
	"errors"
	"slices"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
)

func TestPublishedGroupEligibilityPropagatesWithoutMembershipChange(t *testing.T) {
	t.Parallel()
	f, service, _ := startInventory(t)
	owner := seedFreshOwner(f.ctx, t, f.h)
	endpoint := seedGroupEndpoint(f.ctx, t, f.h, owner.UserID, "eligibility-member")
	create := func(name string) string {
		t.Helper()
		created, err := service.Create(f.ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: name,
			EndpointIDs: []string{endpoint}, IdempotencyDigest: testDigest(name), RequestFingerprint: testDigest("body-" + name)})
		if err != nil {
			t.Fatal(err)
		}
		return created.Group.ID
	}
	source, middle, leaf := create("Source roster"), create("Middle roster"), create("Leaf roster")
	set := func(id string, rule Rule) {
		t.Helper()
		if err := service.SetRule(f.ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: id, Rule: rule}); err != nil {
			t.Fatal(err)
		}
	}
	set(middle, predicateRule("device_group", "present", source))
	set(leaf, not(predicateRule("device_group", "absent", middle)))
	// This is the upstream publisher fixture, not a new predicate in the
	// serving vocabulary. Keep the same roster and change only its eligibility.
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE device_group_revisions SET protected_target_eligible=false WHERE group_id=$1 AND revision=1`, source); err != nil {
		t.Fatal(err)
	}
	evaluate := func(id string, eligible bool) uint64 {
		t.Helper()
		r, changed, err := service.Evaluate(f.ctx, EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: id, TriggerKind: "on-demand"})
		if err != nil || !changed || !slices.Equal(r.EndpointIDs, []string{endpoint}) {
			t.Fatalf("eligibility-only publication = revision %d, changed=%t, %v", r.Revision, changed, err)
		}
		assertPublishedRosterEligibility(t, f, id, eligible)
		return r.Revision
	}
	evaluate(middle, false)
	before := evaluate(leaf, false)
	if _, err := service.Revise(f.ctx, ReviseInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: leaf, Name: "Renamed leaf",
		EndpointIDs: []string{endpoint}, IdempotencyDigest: testDigest("rename-leaf"), RequestFingerprint: testDigest("rename-leaf-body")}); err != nil {
		t.Fatal(err)
	}
	assertPublishedRosterEligibility(t, f, leaf, false)

	// Editing the rule is not publication. The leaf stays false until it
	// publishes from the now-eligible middle roster, even after a clean save.
	set(middle, predicateRule("platform", "equals", "macos"))
	assertPublishedRosterEligibility(t, f, middle, false)
	evaluate(middle, true)
	assertPublishedRosterEligibility(t, f, leaf, false)
	secrets := newSecretTargetService(t, f.h)
	input := endpointsecret.SetInput{DisplayName: "Dependency credential", EnvironmentVariableName: "DEPENDENCY_TEST", Value: "fixture-value", Targets: endpointsecret.Target{GroupIDs: []string{leaf}}}
	if _, err := secrets.Set(f.ctx, owner, input); !errors.Is(err, endpointsecret.ErrForbidden) {
		t.Fatalf("target admission to the previously published dependant = %v, want refusal", err)
	}
	evaluate(leaf, true)
	if _, err := secrets.Set(f.ctx, owner, input); err != nil {
		t.Fatalf("target admission after clean publication = %v", err)
	}
	var old bool
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT protected_target_eligible FROM device_group_revisions WHERE group_id=$1 AND revision=$2`, leaf, before).Scan(&old); err != nil || old {
		t.Fatalf("historical leaf eligibility = %t, %v; want unchanged false", old, err)
	}
}

func assertPublishedRosterEligibility(t *testing.T, f inventoryFixture, id string, want bool) {
	t.Helper()
	var eligible bool
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT r.protected_target_eligible FROM device_groups g
		JOIN device_group_revisions r ON r.group_id=g.id AND r.revision=g.current_revision WHERE g.id=$1`, id).Scan(&eligible); err != nil || eligible != want {
		t.Fatalf("current eligibility = %t, %v; want %t", eligible, err, want)
	}
}
