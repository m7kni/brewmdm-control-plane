package groups

import (
	"context"
	"reflect"
	"testing"
)

// lockComplianceFact is the typed fact key registered for iOS passcode
// compliance (statusfacts registry v4, "passcode.is-compliant", with the
// "ddm." prefix every MDM-reported typed fact carries in a rule).
const lockComplianceFact = "ddm.passcode.is-compliant"

// An iPhone never runs the agent, so a dynamic group reaches it only through
// the agentless enrolment path, judged on MDM-reported typed facts alone. A
// passcode-noncompliant iPhone is selected by the passcode compliance
// predicate; a compliant one is not; and one that has not proven anything about
// its passcode is unknown, which a negation must never turn into a member.
func TestDynamicGroupSelectsPasscodeNoncompliantAgentlessIPhones(t *testing.T) {
	t.Parallel()
	h := startGroupSchema(t)
	ctx := context.Background()
	owner := seedGroupSession(ctx, t, h, "owner")
	service := newGroupService(h)
	f := newAgentlessFixture(ctx, t, h)

	noncompliant := f.device("ios", "iPhone", "iOS")
	f.report(noncompliant, `{"StatusItems":{"passcode.is-compliant":false,"passcode.is-present":true},"Errors":[]}`)
	compliant := f.device("ios", "iPhone", "iOS")
	f.report(compliant, `{"StatusItems":{"passcode.is-compliant":true,"passcode.is-present":true},"Errors":[]}`)
	// Never reported a passcode fact: it reported something else, or nothing.
	otherFactsOnly := f.device("ios", "iPhone", "iOS")
	f.osVersion(otherFactsOnly, "26.0")
	f.device("ios", "iPhone", "iOS") // enrolled, never reported anything
	// Asked and could not answer: an item error is unknown, not noncompliant.
	unanswered := f.device("ios", "iPhone", "iOS")
	f.report(unanswered, `{"StatusItems":{},"Errors":[{"StatusItem":"passcode.is-compliant","Reasons":[{"Code":"Error.ItemUnavailable"}]}]}`)

	passcode := func(op, value string) Rule {
		return Rule{Predicate: &Predicate{Fact: lockComplianceFact, Op: op, Value: value}}
	}
	isCompliant, isNoncompliant := passcode("equals", "true"), passcode("equals", "false")
	preview := func(label string, rule Rule) PreviewResult {
		t.Helper()
		result, err := service.Preview(ctx, PreviewInput{UserID: owner.UserID, SessionID: owner.ID, Rule: rule})
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if len(result.EndpointIDs) != 0 {
			t.Fatalf("%s: an iPhone has no agent endpoint, got %v", label, result.EndpointIDs)
		}
		return result
	}
	want := func(devices ...agentlessDevice) []string {
		out := []string{}
		for _, d := range devices {
			out = append(out, d.enrolment.String())
		}
		return sortedStrings(out)
	}
	expect := func(label string, rule Rule, devices ...agentlessDevice) {
		t.Helper()
		if got := sortedStrings(preview(label, rule).AgentlessEnrolmentIDs); !reflect.DeepEqual(got, want(devices...)) {
			t.Fatalf("%s: agentless=%v want=%v", label, got, want(devices...))
		}
	}

	expect("noncompliant", isNoncompliant, noncompliant)
	expect("compliant", isCompliant, compliant)
	// Negation selects only a device that proved the opposite. The two devices
	// that reported nothing about their passcode, and the one that could not
	// answer, stay unknown on both sides.
	expect("not compliant", Rule{Not: &isCompliant}, noncompliant)
	expect("not noncompliant", Rule{Not: &isNoncompliant}, compliant)
	expect("compliance not equal true", passcode("not_equals", "true"), noncompliant)
	// No passcode fact anywhere in the fleet but the proven ones: the unknown
	// devices appear in no answer, including a doubly negated one.
	expect("not not noncompliant", Rule{Not: &Rule{Not: &isNoncompliant}}, noncompliant)
	if got := preview("freshness of an unreported fact", passcode("age_less_than", "3600")).AgentlessEnrolmentIDs; len(got) != 2 {
		t.Fatalf("only the two devices that reported the fact have an age: %v", got)
	}

	// A group built on the rule carries the noncompliant iPhone as an agentless
	// member of its evaluated revision, and nothing else.
	created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Passcode noncompliant iPhones", IdempotencyDigest: testDigest("agentless-passcode-group"), RequestFingerprint: testDigest("agentless-passcode-group-request")})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Rule: isNoncompliant}); err != nil {
		t.Fatal(err)
	}
	revision, changed, err := service.Evaluate(ctx, EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, TriggerKind: "on-demand"})
	if err != nil || !changed {
		t.Fatalf("evaluate changed=%v err=%v", changed, err)
	}
	if got := sortedStrings(revision.AgentlessEnrolmentIDs); !reflect.DeepEqual(got, want(noncompliant)) || len(revision.EndpointIDs) != 0 {
		t.Fatalf("revision agentless=%v endpoints=%v", got, revision.EndpointIDs)
	}

	// The memberships follow the evidence. The compliant phone lapses, the
	// noncompliant one is fixed, and the group's next revision swaps them.
	f.report(compliant, `{"StatusItems":{"passcode.is-compliant":false},"Errors":[]}`)
	f.report(noncompliant, `{"StatusItems":{"passcode.is-compliant":true},"Errors":[]}`)
	next, changed, err := service.Evaluate(ctx, EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, TriggerKind: "on-demand"})
	if err != nil || !changed || next.Revision != revision.Revision+1 {
		t.Fatalf("evaluate after change: %+v changed=%v err=%v", next, changed, err)
	}
	if got := sortedStrings(next.AgentlessEnrolmentIDs); !reflect.DeepEqual(got, want(compliant)) {
		t.Fatalf("agentless after the compliance change=%v want=%v", got, want(compliant))
	}
}
