package groups

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

func reportedVersion(t *testing.T, at time.Time) statusfacts.DeviceFacts {
	t.Helper()
	document := statusfacts.Unreported()
	report := uuid.NewString()
	for i := range document.Items {
		if document.Items[i].StatusItem == "device.operating-system.version" {
			document.Items[i].State = "reported"
			document.Items[i].Value = json.RawMessage(`"26.0"`)
			document.Items[i].ObservedAt = &at
			document.Items[i].ReportID = &report
		}
	}
	if err := statusfacts.Validate(document); err != nil {
		t.Fatal(err)
	}
	return document
}

var osVersionIs26 = Rule{Predicate: &Predicate{Fact: "ddm.device.operating-system.version", Op: "equals", Value: "26.0"}}

func TestFreshnessWindowKeepsTheDocumentValidAndOnlyDropsStaleItems(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	within := func(at *time.Time) bool { return at != nil && !at.After(now) && now.Sub(*at) <= time.Hour }
	fresh := reportedVersion(t, now.Add(-time.Minute))
	facts := CurrentFacts{AgentlessSubject: true, DDMFacts: &fresh, DDMEvaluatedAt: now}
	restrictDDMToAge(&facts, within)
	if err := statusfacts.Validate(*facts.DDMFacts); err != nil {
		t.Fatalf("a restricted document must stay a valid closed document: %v", err)
	}
	if verdict, err := osVersionIs26.Verdict(facts); err != nil || verdict != VerdictTrue {
		t.Fatalf("fresh typed fact lost by the freshness window: %v %v", verdict, err)
	}
	stale := reportedVersion(t, now.Add(-2*time.Hour))
	facts = CurrentFacts{AgentlessSubject: true, DDMFacts: &stale, DDMEvaluatedAt: now}
	restrictDDMToAge(&facts, within)
	if err := statusfacts.Validate(*facts.DDMFacts); err != nil {
		t.Fatalf("a restricted document must stay a valid closed document: %v", err)
	}
	negated := Rule{Not: &osVersionIs26}
	for _, rule := range []Rule{osVersionIs26, negated} {
		if verdict, err := rule.Verdict(facts); err != nil || verdict != VerdictUnknown {
			t.Fatalf("a stale typed fact must be unknown, negated or not: %v %v", verdict, err)
		}
	}
	for _, item := range stale.Items {
		if item.StatusItem == "device.operating-system.version" && item.State != "reported" {
			t.Fatal("restriction must not mutate the caller's document")
		}
	}
}

func TestAgentlessSubjectHasNoAgentDerivedFacts(t *testing.T) {
	t.Parallel()
	facts := CurrentFacts{AgentlessSubject: true, Packages: map[string][]string{}, ExternalGroupIDs: map[string]bool{}}
	for _, predicate := range []Predicate{
		{Fact: "last_seen_age", Op: "greater_than_or_equal", Value: "0"},
		{Fact: "enrolment_age", Op: "greater_than_or_equal", Value: "0"},
		{Fact: "os_version", Op: "equals", Value: "26.0"},
		{Fact: "installed_package", Op: "absent", Value: "git"},
		{Fact: "platform", Op: "equals", Value: "macos"},
	} {
		for _, rule := range []Rule{{Predicate: &predicate}, {Not: &Rule{Predicate: &predicate}}} {
			if verdict, err := rule.Verdict(facts); err != nil || verdict != VerdictUnknown {
				t.Fatalf("%+v on an agentless subject = %v, %v; want unknown", rule, verdict, err)
			}
		}
	}
}
