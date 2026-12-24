package cohort

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layering"
)

// A proven exclusion wins a matching include; only an explicit device exception
// can reverse that decision. Unproven authority never acquires a role by negation.
func TestEvaluatePrecedenceFreshnessAndReenrolment(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC)
	fresh := Source{Kind: "device-facts", ID: "facts-1", Revision: "1", CollectedAt: now.Add(-time.Hour), AcceptedAt: now.Add(-time.Hour)}
	target := Device{ID: "mac", EnrolmentID: "enrol", AuthenticationGeneration: "generation-1", Profile: ProfileRole{IssuanceID: "issuance-server", Role: "server", Current: true}, Facts: []Source{fresh}, Groups: map[string]Membership{"servers": {Verdict: groups.VerdictTrue, Revision: "1"}, "fleet": {Verdict: groups.VerdictTrue, Revision: "2"}}}
	workload := Workload{ID: "baseline", Kind: ProfileWorkload, Revision: "2", Roles: []string{"server"}, IncludeGroups: []string{"servers"}, ExcludeGroups: []string{"fleet"}}
	limits := EvaluationLimits{FactsMaxAge: 7 * 24 * time.Hour}
	cases := []struct {
		name   string
		mutate func(*Device, *Workload)
		class  Class
		delta  Delta
	}{
		{"exclude wins", func(*Device, *Workload) {}, Excluded, Unchanged},
		{"exception wins", func(d *Device, w *Workload) { w.Exceptions = map[string]bool{d.ID: true} }, Included, Add},
		{"stale is unknown", func(d *Device, _ *Workload) { d.Facts[0].CollectedAt = now.Add(-8 * 24 * time.Hour) }, Unknown, Unchanged},
		{"missing current lineage", func(d *Device, _ *Workload) { d.Profile.Current = false }, Unknown, Unchanged},
		{"reenrolment withdraws", func(d *Device, w *Workload) {
			d.Profile = ProfileRole{IssuanceID: "issuance-laptop", Role: "laptop", Current: true}
			d.Previous = map[string]string{w.ID: "1"}
		}, Excluded, Withdraw},
		{"old status generation", func(d *Device, _ *Workload) {
			d.Facts[0].Kind = "ddm-status"
			d.Facts[0].AuthenticationGeneration = "previous-generation"
			d.Facts[0].ReportID = "previous-report"
		}, Unknown, Unchanged},
		{"explicit exception overrides role selection", func(d *Device, w *Workload) { d.Profile.Role = "laptop"; w.Exceptions = map[string]bool{d.ID: true} }, Included, Add},
		{"unknown exclusion", func(d *Device, _ *Workload) {
			d.Groups["fleet"] = Membership{Verdict: groups.VerdictUnknown, Revision: "3"}
		}, Unknown, Unchanged},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := target
			d.Facts = append([]Source(nil), target.Facts...)
			d.Groups = map[string]Membership{}
			for k, v := range target.Groups {
				d.Groups[k] = v
			}
			w := workload
			tc.mutate(&d, &w)
			got := Evaluate(now, limits, d, w)
			if got.Class != tc.class || got.Delta != tc.delta {
				t.Fatalf("decision=%+v want class=%s delta=%s", got, tc.class, tc.delta)
			}
			if len(got.Reasons) == 0 {
				t.Fatal("decision omitted attribution")
			}
		})
	}
}

func TestGroupUnknownUnderNegationRemainsUnknown(t *testing.T) {
	t.Parallel()
	rule := groups.Rule{Not: &groups.Rule{Predicate: &groups.Predicate{Fact: "os_version", Op: "equals", Value: "27.0"}}}
	got, err := rule.Verdict(groups.CurrentFacts{})
	if err != nil || got != groups.VerdictUnknown {
		t.Fatalf("verdict=%s err=%v", got, err)
	}
}

func TestCombinedWorkloadsWithholdOpposingLayerClaims(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	d := Device{ID: "mac", EnrolmentID: "enrol", AuthenticationGeneration: "generation", Profile: ProfileRole{IssuanceID: "issuance", Role: "server", Current: true}, Facts: []Source{{ID: "facts", Revision: "revision", CollectedAt: now, AcceptedAt: now}}, LayerTarget: layering.Target{Device: "enrol", ProfileRoute: "imperative"}, Layers: map[string][]layering.Entry{}}
	for _, id := range []string{"baseline-a", "baseline-b"} {
		d.Layers[id] = []layering.Entry{{Key: "restrictions/allowCamera", Candidates: []layering.Candidate{{ID: id, Revision: 1, Selector: "device", SelectorID: "enrol", Authoring: "profile", Desired: "present", Value: json.RawMessage("false"), Identifier: "com.example.baseline"}}}}
	}
	workloads := []Workload{{ID: "baseline-a", Kind: ProfileWorkload, Revision: "1"}, {ID: "baseline-b", Kind: ProfileWorkload, Revision: "1"}}
	got := EvaluateAll(now, EvaluationLimits{FactsMaxAge: time.Hour}, d, workloads)
	for _, decision := range got {
		if decision.Class != Conflicting || decision.DesiredRevision != "" || decision.Delta != Unchanged {
			t.Fatalf("published opposing claim: %+v", decision)
		}
	}
}

func TestCombinedSuccessReportsWinnerAndSuppressionForEveryWorkload(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	revision := int64(1)
	high, low := 20, 10
	d := Device{ID: "mac", EnrolmentID: "enrol", AuthenticationGeneration: "generation", Profile: ProfileRole{IssuanceID: "issuance", Role: "server", Current: true}, Facts: []Source{{ID: "facts", Revision: "revision", CollectedAt: now, AcceptedAt: now}}, LayerTarget: layering.Target{Device: "enrol", ProfileRoute: "imperative"}, Layers: map[string][]layering.Entry{}}
	for i, id := range []string{"high", "low"} {
		priority, value := &high, json.RawMessage("false")
		if i == 1 {
			priority, value = &low, json.RawMessage("true")
		}
		d.Layers[id] = []layering.Entry{{Key: "restrictions/allowCamera", Candidates: []layering.Candidate{{ID: id, Revision: 1, Selector: "group", SelectorID: id, SelectorRevision: &revision, Priority: priority, PriorityRevision: &revision, Authoring: "profile", Desired: "present", Value: value, Identifier: "com.example.baseline"}}}}
	}
	got := EvaluateAll(now, EvaluationLimits{FactsMaxAge: time.Hour}, d, []Workload{{ID: "high", Kind: ProfileWorkload, Revision: "1"}, {ID: "low", Kind: ProfileWorkload, Revision: "1"}})
	for _, decision := range got {
		if decision.Layer == nil || len(decision.Layer.Entries) != 1 {
			t.Fatalf("missing combined selection: %+v", decision)
		}
		selected := decision.Layer.Entries[0]
		if selected.Source.AssignmentID != "high" || len(selected.SuppressedSources) != 1 || selected.SuppressedSources[0].AssignmentID != "low" {
			t.Fatalf("independent selection escaped: %+v", selected)
		}
	}
}
