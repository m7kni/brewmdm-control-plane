package posture

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

// The worst case the limits file allows: a full fleet, every device in the
// groups of every live check policy, each policy requiring every check and
// carrying a maximum-length name, and a full cohort exception history. Every
// rule carries two sources' evidence (one rule has two), at the database's
// microsecond precision, once under the longest state and reason and once
// excepted for a cohort. The fleet response must stay under the Owner API
// response bound (the route refuses a larger body with a 503), and the device
// read, which does carry per-rule sources, must too.
//
// Not covered: no limit bounds how many single-device exceptions an Owner may
// grant, and each is its own entry in the response's exceptions.
func TestFleetResponseWorstCaseStaysWithinTheResponseBound(t *testing.T) {
	posture, err := adminapi.PostureLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	admin, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 28, 12, 0, 0, 123456000, time.UTC)
	limits := Limits{FactMaxAge: posture.FactMaxAge, OfflineNonCompliant: posture.OfflineNonCompliant}

	rules := make([]string, 0, len(MacOSPolicy.Rules))
	var exceptions []Exception
	for _, rule := range MacOSPolicy.Rules {
		rules = append(rules, rule.ID)
		exceptions = append(exceptions, Exception{ID: uuid.NewString(), RuleID: rule.ID, GrantedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Scope: ScopeCohort, GroupID: uuid.NewString()})
	}
	nameLength := int(posture.CheckPolicyNameMaxChars) // #nosec G115 -- the limits file bounds it below MaxInt32.
	refs := make([]CheckPolicyRef, 0, posture.CheckPolicies)
	for i := uint64(0); i < posture.CheckPolicies; i++ {
		name := fmt.Sprintf("%d-", i) + strings.Repeat("N", nameLength-len(fmt.Sprintf("%d-", i)))
		refs = append(refs, CheckPolicyRef{AppliedPolicy: AppliedPolicy{ID: uuid.NewString(), Name: name, Revision: 1000000}, RuleIDs: rules})
	}
	scoped := ScopePolicy(MacOSPolicy, refs)
	// Size the worst case even after all currently unsupported checks gain
	// collectors and can carry exceptions and evidence.
	for i := range scoped.Rules {
		scoped.Rules[i].Collected = true
	}
	seen := now.Add(-time.Hour)
	fleet := func(subject Subject, value bool) []Device {
		subject.LastSeenAt = &seen
		for _, rule := range MacOSPolicy.Rules {
			for _, source := range []string{SourceSecurityInfo, SourceDDMStatus} {
				subject.Observations = append(subject.Observations, Observation{Fact: rule.Fact, Source: source, ObservedAt: now.Add(-time.Hour), Valid: true, Value: value})
			}
		}
		devices := make([]Device, 0, posture.FleetDevices)
		for i := uint64(0); i < posture.FleetDevices; i++ {
			model, version := "MacBookPro18,3 long model family", "27.0.1"
			devices = append(devices, Device{EnrolmentID: uuid.NewString(), DeviceID: ptr(uuid.NewString()), Platform: "macos", ModelFamily: &model, OSVersion: &version, Verdict: Evaluate(scoped, subject, now, limits)})
		}
		return devices
	}
	history := make([]CohortExceptionRecord, 0, posture.ExceptionHistory)
	for i := uint64(0); i < posture.ExceptionHistory; i++ {
		history = append(history, CohortExceptionRecord{ID: uuid.NewString(), GroupID: uuid.NewString(), GroupName: strings.Repeat("G", nameLength), GroupRevision: 1000000, PolicyID: MacOSPolicy.ID, RuleID: "homebrew-policy-conformance",
			GrantedBy: uuid.NewString(), GrantedAt: now, ExpiresAt: now, RevokedBy: ptr(uuid.NewString()), RevokedAt: &now, State: "revoked"})
	}
	set := 1
	delay := UpdateDelaySetting{DelayDays: &set, ChangedBy: ptr(uuid.NewString()), ChangedAt: &now, MaximumDays: 90}
	for name, tc := range map[string]struct {
		subject    Subject
		value      bool
		state      RuleState
		exceptions int
	}{
		"every rule not evaluated":        {Subject{EvaluationErrors: rules}, true, RuleEvaluationError, 0},
		"every collected rule failing":    {Subject{}, false, RuleNonCompliant, 0},
		"every rule excepted by a cohort": {Subject{Exceptions: exceptions}, false, RuleExcepted, len(rules)},
	} {
		view := FleetView{AsOf: now, Complete: true, Policies: Policies(), IOSUpdateDelay: delay, MacOSUpdateDelay: delay, Devices: fleet(tc.subject, tc.value), CohortExceptions: history}
		view.CheckPolicies = IndexCheckPolicies(view.Devices, false)
		if uint64(len(view.CheckPolicies)) != posture.CheckPolicies {
			t.Fatalf("%s: policy table has %d entries, want %d", name, len(view.CheckPolicies), posture.CheckPolicies)
		}
		response := NewFleetResponse(view)
		if uint64(len(response.Devices)) != posture.FleetDevices || len(response.Exceptions) != tc.exceptions {
			t.Fatalf("%s: %d devices and %d exceptions", name, len(response.Devices), len(response.Exceptions))
		}
		for _, rule := range response.Devices[0].Verdict.Rules {
			if rule.State != tc.state || len(rule.Evidence) != 2 || (rule.Exception != nil) != (tc.exceptions > 0) {
				t.Fatalf("%s: %+v", name, rule)
			}
		}
		// The route's own members: the version and the three echoed bounds.
		body, err := json.Marshal(struct {
			SchemaVersion int `json:"schemaVersion"`
			FleetResponse
			FactMaxAgeSeconds          int64 `json:"factMaxAgeSeconds"`
			OfflineNonCompliantSeconds int64 `json:"offlineNonCompliantSeconds"`
			ExceptionMaximumSeconds    int64 `json:"exceptionMaximumSeconds"`
		}{1, response, int64(posture.FactMaxAge / time.Second), int64(posture.OfflineNonCompliant / time.Second), int64(posture.ExceptionMaximum / time.Second)})
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s: %d of %d bytes", name, len(body), admin.ResponseBytes)
		if uint64(len(body)) > admin.ResponseBytes {
			t.Errorf("%s: the worst-case fleet response is %d bytes, over the %d byte response bound", name, len(body), admin.ResponseBytes)
		}
	}

	devices := fleet(Subject{}, true)
	one := []Device{devices[0]}
	detail := DeviceView{AsOf: now, Device: one[0], Policy: scoped, Exceptions: []ExceptionRecord{}, CheckPolicies: IndexCheckPolicies(one, true)}
	detail.Device = one[0]
	encoded, err := json.Marshal(detail)
	if err != nil || uint64(len(encoded)) > admin.ResponseBytes {
		t.Fatalf("the worst-case device response is %d bytes (%v), over the bound", len(encoded), err)
	}
	if got := len(detail.Device.Verdict.Rules[0].SourceRefs); uint64(got) != posture.CheckPolicies {
		t.Fatalf("the device read lists %d sources per rule, want %d", got, posture.CheckPolicies)
	}
}

func ptr[T any](value T) *T { return &value }
