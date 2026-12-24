package posture

import "time"

// FleetResponse is a FleetView as the fleet read sends it. A fleet repeats
// every verdict member and rule member of every device, so each device carries
// only what the rest of the response cannot give:
//
//   - a verdict's policyVersion is its policy's version in the response's
//     policies, and its evaluatedAt is the response's asOf;
//   - a rule result's fact and expected are the named rule's own, in that
//     policy; its sources are never filled by the fleet read (the verdict's
//     appliedPolicies name the check policies, and the device read says which
//     require a rule);
//   - an evidence's age is asOf less its observedAt, never below zero, so
//     observedAt is in whole seconds, the unit of that age.
//
// The device read sends the whole Verdict.
type FleetResponse struct {
	FleetView
	// Devices replaces the view's devices.
	Devices []FleetDevice `json:"devices"`
	// Exceptions is the table of the exceptions the listed devices' rules
	// honoured, each once; a rule result refers to its exception by index. A
	// cohort exception repeats on every member.
	Exceptions []ExceptionRef `json:"exceptions"`
}

// FleetDevice is a Device with its fleet verdict.
type FleetDevice struct {
	Device
	Verdict FleetVerdict `json:"verdict"`
}

// FleetVerdict is a Verdict as the fleet response carries it.
type FleetVerdict struct {
	State      State             `json:"state"`
	Reason     Reason            `json:"reason"`
	PolicyID   string            `json:"policyId"`
	LastSeenAt *time.Time        `json:"lastSeenAt"`
	Rules      []FleetRuleResult `json:"rules"`
	PolicyRefs []int             `json:"appliedPolicies"`
}

// FleetRuleResult is a RuleResult as the fleet response carries it. Exception
// is an index into the response's exceptions, present only on an excepted
// rule.
type FleetRuleResult struct {
	RuleID    string          `json:"ruleId"`
	State     RuleState       `json:"state"`
	Reason    Reason          `json:"reason"`
	Evidence  []FleetEvidence `json:"evidence"`
	Exception *int            `json:"exception,omitempty"`
}

// FleetEvidence is an Evidence without its age, observed to the second.
type FleetEvidence struct {
	Source     string    `json:"source"`
	ObservedAt time.Time `json:"observedAt"`
	// Observed is the reported value, or nil when the report was unreadable.
	Observed *bool `json:"observed"`
}

// Prefix is the page shortened to its first n devices, for a response bound;
// the next page then starts after them.
func (view FleetView) Prefix(n int) FleetView {
	if n >= len(view.Devices) {
		return view
	}
	view.Devices = view.Devices[:n]
	return view.page(true)
}

// page completes a view from the devices it lists: their check policies, and
// where the next page starts when more follow.
func (view FleetView) page(more bool) FleetView {
	view.NextCursor, view.Complete = nil, !more
	if more {
		last := view.Devices[len(view.Devices)-1].EnrolmentID
		view.NextCursor = &last
	}
	view.CheckPolicies = IndexCheckPolicies(view.Devices, false)
	return view
}

// NewFleetResponse is the wire form of a fleet view.
func NewFleetResponse(view FleetView) FleetResponse {
	response := FleetResponse{FleetView: view, Devices: make([]FleetDevice, 0, len(view.Devices)), Exceptions: []ExceptionRef{}}
	index := map[string]int{}
	for _, device := range view.Devices {
		from := device.Verdict
		verdict := FleetVerdict{State: from.State, Reason: from.Reason, PolicyID: from.PolicyID, LastSeenAt: from.LastSeenAt, Rules: make([]FleetRuleResult, 0, len(from.Rules)), PolicyRefs: from.PolicyRefs}
		for _, rule := range from.Rules {
			result := FleetRuleResult{RuleID: rule.RuleID, State: rule.State, Reason: rule.Reason, Evidence: make([]FleetEvidence, 0, len(rule.Evidence))}
			for _, item := range rule.Evidence {
				result.Evidence = append(result.Evidence, FleetEvidence{Source: item.Source, ObservedAt: item.ObservedAt.Truncate(time.Second), Observed: item.Observed})
			}
			if rule.Exception != nil {
				position, listed := index[rule.Exception.ID]
				if !listed {
					position = len(response.Exceptions)
					index[rule.Exception.ID] = position
					response.Exceptions = append(response.Exceptions, *rule.Exception)
				}
				result.Exception = &position
			}
			verdict.Rules = append(verdict.Rules, result)
		}
		response.Devices = append(response.Devices, FleetDevice{Device: device, Verdict: verdict})
	}
	return response
}
