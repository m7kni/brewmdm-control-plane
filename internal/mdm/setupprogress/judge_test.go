package setupprogress

import (
	"slices"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

var base = time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)

func at(minutes int) *time.Time {
	value := base.Add(time.Duration(minutes) * time.Minute)
	return &value
}

func text(value string) *string { return &value }

func delivery(command, acknowledgement, verification string) appinstall.DeliveryStatus {
	out := appinstall.DeliveryStatus{Queued: appinstall.QueuedFact{At: base, Command: command}, Acknowledgement: appinstall.AcknowledgeFact{State: acknowledgement}}
	if acknowledgement == "acknowledged" {
		out.Acknowledgement.At = at(1)
	}
	out.Verification = appinstall.VerifyFact{State: verification, Deadline: at(121)}
	return out
}

// AC2: an install the server queued or the Mac acknowledged is waiting; only
// its own inventory verification is done. AC3: a refusal, an expiry and a held
// or unobservable install each read as themselves.
func TestDeliveryIsDoneOnlyWhenInventoryObservedIt(t *testing.T) {
	t.Parallel()
	queue := &deliveryQueue{endedAt: at(5), expiresAt: base.Add(7 * 24 * time.Hour)}
	installed := delivery("answered", "acknowledged", "installed")
	installed.Verification.At, installed.Verification.ObservedAt = at(4), at(3)
	windowEnded := delivery("answered", "acknowledged", "not-verified")
	windowEnded.Verification.At = at(121)
	unasked := delivery("answered", "acknowledged", "not-verified")
	unasked.Verification.At = at(10)
	for name, test := range map[string]struct {
		status appinstall.DeliveryStatus
		queue  *deliveryQueue
		state  string
		reason string
		at     *time.Time
	}{
		"queued":             {delivery("queued", "awaiting", "not-started"), queue, StateWaiting, ReasonSoftwareWaiting, at(0)},
		"sent":               {delivery("sent", "awaiting", "not-started"), queue, StateWaiting, ReasonSoftwareWaiting, at(0)},
		"acknowledged":       {delivery("answered", "acknowledged", "checking"), queue, StateWaiting, ReasonSoftwareAcknowledged, at(1)},
		"observed":           {installed, queue, StateDone, ReasonSoftwareObserved, at(3)},
		"refused":            {delivery("failed", "refused", "not-started"), queue, StateFailed, ReasonSoftwareRefused, at(5)},
		"expired":            {delivery("parked", "awaiting", "not-started"), &deliveryQueue{parkReason: "expired", endedAt: at(6)}, StateExpired, ReasonSoftwareExpired, at(6)},
		"overdue":            {delivery("queued", "awaiting", "not-started"), &deliveryQueue{overdue: true, expiresAt: *at(7)}, StateExpired, ReasonSoftwareExpired, at(7)},
		"held":               {delivery("parked", "awaiting", "not-started"), &deliveryQueue{parkReason: "cohort_application_assignment_superseded", endedAt: at(6)}, StateFailed, ReasonSoftwareHeld, at(6)},
		"window ended":       {windowEnded, queue, StateExpired, ReasonSoftwareNotObserved, at(121)},
		"could not be asked": {unasked, queue, StateFailed, ReasonSoftwareUnverifiable, at(10)},
		"earlier generation": {installed, nil, StateWaiting, ReasonSoftwareNotQueued, nil},
	} {
		got := judgeDelivery(test.status, test.queue, softwareDeliveryReasons)
		if got.state != test.state || got.reason != test.reason || (got.at == nil) != (test.at == nil) || got.at != nil && !got.at.Equal(*test.at) {
			t.Errorf("%s = %+v (at %v), want %s %s at %v", name, got, got.at, test.state, test.reason, test.at)
		}
	}
}

// AC3: lack of contact is its own state, runs from the later of the contact and
// the evidence waited behind, and never hides a failure or an expiry.
func TestSilenceIsSeparateFromFailureAndExpiry(t *testing.T) {
	t.Parallel()
	bound := time.Hour
	now := *at(120)
	waiting := verdict{state: StateWaiting, reason: ReasonSoftwareWaiting, at: at(0), waitsOn: waitsOnManagement}
	if got := silence(waiting, contacts{management: *at(-30)}, now, bound); got.state != StateNoContact || got.reason != ReasonMacNotInContact || !got.at.Equal(*at(-30)) {
		t.Errorf("two hours after the request with no contact since = %+v, want no-contact at the last contact", got)
	}
	if got := silence(waiting, contacts{management: *at(61)}, now, bound); got.state != StateWaiting {
		t.Errorf("contact 59 minutes ago = %+v, want waiting", got)
	}
	recent := waiting
	recent.at = at(61)
	if got := silence(recent, contacts{management: *at(-600)}, now, bound); got.state != StateWaiting {
		t.Errorf("work queued 59 minutes ago for a sleeping Mac = %+v, want waiting", got)
	}
	agent := judgeAgent(agentEvidence{required: true, endpoint: true, endpointActive: true})
	if got := silence(agent, contacts{management: *at(-6000)}, now, bound); got.state != StateUnknown || got.reason != ReasonAgentGenerationUnproven || got.at != nil {
		t.Errorf("unproven agent contact = %+v, want unknown without time", got)
	}
	for _, settled := range []verdict{
		{state: StateFailed, reason: ReasonSoftwareRefused, at: at(0)}, {state: StateExpired, reason: ReasonSoftwareExpired, at: at(0)},
		{state: StateDone, reason: ReasonSoftwareObserved, at: at(0)}, {state: StateNotRequired, reason: ReasonAgentNotRequired},
		{state: StateWaiting, reason: ReasonSoftwareHosted},
	} {
		if got := silence(settled, contacts{management: *at(-6000)}, now, bound); got.state != settled.state || got.reason != settled.reason {
			t.Errorf("silence changed %+v to %+v", settled, got)
		}
	}
}

// AC1/AC4/AC5: an agent is required only where the Mac has one or was sent one.
// Endpoint activity without generation attribution cannot prove arrival.
func TestAgentArrivalBelongsToTheGeneration(t *testing.T) {
	t.Parallel()
	queue := &deliveryQueue{expiresAt: *at(10000)}
	installed := delivery("answered", "acknowledged", "installed")
	installed.Verification.At = at(4)
	queued := delivery("queued", "awaiting", "not-started")
	for name, test := range map[string]struct {
		agent  agentEvidence
		state  string
		reason string
	}{
		"managed through MDM only": {agentEvidence{}, StateNotRequired, ReasonAgentNotRequired},
		"match only":               {agentEvidence{required: true, endpoint: true, endpointActive: true}, StateUnknown, ReasonAgentGenerationUnproven},
		"current signed contact":   {agentEvidence{required: true, endpoint: true, endpointActive: true, contactedAt: at(3)}, StateDone, ReasonAgentContacted},
		"revoked":                  {agentEvidence{required: true, endpoint: true}, StateFailed, ReasonAgentRevoked},
		"ambiguous match":          {agentEvidence{required: true, matchConflict: true}, StateFailed, ReasonAgentMatchConflict},
		"sent before the wipe":     {agentEvidence{required: true, delivery: &agentDelivery{requestedAt: *at(-9)}}, StateUnknown, ReasonAgentGenerationUnproven},
		"package queued":           {agentEvidence{required: true, delivery: &agentDelivery{current: true, status: &queued, queue: queue}}, StateWaiting, ReasonAgentWaiting},
		"package installed":        {agentEvidence{required: true, delivery: &agentDelivery{current: true, status: &installed, queue: queue}}, StateUnknown, ReasonAgentNotConnected},
		"declared, failed":         {agentEvidence{required: true, delivery: &agentDelivery{current: true, declared: &appinstall.AgentPackageStatus{PackageState: text("failed"), ObservedAt: at(3)}}}, StateFailed, ReasonAgentRefused},
		"declared, other version":  {agentEvidence{required: true, delivery: &agentDelivery{current: true, declared: &appinstall.AgentPackageStatus{DeclaredVersion: "2.0", InstalledVersion: text("1.0"), PackageState: text("installed"), ObservedAt: at(3)}}}, StateWaiting, ReasonAgentWaiting},
		"declared, installed":      {agentEvidence{required: true, delivery: &agentDelivery{current: true, declared: &appinstall.AgentPackageStatus{DeclaredVersion: "2.0", InstalledVersion: text("2.0"), PackageState: text("installed"), ObservedAt: at(3)}}}, StateUnknown, ReasonAgentNotConnected},
	} {
		if got := judgeAgent(test.agent); got.state != test.state || got.reason != test.reason {
			t.Errorf("%s = %+v, want %s %s", name, got, test.state, test.reason)
		}
	}
}

func TestCurrentAgentPackageProgressDoesNotProveContact(t *testing.T) {
	t.Parallel()
	queue := &deliveryQueue{endedAt: at(5)}
	expired := &deliveryQueue{overdue: true, expiresAt: *at(5)}
	refused := delivery("failed", "refused", "not-started")
	queued := delivery("queued", "awaiting", "not-started")
	acknowledged := delivery("answered", "acknowledged", "checking")
	installed := delivery("answered", "acknowledged", "installed")
	installed.Verification.ObservedAt = at(4)
	declaration := &appinstall.AgentPackageStatus{PackageState: text("failed"), ObservedAt: at(3)}
	now := *at(120)
	for name, test := range map[string]struct {
		packageDelivery     agentDelivery
		state, reason, next string
		at                  *time.Time
	}{
		"command refused":       {agentDelivery{current: true, status: &refused, queue: queue}, StateFailed, ReasonAgentRefused, NextReviewAgentPackage, at(5)},
		"command expired":       {agentDelivery{current: true, status: &queued, queue: expired}, StateExpired, ReasonAgentExpired, NextSendAgentPackage, at(5)},
		"command acknowledged":  {agentDelivery{current: true, status: &acknowledged, queue: queue}, StateWaiting, ReasonAgentAcknowledged, NextWait, at(1)},
		"installation observed": {agentDelivery{current: true, status: &installed, queue: queue}, StateUnknown, ReasonAgentNotConnected, NextApproveAgent, nil},
		"declaration failed":    {agentDelivery{current: true, declared: declaration}, StateFailed, ReasonAgentRefused, NextReviewAgentPackage, at(3)},
		"earlier generation":    {agentDelivery{status: &refused, queue: queue}, StateUnknown, ReasonAgentGenerationUnproven, NextCheckAgent, nil},
		"no current queue":      {agentDelivery{current: true, status: &refused}, StateUnknown, ReasonAgentGenerationUnproven, NextCheckAgent, nil},
	} {
		agent := agentEvidence{required: true, endpoint: true, endpointActive: true, delivery: &test.packageDelivery}
		got := silence(judgeAgent(agent), contacts{management: now}, now, time.Hour)
		next := nextSteps[got.reason]
		if got.state != test.state || got.reason != test.reason || next != test.next ||
			(got.at == nil) != (test.at == nil) || got.at != nil && !got.at.Equal(*test.at) {
			t.Errorf("%s = %+v (at %v), next %s; want %s %s at %v, next %s", name, got, got.at, next, test.state, test.reason, test.at, test.next)
		}
	}
}

// AC1/AC5: a Mac that needs an agent cannot complete its policy with unrelated
// management evidence; a Mac managed through MDM only uses that channel.
func TestFirstPolicyAcknowledgementFollowsTheMacsChannel(t *testing.T) {
	t.Parallel()
	unbound := agentEvidence{required: true, endpoint: true, endpointActive: true, delivery: &agentDelivery{
		current: true, declared: &appinstall.AgentPackageStatus{DeclaredVersion: "2.0", InstalledVersion: text("2.0"), ObservedAt: at(3)},
	}}
	waiting, none := agentEvidence{required: true}, agentEvidence{}
	for name, test := range map[string]struct {
		agent  agentEvidence
		policy policyEvidence
		state  string
		reason string
		source string
	}{
		"no agent contact evidence":                        {waiting, policyEvidence{acknowledged: at(1), wanted: true}, StateUnknown, ReasonPolicyGenerationUnproven, ""},
		"agent evidence unbound despite installed package": {unbound, policyEvidence{wanted: true, acknowledged: at(1)}, StateUnknown, ReasonPolicyGenerationUnproven, ""},
		"MDM only, nothing assigned":                       {none, policyEvidence{}, StateNotRequired, ReasonPolicyNotAssigned, SourceManagement},
		"MDM only, waiting":                                {none, policyEvidence{wanted: true, queued: at(1)}, StateWaiting, ReasonPolicyWaiting, SourceManagement},
		"MDM only, acknowledged":                           {none, policyEvidence{wanted: true, acknowledged: at(1), refused: at(2)}, StateDone, ReasonPolicyAcknowledged, SourceManagement},
		"MDM only, refused":                                {none, policyEvidence{wanted: true, refused: at(2), expired: at(1)}, StateFailed, ReasonPolicyRefused, SourceManagement},
		"MDM only, expired":                                {none, policyEvidence{wanted: true, refused: at(1), expired: at(2)}, StateExpired, ReasonPolicyExpired, SourceManagement},
		"MDM only, retried after a fail":                   {none, policyEvidence{wanted: true, refused: at(1), queued: at(2)}, StateWaiting, ReasonPolicyWaiting, SourceManagement},
	} {
		got, source := judgePolicy(test.agent, test.policy)
		if got.state != test.state || got.reason != test.reason || source != test.source {
			t.Errorf("%s = %+v from %s, want %s %s from %s", name, got, source, test.state, test.reason, test.source)
		}
	}
}

// AC2: an enrolment that authenticated but has not activated waits; one that
// ended or was disabled after activation failed.
func TestEnrolmentStates(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		enrolment     enrolmentEvidence
		state, reason string
	}{
		"active":              {enrolmentEvidence{state: "active", startedAt: at(0), activatedAt: at(1)}, StateDone, ReasonEnrolled},
		"setup assistant":     {enrolmentEvidence{state: "active", startedAt: at(0), activatedAt: at(1), setupAssistant: true}, StateDone, ReasonSetupAssistant},
		"historical":          {enrolmentEvidence{state: "active", activatedAt: at(1)}, StateUnknown, ReasonEnrolmentGenerationUnproven},
		"no activation proof": {enrolmentEvidence{state: "active", startedAt: at(0)}, StateUnknown, ReasonEnrolmentGenerationUnproven},
		"authenticated":       {enrolmentEvidence{state: "disabled", startedAt: at(0)}, StateWaiting, ReasonAwaitingActivation},
		"disabled":            {enrolmentEvidence{state: "disabled", startedAt: at(0), activatedAt: at(1)}, StateFailed, ReasonEnrolmentDisabled},
		"checked out":         {enrolmentEvidence{state: "checked-out"}, StateFailed, ReasonEnrolmentEnded},
		"retired":             {enrolmentEvidence{state: "retired"}, StateFailed, ReasonEnrolmentEnded},
	} {
		got := judgeEnrolment(test.enrolment)
		if got.state != test.state || got.reason != test.reason {
			t.Errorf("%s = %+v, want %s %s", name, got, test.state, test.reason)
		}
		if test.state == StateDone && (got.at == nil || !got.at.Equal(*test.enrolment.activatedAt)) {
			t.Errorf("%s evidence time = %v, want activation at %v", name, got.at, test.enrolment.activatedAt)
		}
	}
}

func TestCatalogueStatesKeepPendingApartFromObserved(t *testing.T) {
	t.Parallel()
	desired := &pkgcatalogue.DesiredRevision{RevisionID: "11111111-1111-4111-8111-111111111111", TargetVersion: "1.2.3"}
	queue := &deliveryQueue{endedAt: at(5), expiresAt: *at(10000)}
	attempt := func(revision, outcome string, status appinstall.DeliveryStatus) *pkgcatalogue.Attempt {
		return &pkgcatalogue.Attempt{RevisionID: revision, Outcome: outcome, Delivery: status}
	}
	refused := attempt(desired.RevisionID, "refused", delivery("failed", "refused", "not-started"))
	verified := delivery("answered", "acknowledged", "installed")
	verified.Verification.At = at(4)
	for name, test := range map[string]struct {
		item          pkgcatalogue.RequiredSoftware
		state, reason string
	}{
		"observed":               {pkgcatalogue.RequiredSoftware{Observed: true, Status: pkgcatalogue.TargetStatus{State: pkgcatalogue.StateVerified, Desired: desired}}, StateDone, ReasonSoftwareObserved},
		"stale but observed":     {pkgcatalogue.RequiredSoftware{Observed: true, Status: pkgcatalogue.TargetStatus{State: pkgcatalogue.StateAwaitingInventory, Desired: desired}}, StateDone, ReasonSoftwareObserved},
		"queued":                 {pkgcatalogue.RequiredSoftware{Status: pkgcatalogue.TargetStatus{State: pkgcatalogue.StateQueued, Desired: desired, LatestAttempt: attempt(desired.RevisionID, "in-progress", delivery("queued", "awaiting", "not-started"))}}, StateWaiting, ReasonSoftwareWaiting},
		"acknowledged":           {pkgcatalogue.RequiredSoftware{Status: pkgcatalogue.TargetStatus{State: pkgcatalogue.StateAcknowledged, Desired: desired, LatestAttempt: attempt(desired.RevisionID, "in-progress", delivery("answered", "acknowledged", "checking"))}}, StateWaiting, ReasonSoftwareAcknowledged},
		"refused":                {pkgcatalogue.RequiredSoftware{Status: pkgcatalogue.TargetStatus{State: pkgcatalogue.StateNotVerified, Desired: desired, LatestAttempt: refused}}, StateFailed, ReasonSoftwareRefused},
		"refused older revision": {pkgcatalogue.RequiredSoftware{Status: pkgcatalogue.TargetStatus{State: pkgcatalogue.StateAwaitingInventory, Desired: desired, LatestAttempt: attempt("other", "refused", refused.Delivery)}}, StateWaiting, ReasonSoftwareInventory},
		"delivered, not matched": {pkgcatalogue.RequiredSoftware{Status: pkgcatalogue.TargetStatus{State: pkgcatalogue.StateUpdatePending, Desired: desired, LatestAttempt: attempt(desired.RevisionID, "verified", verified)}}, StateWaiting, ReasonSoftwareNotQueued},
		"install pending":        {pkgcatalogue.RequiredSoftware{Status: pkgcatalogue.TargetStatus{State: pkgcatalogue.StateInstallPending, Desired: desired}}, StateWaiting, ReasonSoftwareNotQueued},
		"attempts spent":         {pkgcatalogue.RequiredSoftware{Status: pkgcatalogue.TargetStatus{State: pkgcatalogue.StateRetryExhausted, Desired: desired, LatestAttempt: refused}}, StateFailed, ReasonSoftwareSpent},
		"script running":         {pkgcatalogue.RequiredSoftware{Status: pkgcatalogue.TargetStatus{State: pkgcatalogue.StatePreinstallPending, Desired: desired}}, StateWaiting, ReasonSoftwareScriptWaiting},
		"script failed":          {pkgcatalogue.RequiredSoftware{Status: pkgcatalogue.TargetStatus{State: pkgcatalogue.StatePostinstallFailed, Desired: desired}}, StateFailed, ReasonSoftwareScript},
		"script not approved":    {pkgcatalogue.RequiredSoftware{Status: pkgcatalogue.TargetStatus{State: pkgcatalogue.StateScriptApproval, Desired: desired}}, StateFailed, ReasonSoftwareScript},
		"ineligible":             {pkgcatalogue.RequiredSoftware{Status: pkgcatalogue.TargetStatus{State: pkgcatalogue.StateIneligible, Desired: desired}}, StateFailed, ReasonSoftwareIneligible},
		"conflict":               {pkgcatalogue.RequiredSoftware{Status: pkgcatalogue.TargetStatus{State: pkgcatalogue.StateConflict}}, StateFailed, ReasonSoftwareConflict},
		"no revision":            {pkgcatalogue.RequiredSoftware{Status: pkgcatalogue.TargetStatus{State: pkgcatalogue.StateNoRevision}}, StateWaiting, ReasonSoftwareNoRevision},
		"hosted":                 {pkgcatalogue.RequiredSoftware{Status: pkgcatalogue.TargetStatus{State: pkgcatalogue.StateAwaitingHostedDelivery, Desired: desired}}, StateWaiting, ReasonSoftwareHosted},
		"other delivery":         {pkgcatalogue.RequiredSoftware{Status: pkgcatalogue.TargetStatus{State: pkgcatalogue.StateOtherDelivery, Desired: desired}}, StateWaiting, ReasonSoftwareOther},
		"incomparable":           {pkgcatalogue.RequiredSoftware{Status: pkgcatalogue.TargetStatus{State: pkgcatalogue.StateIncomparable, Desired: desired}}, StateFailed, ReasonSoftwareIncomparable},
	} {
		if got := judgeCatalogue(test.item, queue); got.state != test.state || got.reason != test.reason {
			t.Errorf("%s = %+v, want %s %s", name, got, test.state, test.reason)
		}
	}
}

// The software task reports the item that most needs attention, so one
// installed app cannot hide another that failed.
func TestTheLeastAdvancedItemIsReported(t *testing.T) {
	t.Parallel()
	item := func(state string) softwareCandidate { return softwareCandidate{verdict: verdict{state: state}} }
	for name, test := range map[string]struct {
		states           []string
		picked, observed int
	}{
		"none":                  {nil, -1, 0},
		"all observed":          {[]string{StateDone, StateDone}, 0, 2},
		"one waiting":           {[]string{StateDone, StateWaiting}, 1, 1},
		"no-contact over wait":  {[]string{StateWaiting, StateNoContact}, 1, 0},
		"expired over contact":  {[]string{StateNoContact, StateExpired}, 1, 0},
		"failed over expired":   {[]string{StateExpired, StateFailed, StateDone}, 1, 1},
		"earliest wins the tie": {[]string{StateWaiting, StateWaiting}, 0, 0},
	} {
		candidates := make([]softwareCandidate, 0, len(test.states))
		for _, state := range test.states {
			candidates = append(candidates, item(state))
		}
		if picked, observed := leastAdvanced(candidates); picked != test.picked || observed != test.observed {
			t.Errorf("%s = %d observed %d, want %d observed %d", name, picked, observed, test.picked, test.observed)
		}
	}
}

// AC3: every situation that is not settled names a next step from the closed
// list, and the settled ones ask for nothing.
func TestEveryReasonHasANextStep(t *testing.T) {
	t.Parallel()
	settled := []string{
		ReasonEnrolled, ReasonAgentContacted, ReasonAgentNotRequired,
		ReasonPolicyNotAssigned, ReasonPolicyAcknowledged, ReasonSoftwareNotAssigned, ReasonSoftwareObserved,
	}
	for _, reason := range Reasons() {
		step := nextSteps[reason]
		if !slices.Contains(NextSteps(), step) {
			t.Errorf("%s has next step %q, which is not in the closed list", reason, step)
		}
		if (step == NextNone) != slices.Contains(settled, reason) {
			t.Errorf("%s has next step %q; only a settled reason asks for nothing", reason, step)
		}
	}
	for _, reasons := range []deliveryReasons{agentDeliveryReasons, softwareDeliveryReasons} {
		for _, reason := range []string{reasons.absent, reasons.waiting, reasons.acknowledged, reasons.observed, reasons.refused, reasons.held, reasons.expired, reasons.notObserved, reasons.unverifiable} {
			if _, ok := nextSteps[reason]; !ok {
				t.Errorf("delivery reason %q has no next step", reason)
			}
		}
	}
	if softwareNextStep(verdict{reason: ReasonSoftwareRefused}, SourceDelivery) != NextReviewDelivery || softwareNextStep(verdict{reason: ReasonSoftwareRefused}, SourceCatalogue) != NextReviewCatalogue {
		t.Error("a one-off delivery's refusal must point at the delivery")
	}
}

func TestLimitsAreReadStrictly(t *testing.T) {
	t.Parallel()
	limits, err := LimitsV1()
	if err != nil || limits.NoContact <= 0 || limits.RequiredItems < 1 {
		t.Fatalf("embedded limits = %+v %v", limits, err)
	}
	for name, raw := range map[string]string{
		"missing":   `{"formatVersion":1,"noContactSeconds":3600}`,
		"unknown":   `{"formatVersion":1,"noContactSeconds":3600,"requiredItems":25,"extra":1}`,
		"duplicate": `{"formatVersion":1,"noContactSeconds":3600,"noContactSeconds":3600,"requiredItems":25}`,
		"version":   `{"formatVersion":2,"noContactSeconds":3600,"requiredItems":25}`,
		"zero":      `{"formatVersion":1,"noContactSeconds":3600,"requiredItems":0}`,
		"trailing":  `{"formatVersion":1,"noContactSeconds":3600,"requiredItems":25} {}`,
	} {
		if _, err := parseLimits([]byte(raw)); err == nil {
			t.Errorf("%s limits were accepted", name)
		}
	}
}

// #3418: an agent package held for Homebrew waits on Homebrew, a failed
// Homebrew install is the agent's blocker, and agent contact still wins.
func TestAgentHeldForHomebrewSaysWhy(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		evidence agentEvidence
		state    string
		reason   string
	}{
		"waiting for Homebrew": {agentEvidence{required: true, held: appinstall.SequenceWaitingForHomebrew}, StateWaiting, ReasonAgentWaitingForHomebrew},
		"Homebrew failed":      {agentEvidence{required: true, held: appinstall.SequenceHomebrewFailed}, StateFailed, ReasonAgentHomebrewFailed},
		"agent already in contact": {agentEvidence{required: true, endpoint: true, endpointActive: true, contactedAt: at(3), held: appinstall.SequenceWaitingForHomebrew},
			StateDone, ReasonAgentContacted},
		"nothing held": {agentEvidence{required: true}, StateUnknown, ReasonAgentGenerationUnproven},
	} {
		got := judgeAgent(test.evidence)
		if got.state != test.state || got.reason != test.reason {
			t.Errorf("%s: got %s/%s, want %s/%s", name, got.state, got.reason, test.state, test.reason)
		}
		if step, ok := nextSteps[got.reason]; !ok || step == "" {
			t.Errorf("%s: reason %s has no next step", name, got.reason)
		}
	}
}
