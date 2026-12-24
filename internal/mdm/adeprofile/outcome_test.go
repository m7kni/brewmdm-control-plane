package adeprofile

import (
	"errors"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
)

// Only an answer that rules the request out is a refusal. Everything that can
// follow an accepted request stays unknown, so it is never shown as unchanged.
func TestFailedCallsAreRefusedOnlyWhenNothingCanHaveHappened(t *testing.T) {
	for _, tc := range []struct {
		name           string
		err            error
		outcome, cause string
	}{
		{"terms", &ade.ADEError{Operation: "assign-profile", Code: "T_C_NOT_SIGNED", HTTPStatus: 403}, OutcomeRefused, CauseTermsNotSigned},
		{"denied", &ade.ADEError{Operation: "define-profile", Code: "ACCESS_DENIED", HTTPStatus: 403}, OutcomeRefused, CauseCredential},
		{"expired token", &ade.ADEError{Operation: "assign-profile", Code: "credential-expired"}, OutcomeRefused, CauseCredential},
		{"no session", &ade.ADEError{Operation: "session", Code: "upstream-unavailable", HTTPStatus: 503}, OutcomeRefused, CauseUpstream},
		{"rejected", &ade.ADEError{Operation: "define-profile", Code: "upstream-rejected", HTTPStatus: 400}, OutcomeRefused, CauseRejected},
		{"server error", &ade.ADEError{Operation: "assign-profile", Code: "upstream-rejected", HTTPStatus: 500}, OutcomeUnknown, CauseUpstream},
		{"lost answer", &ade.ADEError{Operation: "assign-profile", Code: "upstream-unavailable"}, OutcomeUnknown, CauseUpstream},
		{"unreadable answer", &ade.ADEError{Operation: "define-profile", Code: "invalid-response"}, OutcomeUnknown, CauseInvalidResponse},
		{"cut off", &ade.ADEError{Operation: "assign-profile", Code: "cancelled"}, OutcomeUnknown, CauseCancelled},
		{"refused locally", adesync.ErrInvalid, OutcomeRefused, CauseDeviceUnavailable},
		{"answer not stored", adesync.ErrUnavailable, OutcomeUnknown, CauseStorage},
		{"anything else", errors.New("other"), OutcomeUnknown, CauseStorage},
	} {
		if outcome, cause := classify(tc.err); outcome != tc.outcome || cause != tc.cause {
			t.Errorf("%s = %s/%s, want %s/%s", tc.name, outcome, cause, tc.outcome, tc.cause)
		}
	}
}

func TestAnAssignmentIsCompletedOnlyWhenEveryDeviceWasAccepted(t *testing.T) {
	answered := verdict{outcome: OutcomeCompleted}
	lost := verdict{outcome: OutcomeUnknown, cause: CauseUpstream}
	for _, tc := range []struct {
		name           string
		answer         verdict
		assigned       int
		unanswered     bool
		outcome, cause string
	}{
		{"all accepted", answered, 3, false, OutcomeCompleted, ""},
		{"some accepted", answered, 2, false, OutcomePartial, ""},
		{"none accepted", answered, 0, false, OutcomeRefused, CauseNoDeviceAccepted},
		{"none accepted and one unanswered", answered, 0, true, OutcomeUnknown, CauseStorage},
		{"lost with none accepted", lost, 0, true, OutcomeUnknown, CauseUpstream},
		{"lost after some were accepted", lost, 1, true, OutcomePartial, CauseUpstream},
		{"lost after all were recorded", lost, 3, false, OutcomeCompleted, ""},
	} {
		got := settle(tc.answer, 3, tc.assigned, tc.unanswered)
		if got.outcome != tc.outcome || got.cause != tc.cause {
			t.Errorf("%s = %s/%s, want %s/%s", tc.name, got.outcome, got.cause, tc.outcome, tc.cause)
		}
	}
	readback := settle(verdict{outcome: OutcomeCompleted, readback: &adesync.ReadbackSummary{Current: 1}}, 3, 0, false).readback
	if readback != nil {
		t.Error("a refused assignment kept a readback")
	}
}

func TestDeviceResultsNeverCallASilenceAnAnswer(t *testing.T) {
	state := func(value string) *string { return &value }
	for _, tc := range []struct {
		state      *string
		unanswered bool
		want       string
	}{
		{state("SUCCESS"), false, ResultAssigned}, {state("THROTTLED"), false, ResultThrottled}, {state("NOT_ACCESSIBLE"), false, ResultNotAccessible},
		{state("FAILED"), false, ResultFailed}, {state("upstream-rejected"), false, ResultFailed}, {nil, false, ResultNotSent},
		{nil, true, ResultUnanswered}, {state("THROTTLED"), true, ResultUnanswered},
	} {
		if got := resultFor(tc.state, tc.unanswered); got != tc.want {
			t.Errorf("state %v unanswered %v = %s, want %s", tc.state, tc.unanswered, got, tc.want)
		}
	}
}

func TestLimitsKeepAnInterruptedChangeClearOfARunningOne(t *testing.T) {
	limits, err := LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if limits.InterruptedSeconds <= limits.OperationSeconds+limits.ShutdownSeconds {
		t.Fatalf("a change may still be recording its answer when it is called interrupted: %+v", limits)
	}
}
