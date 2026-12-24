package pkgcatalogue

import (
	"testing"
	"time"

	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

// Only an exit code of 0 that the Mac reported ends a step as passed. Silence ends
// it as a failure once the Mac has the script, and as never run before that. A report
// counts by when it arrived, not by when the server reads it.
func TestScriptStepEndsOnlyOnEvidence(t *testing.T) {
	t.Parallel()
	expires := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	const timeout = 10 * time.Minute
	zero, one := int16(0), int16(1)
	exited, signalled := protocol.ScriptWorkV1OutcomeExited, protocol.ScriptWorkV1OutcomeSignalled
	deadline := expires.Add(timeout + resultGrace)
	late := deadline.Add(time.Millisecond)
	for name, test := range map[string]struct {
		issued   bool
		outcome  *string
		exit     *int16
		received time.Time
		now      time.Time
		want     string
	}{
		"exit 0":                  {true, &exited, &zero, expires, expires, StepPassed},
		"exit 1":                  {true, &exited, &one, expires, expires, StepFailed},
		"exit with no code":       {true, &exited, nil, expires, expires, StepFailed},
		"signal":                  {true, &signalled, nil, expires, expires, StepSignalled},
		"not collected, live":     {false, nil, nil, time.Time{}, expires, ""},
		"not collected, lapsed":   {false, nil, nil, time.Time{}, expires.Add(time.Second), StepNotIssued},
		"collected, may answer":   {true, nil, nil, time.Time{}, deadline, ""},
		"collected, never spoke":  {true, nil, nil, time.Time{}, deadline.Add(time.Second), StepNoResult},
		"read after the deadline": {true, &exited, &zero, deadline, deadline.Add(time.Hour), StepPassed},
		"late exit 0":             {true, &exited, &zero, late, late, StepNoResult},
		"late exit 0, read later": {true, &exited, &zero, late, late.Add(24 * time.Hour), StepNoResult},
		"late exit 1":             {true, &exited, &one, late, late, StepNoResult},
	} {
		step := scriptStep{expiresAt: expires, timeout: timeout, issued: test.issued, outcome: test.outcome, reportedExit: test.exit}
		if test.outcome != nil {
			step.reportedAt = &test.received
		}
		if got, _, _ := step.end(test.now); got != test.want {
			t.Errorf("%s: end = %q, want %q", name, got, test.want)
		}
	}
}

// A pass or a person's retry starts the count again. A step that never ran does not
// count. The next try waits for inventory from after the newest failure, and a
// retry does not change that.
func TestScriptStepBudget(t *testing.T) {
	t.Parallel()
	step := func(reason string) scriptStep { return scriptStep{reason: reason} }
	reset := scriptStep{reason: StepFailed, reset: true}
	const none = -1
	for name, test := range map[string]struct {
		steps  []scriptStep // newest first
		tries  int
		passed bool
		after  int // the step whose end the next try waits for newer inventory than
	}{
		"none":                    {nil, 0, false, none},
		"passed last":             {[]scriptStep{step(StepPassed), step(StepFailed)}, 0, true, none},
		"failures since a pass":   {[]scriptStep{step(StepNoResult), step(StepFailed), step(StepPassed), step(StepFailed)}, 2, false, 0},
		"failures since a retry":  {[]scriptStep{step(StepTimedOut), reset, step(StepFailed)}, 1, false, 0},
		"retried":                 {[]scriptStep{reset, step(StepFailed), step(StepFailed)}, 0, false, 0},
		"retried, not collected":  {[]scriptStep{step(StepNotIssued), reset, step(StepFailed)}, 0, false, 1},
		"never collected":         {[]scriptStep{step(StepNotIssued), step(StepSuperseded), step(StepFailed)}, 1, false, 2},
		"open step is not a pass": {[]scriptStep{step("")}, 0, false, none},
	} {
		pass, tries, last := budget(test.steps, func(scriptStep) bool { return true })
		if tries != test.tries || (pass != nil) != test.passed {
			t.Errorf("%s: %d tries, passed %t; want %d, %t", name, tries, pass != nil, test.tries, test.passed)
		}
		var want *scriptStep
		if test.after != none {
			want = &test.steps[test.after]
		}
		if last != want {
			t.Errorf("%s: the next try waits for %+v, want %+v", name, last, want)
		}
	}
}
