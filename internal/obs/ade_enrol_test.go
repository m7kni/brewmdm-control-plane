package obs_test

import (
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
)

var adeEnrolSteps = []obs.Step{
	obs.StepADEEnrolRequest, obs.StepADEEnrolMachineInfo, obs.StepADEEnrolMinimumOS, obs.StepADEEnrolPlatformSSO, obs.StepADEEnrolPushPrepare,
	obs.StepADEEnrolIssuerNew, obs.StepADEEnrolIssuerAdmit, obs.StepADEEnrolCredential, obs.StepADEEnrolAssignmentRead,
	obs.StepADEEnrolBridgeReserve, obs.StepADEEnrolProfileSelect, obs.StepADEEnrolIssuanceReserve, obs.StepADEEnrolProfileSign,
	obs.StepADEEnrolCommit,
}

// The closed vocabulary has no duplicates and no free text: a cause is a short
// lowercase hyphenated token, never a sentence, an identifier or a file:line.
func TestADEEnrolCauseVocabularyIsClosedTokens(t *testing.T) {
	seen := map[obs.Cause]bool{}
	for _, cause := range obs.ADEEnrolCauses() {
		if seen[cause] {
			t.Fatalf("duplicate cause %q", cause)
		}
		seen[cause] = true
		if len(cause) == 0 || len(cause) > 48 || strings.Trim(string(cause), "abcdefghijklmnopqrstuvwxyz-") != "" || strings.HasPrefix(string(cause), "-") || strings.HasSuffix(string(cause), "-") {
			t.Fatalf("cause %q is not a closed lowercase token", cause)
		}
	}
	if len(seen) < 50 {
		t.Fatalf("only %d causes registered", len(seen))
	}
}

// Every registered cause is emitted on all three signals, once, with exactly the
// closed surface, step and cause labels and with no identifier in any field.
func TestADEEnrolEveryCauseEmitsSpanMetricAndLog(t *testing.T) {
	const marker = "private-ade-enrol-serial-marker"
	for index, cause := range obs.ADEEnrolCauses() {
		step := adeEnrolSteps[index%len(adeEnrolSteps)]
		t.Run(string(cause), func(t *testing.T) {
			ctx, signals := obstest.CaptureDeviceSignals(t.Context(), t)
			if !obs.RecordRefusal(ctx, obs.Refusal{Surface: obs.SurfaceADEEnrol, Step: step, Cause: cause, Status: 503}) {
				t.Fatalf("closed cause %q refused by the recorder", cause)
			}
			signals.RequireRefusals(t, "ade-enrol", string(step)+"/"+string(cause))
			signals.AssertPrivate(t, []byte(marker))
		})
	}
}

func TestADEEnrolRecorderRejectsUnclosedValues(t *testing.T) {
	exports := obstest.NewCapture(t)
	ctx := obs.WithLogger(context.Background(), obs.NewLogger(slog.LevelInfo))
	for name, refusal := range map[string]obs.Refusal{
		"free text cause":  {Surface: obs.SurfaceADEEnrol, Step: obs.StepADEEnrolRequest, Cause: obs.Cause("private-serial-SN123"), Status: 400},
		"unknown step":     {Surface: obs.SurfaceADEEnrol, Step: obs.Step("site core.go:557"), Cause: obs.CauseADEEnrolRequestInvalid, Status: 400},
		"foreign cause":    {Surface: obs.SurfaceADEEnrol, Step: obs.StepADEEnrolRequest, Cause: obs.CauseSCEPParse, Status: 400},
		"foreign surface":  {Surface: obs.SurfaceSCEP, Step: obs.StepDeviceRequest, Cause: obs.CauseADEEnrolRequestInvalid, Status: 400},
		"oauth code":       {Surface: obs.SurfaceADEEnrol, Step: obs.StepADEEnrolRequest, Cause: obs.CauseADEEnrolRequestInvalid, Code: "invalid_request"},
		"status too large": {Surface: obs.SurfaceADEEnrol, Step: obs.StepADEEnrolRequest, Cause: obs.CauseADEEnrolRequestInvalid, Status: 999},
	} {
		if obs.RecordRefusal(ctx, refusal) {
			t.Fatalf("%s: recorded", name)
		}
	}
	if len(exports.Logs) != 0 {
		t.Fatal("an unclosed value reached the log")
	}
	for _, scope := range exports.Metrics(t).ScopeMetrics {
		for _, metric := range scope.Metrics {
			if metric.Name == "brewmdm.refusals" {
				t.Fatal("an unclosed value was counted")
			}
		}
	}
}

type causeError struct{ cause obs.Cause }

func (causeError) Error() string            { return "private-error-text-marker" }
func (e causeError) ClosedCause() obs.Cause { return e.cause }

func TestADEEnrolCauseOfReadsOnlyAdmittedCarriers(t *testing.T) {
	if got, ok := obs.CauseOf(causeError{obs.CauseADEEnrolBridgeExpired}); !ok || got != obs.CauseADEEnrolBridgeExpired {
		t.Fatalf("CauseOf(carrier) = %q, %t", got, ok)
	}
	for name, err := range map[string]error{"nil": nil, "plain": context.Canceled, "outside vocabulary": causeError{obs.Cause("private-error-text-marker")}} {
		if got, ok := obs.CauseOf(err); ok {
			t.Errorf("%s: CauseOf = %q, want none", name, got)
		}
	}
}
