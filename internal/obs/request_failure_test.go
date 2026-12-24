package obs_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

type carriedRefusal struct{ refusal obs.Refusal }

func (carriedRefusal) Error() string                      { return "carried" }
func (carrier carriedRefusal) ClosedRefusal() obs.Refusal { return carrier.refusal }

func TestFreshnessStepAdmitsOnlyFreshnessCausesOnTheSessionSurface(t *testing.T) {
	t.Parallel()

	for name, testCase := range map[string]struct {
		refusal obs.Refusal
		valid   bool
	}{
		"freshness cause on the freshness step": {
			refusal: obs.Refusal{Surface: obs.SurfaceSession, Step: obs.StepFreshness, Cause: obs.Cause(obs.CauseSessionFreshnessPrincipalUnresolved)},
			valid:   true,
		},
		"gate cause on the freshness step": {
			refusal: obs.Refusal{Surface: obs.SurfaceSession, Step: obs.StepFreshness, Cause: obs.Cause(obs.CauseSessionNotFound)},
		},
		"freshness cause on the gate step": {
			refusal: obs.Refusal{Surface: obs.SurfaceSession, Step: obs.StepAuthentication, Cause: obs.Cause(obs.CauseSessionFreshnessPrincipalUnresolved)},
		},
		"freshness step on another surface": {
			refusal: obs.Refusal{Surface: obs.SurfaceOIDC, Step: obs.StepFreshness, Cause: obs.Cause(obs.CauseSessionFreshnessPrincipalUnresolved)},
		},
		"freshness refusal with an OAuth code": {
			refusal: obs.Refusal{Surface: obs.SurfaceSession, Step: obs.StepFreshness, Cause: obs.Cause(obs.CauseSessionFreshnessPrincipalUnresolved), Code: obs.RefusalCode(obs.OAuthErrorInvalidGrant)},
		},
		"gate cause on the gate step": {
			refusal: obs.Refusal{Surface: obs.SurfaceSession, Step: obs.StepAuthentication, Cause: obs.Cause(obs.CauseSessionNotFound)},
			valid:   true,
		},
	} {
		if got := obs.ValidRefusal(testCase.refusal); got != testCase.valid {
			t.Errorf("%s: ValidRefusal() = %t, want %t", name, got, testCase.valid)
		}
	}
	// The gate-step recorder must agree: a freshness cause never reaches the
	// authentication record, where it would log without its span or counter.
	ctx := obs.WithLogger(context.Background(), slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil)))
	if obs.RecordAuthenticationFailure(ctx, obs.AuthenticationFailure{Subsystem: obs.AuthenticationSubsystemSession, Cause: obs.CauseSessionFreshnessPrincipalUnresolved}) {
		t.Error("RecordAuthenticationFailure admitted a freshness cause on the gate step")
	}
}

func TestRefusalOfReadsOnlyAdmittedCarriers(t *testing.T) {
	t.Parallel()

	admitted := obs.Refusal{Surface: obs.SurfaceSession, Step: obs.StepFreshness, Cause: obs.Cause(obs.CauseSessionFreshnessOutsideWindow)}
	if got, ok := obs.RefusalOf(fmt.Errorf("wrapped: %w", carriedRefusal{admitted})); !ok || got != admitted {
		t.Fatalf("RefusalOf(wrapped carrier) = %+v, %t", got, ok)
	}
	for name, err := range map[string]error{
		"nil":            nil,
		"plain error":    errors.New("session-freshness-principal-unresolved"),
		"open-vocab":     carriedRefusal{obs.Refusal{Surface: obs.SurfaceSession, Step: obs.StepFreshness, Cause: "user 1234 was disabled"}},
		"unknown step":   carriedRefusal{obs.Refusal{Surface: obs.SurfaceSession, Step: "lookup", Cause: obs.Cause(obs.CauseSessionFreshnessPrincipalUnresolved)}},
		"empty triple":   carriedRefusal{},
		"status smuggle": carriedRefusal{obs.Refusal{Surface: obs.SurfaceSession, Step: obs.StepFreshness, Cause: obs.Cause(obs.CauseSessionFreshnessPrincipalUnresolved), Status: 9999}},
	} {
		if got, ok := obs.RefusalOf(err); ok {
			t.Errorf("%s: RefusalOf() = %+v, want no refusal", name, got)
		}
	}
}

func TestRecordUncausedRequestFailureWarnsWithClosedFieldsOnly(t *testing.T) {
	t.Parallel()

	buffer := &bytes.Buffer{}
	ctx := obs.WithRequestID(obs.WithLogger(context.Background(), slog.New(slog.NewJSONHandler(buffer, nil))), "request-1")
	if obs.RecordUncausedRequestFailure(ctx, "something else", obs.DependencyPolicy) {
		t.Fatal("an open slot was admitted")
	}
	if obs.RecordUncausedRequestFailure(ctx, obs.RequestFailureSlotUnknown, "driver detail") {
		t.Fatal("an open cause was admitted")
	}
	if !obs.RecordUncausedRequestFailure(ctx, obs.RequestFailureSlotUnknown, obs.DependencyUnclassified) {
		t.Fatal("the unknown slot was refused")
	}
	var record map[string]any
	if err := json.Unmarshal(buffer.Bytes(), &record); err != nil {
		t.Fatalf("decode %q: %v", buffer.String(), err)
	}
	want := map[string]any{
		"level": "WARN", "msg": "brewmdm.http.failure.uncaused", "event.kind": "request.failure.uncaused",
		"brewmdm.failure.class": "dependency", "brewmdm.failure.slot": "unknown", "http.request.id": "request-1",
		"error.type": "unclassified", "code.function.name": "github.com/m7kni/brewmdm-control-plane/internal/obs_test.TestRecordUncausedRequestFailureWarnsWithClosedFieldsOnly",
	}
	for key, value := range want {
		if record[key] != value {
			t.Errorf("%s = %#v, want %#v", key, record[key], value)
		}
	}
	if len(record) != len(want)+1 { // time
		t.Errorf("record carries unexpected fields: %v", record)
	}
	if obs.RecordUncausedRequestFailure(context.Background(), obs.RequestFailureSlotDependency, obs.DependencyCommand) {
		t.Fatal("a record was claimed without a logger")
	}
	for _, class := range []obs.RequestFailureClass{obs.RequestFailureSchema, obs.RequestFailureAuthentication, obs.RequestFailureAuthorization, obs.RequestFailureResource, obs.RequestFailureState, obs.RequestFailureBudget, obs.RequestFailureDependency} {
		if !obs.ValidRequestFailureClass(class) {
			t.Errorf("class %q refused", class)
		}
	}
	if obs.ValidRequestFailureClass("teapot") {
		t.Error("an open class was admitted")
	}
}
