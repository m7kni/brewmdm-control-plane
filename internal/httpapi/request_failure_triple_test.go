package httpapi

import (
	"net/http"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/catalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"go.opentelemetry.io/otel/attribute"
)

// SetTrustedRequestFailure is the generalised attribution hook: any closed
// (surface, step, cause) triple the obs vocabulary admits, landing on both the
// access log and the server span. The catalogue stage is one producer of it.
func TestTrustedRequestFailureTripleIsClosedAndReachesSpanAndAccessLog(t *testing.T) {
	t.Parallel()
	admitted := obs.Refusal{Surface: obs.SurfaceSession, Step: obs.StepFreshness, Cause: obs.Cause(obs.CauseSessionFreshnessOutsideWindow)}
	results := map[string]bool{}

	refused := map[string]obs.Refusal{
		"open cause":        {Surface: obs.SurfaceSession, Step: obs.StepFreshness, Cause: "user 7 lost the race"},
		"open surface":      {Surface: "console", Step: obs.StepFreshness, Cause: admitted.Cause},
		"status smuggled":   {Surface: admitted.Surface, Step: admitted.Step, Cause: admitted.Cause, Status: 403},
		"code smuggled":     {Surface: obs.SurfaceOIDC, Step: obs.StepAuthentication, Cause: obs.Cause(obs.CauseTokenExchangeFailed), Code: obs.RefusalCode(obs.OAuthErrorInvalidGrant)},
		"mismatched triple": {Surface: obs.SurfaceSession, Step: obs.StepAuthentication, Cause: admitted.Cause},
	}
	observed := newObservedHandlerHarness(t, func(writer http.ResponseWriter, request *http.Request) {
		for name, refusal := range refused {
			results[name] = SetTrustedRequestFailure(request.Context(), refusal)
		}
		results["admitted"] = SetTrustedRequestFailure(request.Context(), admitted)
		writer.WriteHeader(http.StatusForbidden)
	})
	_, records, span := observed.serve("/observed")
	for name := range refused {
		if results[name] {
			t.Errorf("%s triple was admitted", name)
		}
	}
	if !results["admitted"] {
		t.Fatal("an admitted triple was refused")
	}
	access := recordsNamed(records, "brewmdm.http.request.completed")
	if len(access) != 1 {
		t.Fatalf("access records = %d", len(access))
	}
	for key, value := range map[string]string{"brewmdm.failure.surface": "session", "brewmdm.failure.step": "freshness", "brewmdm.failure.reason": "session-freshness-outside-window"} {
		if access[0][key] != value {
			t.Errorf("access log %s = %#v, want %q", key, access[0][key], value)
		}
		if span[attribute.Key(key)] != value {
			t.Errorf("server span %s = %q, want %q", key, span[attribute.Key(key)], value)
		}
	}

	catalogueHarness := newObservedHandlerHarness(t, func(writer http.ResponseWriter, request *http.Request) {
		if !SetTrustedRequestFailureReason(request.Context(), catalogue.AgentFailureProjection) {
			t.Error("a closed catalogue stage was refused")
		}
		if SetTrustedRequestFailureReason(request.Context(), "catalogue-anything") {
			t.Error("an open catalogue stage was admitted")
		}
		writeFailure(writer, FailureSet{Dependency: catalogue.ErrUnavailable})
	})
	_, catalogueRecords, catalogueSpan := catalogueHarness.serve("/observed")
	catalogueAccess := recordsNamed(catalogueRecords, "brewmdm.http.request.completed")
	if len(catalogueAccess) != 1 {
		t.Fatalf("catalogue access records = %d", len(catalogueAccess))
	}
	for key, value := range map[string]string{
		"brewmdm.failure.class": "dependency", "brewmdm.failure.surface": "agent-catalogue",
		"brewmdm.failure.step": "service", "brewmdm.failure.reason": string(catalogue.AgentFailureProjection),
	} {
		if catalogueAccess[0][key] != value {
			t.Errorf("catalogue access log %s = %#v, want %q", key, catalogueAccess[0][key], value)
		}
		if catalogueSpan[attribute.Key(key)] != value {
			t.Errorf("catalogue server span %s = %q, want %q", key, catalogueSpan[attribute.Key(key)], value)
		}
	}
	if uncaused := recordsNamed(catalogueRecords, "brewmdm.http.failure.uncaused"); len(uncaused) != 0 {
		t.Errorf("a catalogue stage failure logged as uncaused: %v", uncaused)
	}
}
