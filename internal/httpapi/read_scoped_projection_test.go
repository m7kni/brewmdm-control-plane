package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
)

func scopedTestSession() auth.Session {
	return auth.Session{UserID: uuid.NewString(), ReadGrant: &auth.ReadGrant{TokenID: uuid.New(), UseID: uuid.New(), Scope: "fleet:read", Capability: "fleet.read"}}
}

func TestScopedFleetProjectionOmitsWithheldFields(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, time.November, 1, 0, 0, 0, 0, time.UTC)
	name, placement, ring, serial, owner := "withheld-name", "withheld-placement", "canary", "withheld-serial", "withheld-owner"
	device := ownerread.Device{
		ID: uuid.NewString(), Name: name, Placement: &placement, Platform: "macos", AuthorityStatus: "active", LastSeenAt: at, CreatedAt: at,
		ApprovingOwnerUserID: &owner, EndpointUpdateVariant: "withheld-variant", UpdateRing: &ring,
		SourceVersions: &ownerread.SourceVersions{AgentVersion: "withheld-agent"},
		Facts:          &ownerread.DeviceFactsSummary{ObservationID: "withheld-observation", CollectedAt: at, AcceptedAt: at, Status: "current", OSVersion: "26", OSBuild: "25A", Architecture: "arm64", SerialNumber: &serial},
		DDMFacts:       &statusfacts.EnrolmentFacts{}, MDMEnrolment: &ownerread.MDMEnrolmentSummary{Status: "enrolled"},
		LivenessEvaluation: &ownerread.LivenessEvaluation{PolicyRevision: 3, EvaluatedAt: at, StaleCutoff: at},
	}
	stub := ownerWaveTwoServiceStub{
		deviceList: func(context.Context, auth.Session, ownerread.ListQuery) (ownerread.DevicePage, error) {
			next := "cursor-value"
			return ownerread.DevicePage{Items: []ownerread.Device{device}, NextCursor: &next}, nil
		},
		device: func(context.Context, auth.Session, string) (ownerread.Device, error) { return device, nil },
	}
	routes := ownerWaveTwoRoutes{config: OwnerWaveTwoRoutesConfig{Reads: stub, CursorUTF8Bytes: 1024, ResponseBytes: 1 << 20}}
	list := httptest.NewRecorder()
	routes.devicesScoped(list, httptest.NewRequest(http.MethodGet, "/api/v1/devices", nil), scopedTestSession())
	detail := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/devices/"+device.ID, nil)
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("deviceId", device.ID)
	routes.deviceScoped(detail, request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext)), scopedTestSession())
	for what, body := range map[string]string{"list": list.Body.String(), "detail": detail.Body.String()} {
		for _, withheld := range []string{"withheld-", "ddmFacts", "sourceVersions", "updateRing", "serialNumber", "observationId", "endpointUpdateVariant", "\"name\"", "placement"} {
			if strings.Contains(body, withheld) {
				t.Fatalf("scoped %s leaked %q: %s", what, withheld, body)
			}
		}
	}
	if list.Code != 200 || detail.Code != 200 {
		t.Fatalf("status list=%d detail=%d", list.Code, detail.Code)
	}
	var page struct {
		NextCursor string `json:"nextCursor"`
	}
	if err := json.Unmarshal(list.Body.Bytes(), &page); err != nil || page.NextCursor != "scoped1.cursor-value" {
		t.Fatalf("scoped cursor = %q (%v)", page.NextCursor, err)
	}
	assertKeys(t, "detail", detail.Body.Bytes(), "id", "platform", "authorityStatus", "liveness", "lastSeenAt", "createdAt", "revokedAt", "retiredAt", "mdmEnrolment", "livenessEvaluation", "runtimeSurfaceStatus", "facts", "scriptReadiness")
	var parsed struct {
		Facts json.RawMessage `json:"facts"`
	}
	if err := json.Unmarshal(detail.Body.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	assertKeys(t, "facts", parsed.Facts, "collectedAt", "acceptedAt", "status", "osVersion", "osBuild", "modelIdentifier", "marketingName", "architecture")
}

type explainerStub struct {
	result policy.EffectivePolicyExplanation
}

func (stub explainerStub) ExplainForOwner(context.Context, auth.Session, string) (policy.EffectivePolicyExplanation, error) {
	return stub.result, nil
}

func TestScopedPolicyProjectionKeepsOnlyAdmissionLeaves(t *testing.T) {
	t.Parallel()
	source := policy.EffectivePolicyExplanationSource{
		PolicyRevision: 7, Selector: "fleet",
		Group:     &policy.EffectivePolicyExplanationGroup{ID: uuid.NewString(), Name: "withheld-group"},
		Brewfiles: []policy.EffectivePolicyExplanationBrewfile{{ID: uuid.NewString(), Name: "withheld-brewfile"}},
	}
	entry := func(path, value string) policy.EffectivePolicyExplanationEntry {
		return policy.EffectivePolicyExplanationEntry{Path: path, Value: json.RawMessage(value), Source: source}
	}
	deviceID := uuid.NewString()
	effective := uint64(9)
	explainer := explainerStub{result: policy.EffectivePolicyExplanation{
		DeviceID: deviceID, BaselineRevision: 7, EffectiveRevision: &effective, Source: source,
		Entries: []policy.EffectivePolicyExplanationEntry{
			entry("formulae.admission", `"allowlist"`), entry("formulae.allowed[0]", `"homebrew/core/curl"`), entry("formulae.required[1]", `"homebrew/core/git"`),
			entry("casks.prohibited[0]", `"homebrew/cask/firefox"`), entry("casks.admission", `"open"`),
			entry("administratorContact.email", `"withheld@example.invalid"`), entry("forbiddenLicences[0]", `"withheld-licence"`),
			entry("allowedTaps[0]", `"withheld/tap"`), entry("upgradeSafety.mode", `"withheld"`), entry("formulae.allowedExtra", `"x"`), entry("formulae.allowed[0].name", `"x"`),
		},
	}}
	routes := effectivePolicyExplainerRoutes{config: EffectivePolicyExplainerRoutesConfig{Explainer: explainer, ResponseBytes: 1 << 20}}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/devices/"+deviceID+"/effective-policy", nil)
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("deviceId", deviceID)
	response := httptest.NewRecorder()
	routes.explainScoped(response, request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext)), scopedTestSession())
	body := response.Body.String()
	if response.Code != 200 {
		t.Fatalf("status %d %s", response.Code, body)
	}
	for _, withheld := range []string{"withheld", "group", "brewfile", "administratorContact", "forbidden", "allowedTaps", "upgradeSafety", "allowedExtra"} {
		if strings.Contains(body, withheld) {
			t.Fatalf("scoped policy leaked %q: %s", withheld, body)
		}
	}
	assertKeys(t, "explanation", response.Body.Bytes(), "deviceId", "baselineRevision", "effectiveRevision", "lastAcknowledgedAt", "source", "entries")
	var decoded struct {
		Source  json.RawMessage   `json:"source"`
		Entries []json.RawMessage `json:"entries"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	assertKeys(t, "source", decoded.Source, "policyRevision", "selector")
	if len(decoded.Entries) != 5 {
		t.Fatalf("kept %d entries, want the 5 admission leaves: %s", len(decoded.Entries), body)
	}
	assertKeys(t, "entry", decoded.Entries[0], "path", "value", "source")
}
