package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/conformance"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/versionceiling"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	"github.com/m7kni/brewmdm-protocol/go/packageversion"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// versionCeilingsStub authors through the real validator over an open policy.
type versionCeilingsStub struct {
	page    versionceiling.Page
	listErr error
	seen    *[]protocol.VersionCeilingV1
}

func (stub versionCeilingsStub) List(context.Context, auth.Session) (versionceiling.Page, error) {
	return stub.page, stub.listErr
}

func (stub versionCeilingsStub) VersionCeilingAuthoring(_ context.Context, actor auth.Session, expected uint64, values []protocol.VersionCeilingV1) (policy.AuthoringInput, error) {
	if actor.UserID != "22222222-2222-4222-8222-222222222222" {
		return policy.AuthoringInput{}, policy.ErrActivationForbidden
	}
	if expected == 9 {
		return policy.AuthoringInput{}, policy.ErrActivationConflict
	}
	if stub.seen != nil {
		*stub.seen = values
	}
	open := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}
	input, err := policy.NewAuthoringInput(open, open)
	if err != nil {
		return policy.AuthoringInput{}, err
	}
	return input.WithVersionCeilings(values)
}

func versionCeilingRouter(t *testing.T, stub versionCeilingsStub, activation OwnerPolicyActivation) chi.Router {
	t.Helper()
	router := chi.NewRouter()
	if err := MountPolicyTermRoutes(router, &PolicyTermRoutesConfig{
		Sessions:       ownerWaveTwoSessionsStub{session: auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}},
		AgentAuthority: policyTermAgentAuthorityStub{}, Evidence: policyTermEvidenceStub{}, Activation: activation,
		Conformance: policyTermConformanceStub{list: func(context.Context, auth.Session) (conformance.Page, error) { return conformance.Page{}, nil }},
		Remediation: ownerOperationServiceStub{}, Ceilings: stub, CeilingAuthoring: stub,
		ExpectedOrigin: "https://control.example.test", ResponseBytes: 1 << 20,
	}); err != nil {
		t.Fatal(err)
	}
	return router
}

func TestVersionCeilingActivationReplacesTheWholeSet(t *testing.T) {
	t.Parallel()
	valid := `{"expectedRevision":1,"versionCeilings":[{"package":{"kind":"formula","identity":"homebrew/core/git"},"maximumVersion":"2.40"}]}`
	for _, test := range []struct {
		name, body string
		status     int
		calls      int
	}{
		{"set", valid, http.StatusOK, 1},
		{"removal is an explicit empty set", `{"expectedRevision":1,"versionCeilings":[]}`, http.StatusOK, 1},
		{"absent set is not a removal", `{"expectedRevision":1}`, http.StatusBadRequest, 0},
		{"null set is not a removal", `{"expectedRevision":1,"versionCeilings":null}`, http.StatusBadRequest, 0},
		{"absent revision", `{"versionCeilings":[]}`, http.StatusBadRequest, 0},
		{"unknown member", `{"expectedRevision":1,"versionCeilings":[],"casks":{}}`, http.StatusBadRequest, 0},
		{"incomparable version", strings.Replace(valid, "2.40", "2.40-rc1", 1), http.StatusBadRequest, 0},
		{"stale revision", strings.Replace(valid, `"expectedRevision":1`, `"expectedRevision":9`, 1), http.StatusConflict, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			activation := &policyTermSuccessfulActivationStub{}
			var seen []protocol.VersionCeilingV1
			request := httptest.NewRequest(http.MethodPost, "/api/v1/policy/version-ceilings/activate", strings.NewReader(test.body))
			addOwnerWaveTwoCredentials(request)
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", "https://control.example.test")
			request.Header.Set("Idempotency-Key", "version-ceilings-0001")
			response := httptest.NewRecorder()
			versionCeilingRouter(t, versionCeilingsStub{seen: &seen}, activation).ServeHTTP(response, request)
			if response.Code != test.status || activation.calls != test.calls {
				t.Fatalf("status=%d calls=%d body=%s", response.Code, activation.calls, response.Body.String())
			}
			if test.name == "set" && (len(seen) != 1 || seen[0].MaximumVersion != "2.40" || seen[0].Package.Identity != "homebrew/core/git") {
				t.Fatalf("authored ceilings = %+v", seen)
			}
		})
	}
}

// Every set the protocol can sign fits the request, and nothing much larger.
func TestVersionCeilingActivationAdmitsTheLargestSignableSet(t *testing.T) {
	t.Parallel()
	version := strings.Repeat("9", int(packageversion.ComparisonTextUtf8BytesV1))
	values := []protocol.VersionCeilingV1{}
	for i := uint64(0); i < packageversion.VersionCeilingsEntriesV1; i++ {
		identity := strings.Repeat("a", 39) + "/" + strings.Repeat("b", 60) + "/" + fmt.Sprintf("p%0127d", i)
		if uint64(len(identity)) != protocol.OperationCommandPackageIdentityUtf8Bytes {
			t.Fatalf("identity has %d bytes, want the protocol maximum", len(identity))
		}
		values = append(values, ceilingValue(identity, version))
	}
	revision := uint64(1)
	body, err := json.Marshal(versionCeilingsActivationBody{ExpectedRevision: &revision, VersionCeilings: values})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		body   string
		status int
		calls  int
	}{
		{"largest set", string(body), http.StatusOK, 1},
		{"beyond the bound", string(body) + strings.Repeat(" ", int(browserauth.BrowserAuthOuterIngressBytes)), http.StatusBadRequest, 0},
	} {
		activation := &policyTermSuccessfulActivationStub{}
		request := httptest.NewRequest(http.MethodPost, "/api/v1/policy/version-ceilings/activate", strings.NewReader(test.body))
		addOwnerWaveTwoCredentials(request)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", "https://control.example.test")
		request.Header.Set("Idempotency-Key", "version-ceilings-0001")
		response := httptest.NewRecorder()
		versionCeilingRouter(t, versionCeilingsStub{}, activation).ServeHTTP(response, request)
		if response.Code != test.status || activation.calls != test.calls {
			t.Errorf("%s: status=%d calls=%d body=%s", test.name, response.Code, activation.calls, response.Body.String())
		}
	}
}

func ceilingValue(identity, maximum string) protocol.VersionCeilingV1 {
	return protocol.VersionCeilingV1{Package: protocol.EffectivePolicyBundleV2PackageReference{Kind: protocol.EffectivePolicyBundleV2PackageReferenceKindFormula, Identity: identity}, MaximumVersion: maximum}
}

func TestVersionCeilingReadReportsItsOwnFailures(t *testing.T) {
	t.Parallel()
	version := "2.43"
	page := versionceiling.Page{Revision: 3, Ceilings: []versionceiling.Ceiling{}, Items: []versionceiling.HeldItem{{Package: versionceiling.Package{Kind: "formula", Identity: "homebrew/core/git"}, MaximumVersion: "2.40", Scope: versionceiling.Scope{Kind: "fleet", PolicyRevision: 3}, Installed: []versionceiling.InstalledVersion{}, NewestAvailable: versionceiling.Newest{State: "observed", Version: &version, RevisionOmitted: true}}}}
	for _, test := range []struct {
		err    error
		status int
	}{{nil, http.StatusOK}, {versionceiling.ErrForbidden, http.StatusForbidden}, {versionceiling.ErrUnavailable, http.StatusServiceUnavailable}} {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/policy/version-ceilings", nil)
		addOwnerWaveTwoCredentials(request)
		response := httptest.NewRecorder()
		versionCeilingRouter(t, versionCeilingsStub{page: page, listErr: test.err}, policyTermActivationStub{}).ServeHTTP(response, request)
		if response.Code != test.status {
			t.Fatalf("error %v: status=%d body=%s", test.err, response.Code, response.Body.String())
		}
		if test.err == nil && !strings.Contains(response.Body.String(), `"newestAvailable":{"state":"observed","version":"2.43","revisionOmitted":true,"hasIncomparableReports":false}`) {
			t.Fatalf("body = %s", response.Body.String())
		}
	}
}

func TestVersionCeilingOpenAPINewestAvailable(t *testing.T) {
	t.Parallel()
	document := newOpenAPITestDocument()
	addPolicyTermOpenAPI(document, &PolicyTermRoutesConfig{})
	const path = "/api/v1/policy/version-ceilings"
	const page = `{"revision":3,"ceilings":[],"items":[{
		"package":{"kind":"formula","identity":"homebrew/core/git"},"maximumVersion":"2.40",
		"scope":{"kind":"fleet","id":null,"name":null,"policyRevision":3},
		"devices":{"covered":1,"advertisedSupport":1,"installed":0,"heldBack":0,"unproven":0,"aboveCeiling":0,"installAboveCeiling":0,"installUnproven":0},
		"installed":[],"newestAvailable":%s}],"truncated":false}`
	for _, test := range []struct {
		name, newest string
		valid        bool
	}{
		{"observed", `{"state":"observed","version":"2.43","revisionOmitted":false,"hasIncomparableReports":false}`, true},
		{"observed with mixed reports", `{"state":"observed","version":"2.43","revisionOmitted":false,"hasIncomparableReports":true}`, true},
		{"observed with revision omitted", `{"state":"observed","version":"2.43","revisionOmitted":true,"hasIncomparableReports":false}`, true},
		{"observed with both qualifiers", `{"state":"observed","version":"2.43","revisionOmitted":true,"hasIncomparableReports":true}`, true},
		{"unavailable", `{"state":"unavailable","version":null,"revisionOmitted":false,"hasIncomparableReports":false}`, true},
		{"incomparable", `{"state":"incomparable","version":null,"revisionOmitted":false,"hasIncomparableReports":true}`, true},
		{"observed without version", `{"state":"observed","version":null,"revisionOmitted":false,"hasIncomparableReports":false}`, false},
		{"unavailable with version", `{"state":"unavailable","version":"2.43","revisionOmitted":false,"hasIncomparableReports":false}`, false},
		{"unavailable with revision omitted", `{"state":"unavailable","version":null,"revisionOmitted":true,"hasIncomparableReports":false}`, false},
		{"unavailable with incomparable reports", `{"state":"unavailable","version":null,"revisionOmitted":false,"hasIncomparableReports":true}`, false},
		{"incomparable with version", `{"state":"incomparable","version":"2.43","revisionOmitted":false,"hasIncomparableReports":true}`, false},
		{"incomparable with revision omitted", `{"state":"incomparable","version":null,"revisionOmitted":true,"hasIncomparableReports":true}`, false},
		{"incomparable without incomparable reports", `{"state":"incomparable","version":null,"revisionOmitted":false,"hasIncomparableReports":false}`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := validateLayerResponse(t, document, path, "get", "200", []byte(fmt.Sprintf(page, test.newest)))
			if test.valid && err != nil {
				t.Fatalf("published response schema rejected %s: %v", test.newest, err)
			}
			if !test.valid && err == nil {
				t.Fatalf("published response schema accepted inconsistent evidence: %s", test.newest)
			}
		})
	}
}

func TestVersionCeilingRefusalTellsTheOperatorWhy(t *testing.T) {
	t.Parallel()
	err := classifyOwnerOperationCommandError(command.ErrVersionCeiling)
	if !errors.Is(err, ErrOwnerOperationVersionCeiling) {
		t.Fatalf("classified error = %v", err)
	}
	response := httptest.NewRecorder()
	writeOwnerOperationFailure(response, err)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), `"error":"version-ceiling"`) || !strings.Contains(response.Body.String(), "version ceiling") {
		t.Fatalf("response = %d %s", response.Code, response.Body.String())
	}
}
