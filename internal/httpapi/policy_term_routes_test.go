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
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/conformance"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/packagetaxonomy"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/policyterm"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type policyTermAgentAuthorityStub struct{}

func (policyTermAgentAuthorityStub) Authorize(context.Context, endpoint.SessionTokenDigest) (string, error) {
	return "", errors.New("unexpected")
}

type policyTermTaxonomyStub struct {
	calls int
}

func (stub *policyTermTaxonomyStub) ExpandPolicyTerms(_ context.Context, explicit packagetaxonomy.PolicyTerms, categories packagetaxonomy.CategoryPolicyTerms) (packagetaxonomy.PolicyTerms, error) {
	stub.calls++
	if len(explicit.Formulae.Allowed) != 0 || len(categories.Formulae.Allowed) != 1 || categories.Formulae.Allowed[0] != "security" {
		return packagetaxonomy.PolicyTerms{}, packagetaxonomy.ErrInvalidInput
	}
	explicit.Formulae.Allowed = []string{"homebrew/core/openssl"}
	return explicit, nil
}

type policyTermSuccessfulActivationStub struct {
	calls int
}

func (stub *policyTermSuccessfulActivationStub) Activate(_ context.Context, _ policy.ActivationRequest) (policy.ActivationReceipt, error) {
	stub.calls++
	return policy.ActivationReceipt{
		Status:                 policy.ActivationStatusActivated,
		PolicyID:               "33333333-3333-4333-8333-333333333333",
		Revision:               2,
		ActivatedAt:            time.Date(2026, time.August, 28, 0, 0, 0, 0, time.UTC),
		ActivatedByOwnerUserID: "22222222-2222-4222-8222-222222222222",
	}, nil
}

func TestPolicyTermActivationExpandsCategoriesBeforeTheSignedPolicyPath(t *testing.T) {
	t.Parallel()
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	taxonomy := &policyTermTaxonomyStub{}
	activation := &policyTermSuccessfulActivationStub{}
	router := chi.NewRouter()
	if err := MountPolicyTermRoutes(router, &PolicyTermRoutesConfig{
		Sessions:       ownerWaveTwoSessionsStub{session: session},
		AgentAuthority: policyTermAgentAuthorityStub{},
		Evidence:       policyTermEvidenceStub{},
		Activation:     activation,
		Conformance:    policyTermConformanceStub{list: func(context.Context, auth.Session) (conformance.Page, error) { return conformance.Page{}, nil }},
		Remediation:    ownerOperationServiceStub{},
		Taxonomy:       taxonomy,
		Ceilings:       versionCeilingsStub{}, CeilingAuthoring: versionCeilingsStub{},
		ExpectedOrigin: "https://control.example.test",
		ResponseBytes:  1 << 20,
	}); err != nil {
		t.Fatal(err)
	}
	body := `{"expectedRevision":1,"formulae":{"admission":"allowlist","allowed":[],"required":[],"prohibited":[]},"casks":{"admission":"open","allowed":[],"required":[],"prohibited":[]},"forbiddenLicences":[],"forbiddenPackages":[],"allowedTaps":[],"categories":{"formulae":{"allowed":["security"],"required":[],"prohibited":[]},"casks":{"allowed":[],"required":[],"prohibited":[]}}}`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/policy/terms/activate", strings.NewReader(body))
	addOwnerWaveTwoCredentials(request)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "https://control.example.test")
	request.Header.Set("Idempotency-Key", "taxonomy-activation-0001")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || taxonomy.calls != 1 || activation.calls != 1 {
		t.Fatalf("response=%d body=%s taxonomy=%d activation=%d", response.Code, response.Body.String(), taxonomy.calls, activation.calls)
	}
}

// A refused tap remote names its place in the list that was sent and says why,
// and never repeats the value.
func TestPolicyTermActivationNamesTheRefusedTapRemote(t *testing.T) {
	t.Parallel()
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	activation := &policyTermSuccessfulActivationStub{}
	router := chi.NewRouter()
	if err := MountPolicyTermRoutes(router, &PolicyTermRoutesConfig{
		Sessions: ownerWaveTwoSessionsStub{session: session}, AgentAuthority: policyTermAgentAuthorityStub{}, Evidence: policyTermEvidenceStub{},
		Activation: activation, Conformance: policyTermConformanceStub{}, Remediation: ownerOperationServiceStub{},
		Ceilings: versionCeilingsStub{}, CeilingAuthoring: versionCeilingsStub{},
		ExpectedOrigin: "https://control.example.test", ResponseBytes: 1 << 20,
	}); err != nil {
		t.Fatal(err)
	}
	const good = `{"identity":"acme/one","remote":"https://git.example.com/acme/one"}`
	many := make([]string, 0, protocol.TapTrustV1MaximumTaps+1)
	for index := range protocol.TapTrustV1MaximumTaps + 1 {
		many = append(many, fmt.Sprintf(`{"identity":"acme/tap-%d","remote":"https://git.example.com/acme/tap"}`, index))
	}
	for name, tc := range map[string]struct{ terms, parameter, cause string }{
		"accepted":         {good, "", ""},
		"not public HTTPS": {good + `,{"identity":"acme/two","remote":"http://secret.example.com/two"}`, "tapTrustTerms.1.remote", "public HTTPS"},
		"too long":         {good + `,{"identity":"acme/two","remote":"https://git.example.com/` + strings.Repeat("a", 20_000) + `"}`, "tapTrustTerms.1.remote", "too long"},
		"official tap":     {`{"identity":"homebrew/core","remote":"https://git.example.com/core"}`, "tapTrustTerms.0.identity", "official"},
		"not allowed":      {`{"identity":"acme/other","remote":"https://git.example.com/other"}`, "tapTrustTerms.0.identity", "not an allowed tap"},
		"other spelling":   {`{"identity":"Acme/One","remote":"https://git.example.com/one"}`, "tapTrustTerms.0.identity", "lower-case name"},
		"repeated":         {good + "," + good, "tapTrustTerms.1.identity", "once"},
		"too many":         {strings.Join(many, ","), "tapTrustTerms", "Too many"},
	} {
		t.Run(name, func(t *testing.T) {
			before := activation.calls
			const section = `{"admission":"open","allowed":[],"required":[],"prohibited":[]}`
			request := httptest.NewRequest(http.MethodPost, "/api/v1/policy/terms/activate", strings.NewReader(`{"expectedRevision":1,"formulae":`+section+`,"casks":`+section+
				`,"forbiddenLicences":[],"forbiddenPackages":[],"allowedTaps":["acme/one","acme/two","homebrew/core"],"tapTrustTerms":[`+tc.terms+`]}`))
			addOwnerWaveTwoCredentials(request)
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", "https://control.example.test")
			request.Header.Set("Idempotency-Key", "tap-remote-refusal-0001")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if tc.parameter == "" {
				if response.Code != http.StatusOK || activation.calls != before+1 {
					t.Fatalf("HTTP %d %s", response.Code, response.Body)
				}
				return
			}
			var refusal struct{ Error, Cause, Parameter string }
			if err := json.Unmarshal(response.Body.Bytes(), &refusal); err != nil {
				t.Fatal(err)
			}
			if response.Code != http.StatusBadRequest || activation.calls != before || refusal.Error != "invalid-request" ||
				refusal.Parameter != tc.parameter || !strings.Contains(refusal.Cause, tc.cause) || strings.Contains(refusal.Cause, "example.com") {
				t.Fatalf("HTTP %d %+v, want parameter %q and a cause with %q", response.Code, refusal, tc.parameter, tc.cause)
			}
		})
	}
}

type policyTermEvidenceStub struct{}

func (policyTermEvidenceStub) Report(context.Context, string, []byte) (policyterm.EvidenceReceipt, error) {
	return policyterm.EvidenceReceipt{}, errors.New("unexpected")
}

type policyTermActivationStub struct{}

func (policyTermActivationStub) Activate(context.Context, policy.ActivationRequest) (policy.ActivationReceipt, error) {
	return policy.ActivationReceipt{}, errors.New("unexpected")
}

type policyTermConformanceStub struct {
	list func(context.Context, auth.Session) (conformance.Page, error)
}

func (stub policyTermConformanceStub) List(ctx context.Context, session auth.Session) (conformance.Page, error) {
	if stub.list == nil {
		return conformance.Page{}, errors.New("unexpected")
	}
	return stub.list(ctx, session)
}

func TestConformanceRemediationCreatesOnlyAnExplicitOrdinaryUninstall(t *testing.T) {
	t.Parallel()
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	var calls int
	type expectedOperation struct{ kind, identity string }
	expected := []expectedOperation{{kind: "formula", identity: "homebrew/core/example"}, {kind: "cask", identity: "homebrew/cask/example"}}
	operations := ownerOperationServiceStub{
		create: func(_ context.Context, got auth.Session, input OwnerOperationCreate) (OwnerOperationDetail, error) {
			matched := false
			for _, want := range expected {
				if input.Target.Kind == want.kind && input.Target.Identity == want.identity && len(input.TargetEndpointIDs) == 1 && input.TargetEndpointIDs[0] == "33333333-3333-4333-8333-333333333333" {
					matched = true
					break
				}
			}
			if !matched {
				return OwnerOperationDetail{}, ErrOwnerOperationConflict
			}
			want := expected[calls]
			calls++
			if got != session || input.Command != "homebrew-uninstall" || input.Target.Kind != want.kind || input.Target.Identity != want.identity || len(input.TargetEndpointIDs) != 1 || input.TargetEndpointIDs[0] != "33333333-3333-4333-8333-333333333333" || len(input.IdempotencyDigest) != 32 || len(input.RequestFingerprint) != 32 {
				t.Fatalf("ordinary uninstall input = %#v session=%#v", input, got)
			}
			return ownerOperationDetailFixture(), nil
		},
		list: func(context.Context, auth.Session, OwnerOperationListFilter) (OwnerOperationList, error) {
			return OwnerOperationList{}, errors.New("unexpected")
		},
		read: func(context.Context, auth.Session, string, OwnerOperationTargetListFilter) (OwnerOperationDetail, error) {
			return OwnerOperationDetail{}, errors.New("unexpected")
		},
		cancel: func(context.Context, auth.Session, OwnerOperationCancel) (OwnerOperationDetail, error) {
			return OwnerOperationDetail{}, errors.New("unexpected")
		},
	}
	router := chi.NewRouter()
	if err := MountPolicyTermRoutes(router, &PolicyTermRoutesConfig{
		Sessions: ownerWaveTwoSessionsStub{session: session}, AgentAuthority: policyTermAgentAuthorityStub{}, Evidence: policyTermEvidenceStub{}, Activation: policyTermActivationStub{}, Conformance: policyTermConformanceStub{list: func(context.Context, auth.Session) (conformance.Page, error) {
			return conformance.Page{Items: []conformance.InstalledFinding{
				{DeviceID: "33333333-3333-4333-8333-333333333333", Kind: "formula", Identity: "homebrew/core/example", Finding: "forbidden-package", Outcome: conformance.LicenceForbidden},
				{DeviceID: "33333333-3333-4333-8333-333333333333", Kind: "cask", Identity: "homebrew/cask/example", Finding: "forbidden-package", Outcome: conformance.LicenceForbidden},
			}, AssessedDeviceIDs: []string{"33333333-3333-4333-8333-333333333333"}}, nil
		}}, Remediation: operations, Ceilings: versionCeilingsStub{}, CeilingAuthoring: versionCeilingsStub{},
		ExpectedOrigin: "https://control.example.test", ResponseBytes: 1 << 20,
	}); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatal("mounting routes created an automatic operation")
	}
	for _, value := range []struct{ body, key string }{
		{`{"kind":"formula","identity":"homebrew/core/example","endpointIds":["33333333-3333-4333-8333-333333333333"]}`, "formula-remediation"},
		{`{"kind":"cask","identity":"homebrew/cask/example","endpointIds":["33333333-3333-4333-8333-333333333333"]}`, "cask-remediation"},
	} {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/conformance/remediate", strings.NewReader(value.body))
		addOwnerWaveTwoCredentials(request)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", "https://control.example.test")
		request.Header.Set("Idempotency-Key", value.key)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusCreated {
			t.Fatalf("response=%d body=%s", response.Code, response.Body.String())
		}
	}
	if calls != 2 {
		t.Fatalf("operations created=%d, want one per POST", calls)
	}

	read := httptest.NewRequest(http.MethodGet, "/api/v1/conformance", nil)
	addOwnerWaveTwoCredentials(read)
	read.Header.Set("Sec-Fetch-Site", "same-origin")
	read.Header.Set("Sec-Fetch-Mode", "cors")
	read.Header.Set("Origin", "https://control.example.test")
	readResponse := httptest.NewRecorder()
	router.ServeHTTP(readResponse, read)
	if readResponse.Code != http.StatusOK || calls != 2 {
		t.Fatalf("GET response=%d body=%s calls=%d", readResponse.Code, readResponse.Body.String(), calls)
	}
	if !strings.Contains(readResponse.Body.String(), `"assessedDeviceIds":["33333333-3333-4333-8333-333333333333"]`) {
		t.Fatalf("GET body does not name the assessed endpoints: %s", readResponse.Body.String())
	}

	notForbidden := httptest.NewRequest(http.MethodPost, "/api/v1/conformance/remediate", strings.NewReader(`{"kind":"formula","identity":"homebrew/core/not-forbidden","endpointIds":["33333333-3333-4333-8333-333333333333"]}`))
	addOwnerWaveTwoCredentials(notForbidden)
	notForbidden.Header.Set("Content-Type", "application/json")
	notForbidden.Header.Set("Origin", "https://control.example.test")
	notForbidden.Header.Set("Idempotency-Key", "not-forbidden-package")
	notForbiddenResponse := httptest.NewRecorder()
	router.ServeHTTP(notForbiddenResponse, notForbidden)
	if notForbiddenResponse.Code != http.StatusConflict || calls != 2 {
		t.Fatalf("non-forbidden response=%d body=%s calls=%d", notForbiddenResponse.Code, notForbiddenResponse.Body.String(), calls)
	}

	for _, value := range []struct {
		name, body string
	}{
		{"right package wrong endpoint", `{"kind":"formula","identity":"homebrew/core/example","endpointIds":["44444444-4444-4444-8444-444444444444"]}`},
		{"right identity wrong kind", `{"kind":"cask","identity":"homebrew/core/example","endpointIds":["33333333-3333-4333-8333-333333333333"]}`},
		{"right endpoint wrong identity", `{"kind":"formula","identity":"homebrew/core/other","endpointIds":["33333333-3333-4333-8333-333333333333"]}`},
	} {
		t.Run(value.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/api/v1/conformance/remediate", strings.NewReader(value.body))
			addOwnerWaveTwoCredentials(request)
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", "https://control.example.test")
			request.Header.Set("Idempotency-Key", "mismatch-"+strings.ReplaceAll(value.name, " ", "-"))
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusConflict || calls != 2 {
				t.Fatalf("response=%d body=%s calls=%d", response.Code, response.Body.String(), calls)
			}
		})
	}
}
