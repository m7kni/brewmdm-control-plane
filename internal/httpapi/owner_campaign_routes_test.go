package httpapi

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	operationcampaign "github.com/m7kni/brewmdm-control-plane/internal/campaign"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type ownerCampaignServiceStub struct {
	create        func(context.Context, auth.Session, OwnerCampaignCreate) (OwnerCampaignDetail, error)
	read          func(context.Context, auth.Session, string) (OwnerCampaignDetail, error)
	promote       func(context.Context, auth.Session, OwnerCampaignMutation) (OwnerCampaignDetail, error)
	cancel        func(context.Context, auth.Session, OwnerCampaignMutation) (OwnerCampaignDetail, error)
	stopRemaining func(context.Context, auth.Session, OwnerCampaignMutation) (OwnerCampaignDetail, error)
}

func (stub ownerCampaignServiceStub) List(context.Context, auth.Session, string, uint64) (OwnerCampaignList, error) {
	return OwnerCampaignList{Items: []OwnerCampaignSummary{}}, nil
}
func (stub ownerCampaignServiceStub) Create(ctx context.Context, session auth.Session, input OwnerCampaignCreate) (OwnerCampaignDetail, error) {
	return stub.create(ctx, session, input)
}
func (stub ownerCampaignServiceStub) Read(ctx context.Context, session auth.Session, campaignID string) (OwnerCampaignDetail, error) {
	return stub.read(ctx, session, campaignID)
}
func (stub ownerCampaignServiceStub) Promote(ctx context.Context, session auth.Session, input OwnerCampaignMutation) (OwnerCampaignDetail, error) {
	return stub.promote(ctx, session, input)
}
func (stub ownerCampaignServiceStub) Cancel(ctx context.Context, session auth.Session, input OwnerCampaignMutation) (OwnerCampaignDetail, error) {
	return stub.cancel(ctx, session, input)
}
func (stub ownerCampaignServiceStub) StopRemaining(ctx context.Context, session auth.Session, input OwnerCampaignMutation) (OwnerCampaignDetail, error) {
	return stub.stopRemaining(ctx, session, input)
}

func TestOwnerCampaignRoutesStrictlyProjectTheLifecycle(t *testing.T) {
	t.Parallel()
	sessionToken := bytes.Repeat([]byte{0x41}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrfToken := bytes.Repeat([]byte{0x42}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	detail := ownerCampaignDetailFixture()
	stoppingDetail := detail
	stoppingDetail.State = "stopping"
	createCalls, readCalls, promoteCalls, cancelCalls, stopRemainingCalls := 0, 0, 0, 0, 0
	service := ownerCampaignServiceStub{
		create: func(_ context.Context, got auth.Session, input OwnerCampaignCreate) (OwnerCampaignDetail, error) {
			createCalls++
			if got != session || input.Command != "homebrew-install" || input.Target.Kind != "formula" || input.Target.Identity != "homebrew/core/sl" ||
				len(input.TargetEndpointIDs) != 1 || len(input.CumulativeStageBasisPoints) != 2 || input.CumulativeStageBasisPoints[0] != protocol.OperationCampaignV1AutomaticHaltFailureRatioBasisPoints ||
				input.CumulativeStageBasisPoints[1] != protocol.OperationCampaignV1StagedRatioBasisPointsDenominator || uint64(len(input.IdempotencyDigest)) != protocol.OperationCommandDigestBytes || uint64(len(input.RequestFingerprint)) != protocol.OperationCommandDigestBytes {
				t.Fatalf("create input = %#v session=%#v", input, got)
			}
			return detail, nil
		},
		read: func(_ context.Context, got auth.Session, campaignID string) (OwnerCampaignDetail, error) {
			readCalls++
			if got != session || campaignID != detail.CampaignID {
				t.Fatalf("read = %q session=%#v", campaignID, got)
			}
			return detail, nil
		},
		promote: func(_ context.Context, got auth.Session, input OwnerCampaignMutation) (OwnerCampaignDetail, error) {
			promoteCalls++
			if got != session || input.CampaignID != detail.CampaignID || uint64(len(input.IdempotencyDigest)) != protocol.OperationCommandDigestBytes || uint64(len(input.RequestFingerprint)) != protocol.OperationCommandDigestBytes {
				t.Fatalf("promote = %#v session=%#v", input, got)
			}
			return detail, nil
		},
		cancel: func(_ context.Context, got auth.Session, input OwnerCampaignMutation) (OwnerCampaignDetail, error) {
			cancelCalls++
			if got != session || input.CampaignID != detail.CampaignID || uint64(len(input.IdempotencyDigest)) != protocol.OperationCommandDigestBytes || uint64(len(input.RequestFingerprint)) != protocol.OperationCommandDigestBytes {
				t.Fatalf("cancel = %#v session=%#v", input, got)
			}
			return detail, nil
		},
		stopRemaining: func(_ context.Context, got auth.Session, input OwnerCampaignMutation) (OwnerCampaignDetail, error) {
			stopRemainingCalls++
			if got != session || input.CampaignID != detail.CampaignID || uint64(len(input.IdempotencyDigest)) != protocol.OperationCommandDigestBytes || uint64(len(input.RequestFingerprint)) != protocol.OperationCommandDigestBytes {
				t.Fatalf("stop-remaining = %#v session=%#v", input, got)
			}
			return stoppingDetail, nil
		},
	}
	router := ownerCampaignTestRouter(t, OwnerCampaignRoutesConfig{
		Sessions: ownerOperationSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) { return session, nil }),
		Service:  service, ExpectedOrigin: ownerOperationTestOrigin,
		IngressBytes: 4096, PackageIdentityUTF8Bytes: 255,
		MaximumTargets: operationcampaign.MaximumTargets(), MaximumStages: protocol.OperationCampaignV1MaximumStages,
		ResponseBytes: 1 << 20,
	})
	createBody := fmt.Sprintf(`{"schemaVersion":%d,"operation":{"kind":"homebrew-install","target":{"kind":"formula","identity":"homebrew/core/sl"}},"targetEndpointIds":["33333333-3333-4333-8333-333333333333"],"cumulativeStageBasisPoints":[%d,%d]}`,
		protocol.OperationCampaignV1FormatVersion,
		protocol.OperationCampaignV1AutomaticHaltFailureRatioBasisPoints,
		protocol.OperationCampaignV1StagedRatioBasisPointsDenominator,
	)
	create := ownerOperationRequest(http.MethodPost, "/api/v1/operation-campaigns", createBody, sessionToken, csrfToken)
	create.Header.Set("Idempotency-Key", "campaign-create-key")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, create)
	if response.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", response.Code, response.Body.String())
	}
	read := ownerOperationRequest(http.MethodGet, "/api/v1/operation-campaigns/"+detail.CampaignID, "", sessionToken, csrfToken)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, read)
	if response.Code != http.StatusOK {
		t.Fatalf("read = %d %s", response.Code, response.Body.String())
	}
	for _, action := range []string{"promote", "cancel", "stop-remaining"} {
		request := ownerOperationRequest(http.MethodPost, "/api/v1/operation-campaigns/"+detail.CampaignID+"/"+action, `{}`, sessionToken, csrfToken)
		request.Header.Set("Idempotency-Key", "campaign-"+action+"-key")
		response = httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("%s = %d %s", action, response.Code, response.Body.String())
		}
	}
	if createCalls != 1 || readCalls != 1 || promoteCalls != 1 || cancelCalls != 1 || stopRemainingCalls != 1 {
		t.Fatalf("calls create=%d read=%d promote=%d cancel=%d stopRemaining=%d", createCalls, readCalls, promoteCalls, cancelCalls, stopRemainingCalls)
	}
}

func TestOwnerCampaignRoutesCarryCaskUpgradePolicyAndRefuseInvalidChoices(t *testing.T) {
	t.Parallel()
	sessionToken := bytes.Repeat([]byte{0x41}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrfToken := bytes.Repeat([]byte{0x42}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	var seen []OwnerCampaignCreate
	service := ownerCampaignServiceStub{
		create: func(_ context.Context, _ auth.Session, input OwnerCampaignCreate) (OwnerCampaignDetail, error) {
			seen = append(seen, input)
			detail := ownerCampaignDetailFixture()
			detail.Operation = OwnerOperationCommand{Kind: input.Command, Target: input.Target, CaskUpgradePolicy: input.CaskUpgradePolicy}
			return detail, nil
		},
	}
	router := ownerCampaignTestRouter(t, OwnerCampaignRoutesConfig{
		Sessions: ownerOperationSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) { return session, nil }),
		Service:  service, ExpectedOrigin: ownerOperationTestOrigin,
		IngressBytes: 4096, PackageIdentityUTF8Bytes: 255,
		MaximumTargets: operationcampaign.MaximumTargets(), MaximumStages: protocol.OperationCampaignV1MaximumStages,
		ResponseBytes: 1 << 20,
	})
	endpointID := "33333333-3333-4333-8333-333333333333"
	cases := []struct {
		name string
		body string
		want int
	}{
		{name: "cask upgrade skip-self-updating", body: `{"schemaVersion":1,"operation":{"kind":"homebrew-upgrade","target":{"kind":"cask","identity":"homebrew/cask/example"},"caskUpgradePolicy":"skip-self-updating"},"targetEndpointIds":["` + endpointID + `"],"cumulativeStageBasisPoints":[10000]}`, want: http.StatusCreated},
		{name: "cask upgrade include-self-updating", body: `{"schemaVersion":1,"operation":{"kind":"homebrew-upgrade","target":{"kind":"cask","identity":"homebrew/cask/example"},"caskUpgradePolicy":"include-self-updating"},"targetEndpointIds":["` + endpointID + `"],"cumulativeStageBasisPoints":[10000]}`, want: http.StatusCreated},
		{name: "cask upgrade without policy", body: `{"schemaVersion":1,"operation":{"kind":"homebrew-upgrade","target":{"kind":"cask","identity":"homebrew/cask/example"}},"targetEndpointIds":["` + endpointID + `"],"cumulativeStageBasisPoints":[10000]}`, want: http.StatusBadRequest},
		{name: "cask upgrade with invalid policy", body: `{"schemaVersion":1,"operation":{"kind":"homebrew-upgrade","target":{"kind":"cask","identity":"homebrew/cask/example"},"caskUpgradePolicy":"always"},"targetEndpointIds":["` + endpointID + `"],"cumulativeStageBasisPoints":[10000]}`, want: http.StatusBadRequest},
		{name: "cask install refused", body: `{"schemaVersion":1,"operation":{"kind":"homebrew-install","target":{"kind":"cask","identity":"homebrew/cask/example"}},"targetEndpointIds":["` + endpointID + `"],"cumulativeStageBasisPoints":[10000]}`, want: http.StatusBadRequest},
		{name: "cask install with policy refused", body: `{"schemaVersion":1,"operation":{"kind":"homebrew-install","target":{"kind":"cask","identity":"homebrew/cask/example"},"caskUpgradePolicy":"skip-self-updating"},"targetEndpointIds":["` + endpointID + `"],"cumulativeStageBasisPoints":[10000]}`, want: http.StatusBadRequest},
		{name: "formula upgrade with policy refused", body: `{"schemaVersion":1,"operation":{"kind":"homebrew-upgrade","target":{"kind":"formula","identity":"homebrew/core/sl"},"caskUpgradePolicy":"skip-self-updating"},"targetEndpointIds":["` + endpointID + `"],"cumulativeStageBasisPoints":[10000]}`, want: http.StatusBadRequest},
	}
	for index, tc := range cases {
		request := ownerOperationRequest(http.MethodPost, "/api/v1/operation-campaigns", tc.body, sessionToken, csrfToken)
		request.Header.Set("Idempotency-Key", fmt.Sprintf("campaign-cask-policy-%02d", index))
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != tc.want {
			t.Fatalf("%s = %d %s, want %d", tc.name, response.Code, response.Body.String(), tc.want)
		}
	}
	if len(seen) != 2 {
		t.Fatalf("accepted create count = %d, want 2", len(seen))
	}
	if seen[0].CaskUpgradePolicy == nil || *seen[0].CaskUpgradePolicy != protocol.HomebrewCaskUpgradePolicyV1SkipSelfUpdating ||
		seen[1].CaskUpgradePolicy == nil || *seen[1].CaskUpgradePolicy != protocol.HomebrewCaskUpgradePolicyV1IncludeSelfUpdating {
		t.Fatalf("captured cask upgrade policies = (%v, %v)", seen[0].CaskUpgradePolicy, seen[1].CaskUpgradePolicy)
	}
	if bytes.Equal(seen[0].RequestFingerprint, seen[1].RequestFingerprint) {
		t.Fatal("distinct cask upgrade policies produced identical campaign request fingerprints")
	}
}

func TestOwnerCampaignRoutesRejectBeforeAuthorityAndDoNotEnumerate(t *testing.T) {
	t.Parallel()
	authCalls, serviceCalls := 0, 0
	service := ownerCampaignServiceStub{
		create: func(context.Context, auth.Session, OwnerCampaignCreate) (OwnerCampaignDetail, error) {
			serviceCalls++
			return OwnerCampaignDetail{}, nil
		},
		read: func(context.Context, auth.Session, string) (OwnerCampaignDetail, error) {
			return OwnerCampaignDetail{}, ErrOwnerCampaignNotFound
		},
		promote: func(context.Context, auth.Session, OwnerCampaignMutation) (OwnerCampaignDetail, error) {
			serviceCalls++
			return OwnerCampaignDetail{}, nil
		},
		cancel: func(context.Context, auth.Session, OwnerCampaignMutation) (OwnerCampaignDetail, error) {
			serviceCalls++
			return OwnerCampaignDetail{}, nil
		},
		stopRemaining: func(context.Context, auth.Session, OwnerCampaignMutation) (OwnerCampaignDetail, error) {
			serviceCalls++
			return OwnerCampaignDetail{}, nil
		},
	}
	router := ownerCampaignTestRouter(t, OwnerCampaignRoutesConfig{
		Sessions: ownerOperationSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			authCalls++
			return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}, nil
		}),
		Service: service, ExpectedOrigin: ownerOperationTestOrigin,
		IngressBytes: 4096, PackageIdentityUTF8Bytes: 255,
		MaximumTargets: operationcampaign.MaximumTargets(), MaximumStages: protocol.OperationCampaignV1MaximumStages,
		ResponseBytes: 1 << 20,
	})
	invalid := []struct{ path, body, key string }{
		{"/api/v1/operation-campaigns", `{"schemaVersion":1,"unexpected":true}`, "campaign-create-key"},
		{"/api/v1/operation-campaigns", `{}`, "short"},
		{"/api/v1/operation-campaigns/not-a-uuid/promote", `{}`, "campaign-promote-key"},
	}
	for _, test := range invalid {
		request := ownerOperationRequest(http.MethodPost, test.path, test.body, nil, nil)
		request.Header.Set("Idempotency-Key", test.key)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("invalid %s = %d %s", test.path, response.Code, response.Body.String())
		}
	}
	if authCalls != 0 || serviceCalls != 0 {
		t.Fatalf("invalid requests reached auth=%d service=%d", authCalls, serviceCalls)
	}
	read := ownerOperationRequest(http.MethodGet, "/api/v1/operation-campaigns/44444444-4444-4444-8444-444444444444", "", bytes.Repeat([]byte{0x51}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)), bytes.Repeat([]byte{0x52}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, read)
	if response.Code != http.StatusNotFound {
		t.Fatalf("non-enumerating read = %d %s", response.Code, response.Body.String())
	}
}

func TestOwnerCampaignOpenAPIUsesGeneratedBounds(t *testing.T) {
	t.Parallel()
	document := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, false)
	addOwnerCampaignOpenAPI(document)
	paths := document["paths"].(map[string]any)
	for _, path := range []string{
		"/api/v1/operation-campaigns",
		"/api/v1/operation-campaigns/{campaignId}",
		"/api/v1/operation-campaigns/{campaignId}/promote",
		"/api/v1/operation-campaigns/{campaignId}/cancel",
		"/api/v1/operation-campaigns/{campaignId}/stop-remaining",
	} {
		if paths[path] == nil {
			t.Fatalf("OpenAPI path %s is missing", path)
		}
	}
	_, schemas := openAPIComponents(document)
	detail := schemas["OwnerOperationCampaignV1"].(map[string]any)["properties"].(map[string]any)
	stateEnum := detail["state"].(map[string]any)["enum"].([]string)
	hasStopping := false
	for _, state := range stateEnum {
		if state == "stopping" {
			hasStopping = true
		}
	}
	if !hasStopping {
		t.Fatalf("OwnerOperationCampaignV1 state enum missing stopping: %#v", stateEnum)
	}
	child := detail["children"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any)
	counts := child["targetCounts"].(map[string]any)["properties"].(map[string]any)
	if child["state"] == nil || counts["failed"] == nil || counts["pending"] != nil {
		t.Fatalf("a batch needs operation state and counts without pending targets: %#v", child)
	}
	create := schemas["OwnerOperationCampaignCreateWithEndpointIdsV1"].(map[string]any)
	properties := create["properties"].(map[string]any)
	variants := properties["operation"].(map[string]any)["oneOf"].([]any)
	if len(variants) != 3 {
		t.Fatalf("campaign create operation variants = %#v, want formula, cask uninstall, and cask upgrade", variants)
	}
	caskUpgrade := variants[2].(map[string]any)
	if required := caskUpgrade["required"].([]string); len(required) != 3 || required[2] != "caskUpgradePolicy" {
		t.Fatalf("campaign cask upgrade variant does not require caskUpgradePolicy: %#v", caskUpgrade)
	}
	if properties["targetEndpointIds"].(map[string]any)["maxItems"] != operationcampaign.MaximumTargets() ||
		properties["cumulativeStageBasisPoints"].(map[string]any)["maxItems"] != protocol.OperationCampaignV1MaximumStages {
		t.Fatalf("OpenAPI campaign bounds = %#v", properties)
	}
}

func ownerCampaignTestRouter(t *testing.T, config OwnerCampaignRoutesConfig) chi.Router {
	t.Helper()
	router := chi.NewRouter()
	if err := MountOwnerCampaignRoutes(router, config); err != nil {
		t.Fatal(err)
	}
	return router
}

func ownerCampaignDetailFixture() OwnerCampaignDetail {
	return OwnerCampaignDetail{
		SchemaVersion: int(protocol.OperationCampaignV1FormatVersion), CampaignID: "44444444-4444-4444-8444-444444444444", State: "active",
		Operation:    OwnerOperationCommand{Kind: "homebrew-install", Target: OwnerOperationPackage{Kind: "formula", Identity: "homebrew/core/sl"}},
		CurrentStage: 1,
		Stages: []OwnerCampaignStage{
			{Number: 1, CumulativeBasisPoints: protocol.OperationCampaignV1AutomaticHaltFailureRatioBasisPoints, StartTarget: 0, EndTarget: 1},
			{Number: 2, CumulativeBasisPoints: protocol.OperationCampaignV1StagedRatioBasisPointsDenominator, StartTarget: 1, EndTarget: 2},
		},
		Targets: []OwnerCampaignTarget{
			{EndpointID: "33333333-3333-4333-8333-333333333333", Ordinal: 0, StageNumber: 1},
			{EndpointID: "66666666-6666-4666-8666-666666666666", Ordinal: 1, StageNumber: 2},
		},
		Children:     []OwnerCampaignChild{{State: "active", TargetCounts: OwnerOperationTargetCounts{Queued: 1}, StageNumber: 1, BatchNumber: 1, OperationID: "55555555-5555-4555-8555-555555555555"}},
		TargetCounts: OwnerCampaignTargetCounts{Queued: 1, Pending: 1}, CreatedAt: 1, UpdatedAt: 1,
	}
}
