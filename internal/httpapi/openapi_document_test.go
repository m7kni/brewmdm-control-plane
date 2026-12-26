package httpapi

import (
	"encoding/json"
	"reflect"
	"slices"
	"sort"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
)

// completeOpenAPIDocumentForTest mirrors the /api/v1/openapi.json assembly in
// NewRouter. It deliberately supplies every optional contribution so a new
// contribution cannot make the public document unrenderable without this test
// exercising it.
func completeOpenAPIDocumentForTest() map[string]any {
	document := foundationOpenAPI(
		true, // Agent
		true, // AgentRotation
		true, // OwnerEnrollment
		true, // OwnerRevocation
		true, // OwnerOperations
		true, // AgentOperations
		true, // AgentWaveTwo
		true, // OwnerWaveTwo
		true, // Quota
		true, // OIDC
		true, // Retention
		true, // BrowserSessions
	)

	addOwnerRetirementOpenAPI(document, 100)
	addDeviceErasureOpenAPI(document)
	addMDMEnrolmentLifecycleOpenAPI(document)
	addMaintenanceHealthOpenAPI(document)
	addWaveFiveReadOpenAPI(document)
	addCatalogueOpenAPI(document)
	addAgentCatalogueOpenAPI(document)
	addCompanionNoticeOpenAPI(document)
	addAgentEndpointUpdateOpenAPI(document)
	addOwnerEndpointUpdateOpenAPI(document)
	addEndpointLogStreamOpenAPI(document, true, true)
	addEndpointUpdatePackageOpenAPI(document)
	addWaveSixDepthOpenAPI(document, true, true)
	addPackageRollupOpenAPI(document)
	addVersionLockOpenAPI(document)
	addVersionLockAuthorOpenAPI(document)
	addLicenseRollupOpenAPI(document)
	addAdvisoryOpenAPI(document)
	addAdvisoryRiskOpenAPI(document)
	addOwnerDashboardOpenAPI(document)
	addReportOpenAPI(document)
	addExportOpenAPI(document)
	addDeviceGroupOpenAPI(document)
	addDeviceMetadataOpenAPI(document)
	addDeviceDetailsOpenAPI(document)
	addAppleBusinessActivityOpenAPI(document)
	addDeviceFactsOpenAPI(document)
	addBrewConfigurationOpenAPI(document)
	addMirrorAssignmentOpenAPI(document)
	addPolicyAcknowledgementOpenAPI(document)
	addRuntimeSurfaceStatusOpenAPI(document)
	addAgentSetupProgressOpenAPI(document)
	addCommandOpenAPI(document)
	addCommandAnalyticsOpenAPI(document, &CommandAnalyticsRoutesConfig{})
	addCommandAnalyticsControlOpenAPI(document, &CommandAnalyticsControlRoutesConfig{})
	addCommandAnalyticsExportOpenAPI(document, &CommandAnalyticsExportRoutesConfig{})
	addCustomAttributeOpenAPI(document)
	addDependencyEdgeOpenAPI(document)
	addTapOpenAPI(document)
	addOperationScheduleOpenAPI(document)
	addMaintenanceWindowOpenAPI(document)
	addOwnerCampaignOpenAPI(document)
	addEndpointSecretOpenAPI(document, &EndpointSecretRoutesConfig{})
	addPackageTaxonomyOpenAPI(document)
	addPolicyTermOpenAPI(document, &PolicyTermRoutesConfig{})
	addOwnerUpgradeDeferralsOpenAPI(document)
	addDiagnosticsLevelOpenAPI(document, &DiagnosticsLevelRoutesConfig{})
	addVettedCommandOpenAPI(document, &VettedCommandRoutesConfig{})
	addNotificationOpenAPI(document, &NotificationRoutesConfig{})
	addBrewfileOpenAPI(document, &BrewfileRoutesConfig{})
	addAuditExportOpenAPI(document, &AuditExportRoutesConfig{}, false)
	addSBOMOpenAPI(document, &SBOMRoutesConfig{})
	addSCIMOpenAPI(document, &SCIMRoutesConfig{})
	AddAPITokenOpenAPI(document)
	addRemediationOpenAPI(document, &RemediationRoutesConfig{})
	addOnboardingOpenAPI(document, &OnboardingRoutesConfig{})
	addAdvisoryHealthOpenAPI(document, &AdvisoryHealthRoutesConfig{})
	addSystemNodesOpenAPI(document, &SystemNodesRoutesConfig{})
	addMigrationWaveOpenAPI(document, &MigrationWaveRoutesConfig{})
	addAccessLifecycleOpenAPI(document)
	addUpgradePlanOpenAPI(document)
	addMDMApplicationAgentOpenAPI(document)
	addMDMBuilderOpenAPI(document)

	// These contributions are currently being integrated alongside the router
	// composition. Keeping them in this complete assembly test makes the test
	// fail if their eventual RouterConfig wiring is not represented here too.
	addConfigurableRetentionOpenAPI(document)
	addRuntimeSettingsOpenAPI(document)
	addThirdPartyPatcherOpenAPI(document)
	AddEffectivePolicyExplainerOpenAPI(document)
	AddPolicyAssignmentStateOpenAPI(document)
	addLifecycleDeadlineOpenAPI(document)

	return document
}

func TestPublicOpenAPIDocumentAssemblesWithEveryOptionalContribution(t *testing.T) {
	t.Parallel()
	document := completeOpenAPIDocumentForTest()

	rendered, err := json.Marshal(document)
	if err != nil {
		t.Fatalf("marshal complete OpenAPI document: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(rendered, &decoded); err != nil {
		t.Fatalf("parse rendered OpenAPI document: %v", err)
	}

	if decoded["openapi"] != "3.1.0" {
		t.Fatalf("openapi version = %v, want 3.1.0", decoded["openapi"])
	}
	if _, ok := decoded["info"].(map[string]any); !ok {
		t.Fatalf("info = %T, want object", decoded["info"])
	}
	paths, ok := decoded["paths"].(map[string]any)
	if !ok || len(paths) == 0 {
		t.Fatalf("paths = %T with %d entries, want non-empty object", decoded["paths"], len(paths))
	}
	components, ok := decoded["components"].(map[string]any)
	if !ok {
		t.Fatalf("components = %T, want object", decoded["components"])
	}
	for _, name := range []string{"schemas", "securitySchemes"} {
		if entries, ok := components[name].(map[string]any); !ok || len(entries) == 0 {
			t.Fatalf("components.%s = %T with %d entries, want non-empty object", name, components[name], len(entries))
		}
	}

	methods := map[string]bool{
		"get": true, "post": true, "put": true, "patch": true,
		"delete": true, "head": true, "options": true, "trace": true,
	}
	for path, rawPathItem := range paths {
		pathItem, ok := rawPathItem.(map[string]any)
		if !ok {
			t.Fatalf("path %q = %T, want object", path, rawPathItem)
		}
		for method, rawOperation := range pathItem {
			if !methods[method] {
				continue
			}
			operation, ok := rawOperation.(map[string]any)
			if !ok {
				t.Fatalf("%s %s = %T, want object", method, path, rawOperation)
			}
			responses, ok := operation["responses"].(map[string]any)
			if !ok || len(responses) == 0 {
				t.Fatalf("%s %s responses = %T with %d entries, want non-empty object", method, path, operation["responses"], len(responses))
			}
			for status, rawResponse := range responses {
				if _, ok := rawResponse.(map[string]any); !ok {
					t.Fatalf("%s %s response %s = %T, want object", method, path, status, rawResponse)
				}
			}
		}
	}
}

func TestPreauthorizedClaimOpenAPIMountedAndUnmountedResponseSets(t *testing.T) {
	t.Parallel()
	mounted := foundationOpenAPI(true, false, false, false, false, false, false, false, false, false, false, false)
	addPreauthorizedClaimOpenAPI(mounted)
	unmounted := foundationOpenAPI(true, false, false, false, false, false, false, false, false, false, false, false)

	claimOperation := func(document map[string]any) map[string]any {
		t.Helper()
		return document["paths"].(map[string]any)["/agent/v1/enrollment/claims"].(map[string]any)["post"].(map[string]any)
	}
	responseStatuses := func(operation map[string]any) []string {
		t.Helper()
		responses := operation["responses"].(map[string]any)
		result := make([]string, 0, len(responses))
		for status := range responses {
			result = append(result, status)
		}
		sort.Strings(result)
		return result
	}
	if got, want := responseStatuses(claimOperation(mounted)), []string{"200", "201", "400", "403", "405", "429", "503"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("mounted claim statuses=%v want=%v", got, want)
	}
	if got, want := responseStatuses(claimOperation(unmounted)), []string{"201", "400", "405", "429", "503"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("unmounted claim statuses=%v want=%v", got, want)
	}

	mountedOperation := claimOperation(mounted)
	requestSchema := mountedOperation["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if got, want := requestSchema["oneOf"], []map[string]any{{"$ref": "#/components/schemas/DeviceEnrollmentClaimInitiationV2"}, {"$ref": "#/components/schemas/PreauthorizedClaimInitiationV2"}, {"$ref": "#/components/schemas/PreauthorizedClaimInitiationV3"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("mounted claim request oneOf=%#v want=%#v", got, want)
	}
	responses := mountedOperation["responses"].(map[string]any)
	responseSchema := responses["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if responseSchema["$ref"] != "#/components/schemas/PreauthorizedClaimCreatedV2" {
		t.Fatalf("mounted claim 200 schema=%#v", responseSchema)
	}
	createdSchema := responses["201"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if got, want := createdSchema["oneOf"], []map[string]any{{"$ref": "#/components/schemas/InteractiveClaimCreatedV2"}, {"$ref": "#/components/schemas/PreauthorizedClaimCreatedV2"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("mounted claim 201 oneOf=%#v want=%#v", got, want)
	}
	refusedSchema := responses["403"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if refusedSchema["$ref"] != "#/components/schemas/PreauthorizedClaimRefusedV2" {
		t.Fatalf("mounted claim 403 schema=%#v", refusedSchema)
	}
	schemas := mounted["components"].(map[string]any)["schemas"].(map[string]any)
	refused := schemas["PreauthorizedClaimRefusedV2"].(map[string]any)
	if refused["additionalProperties"] != false || !reflect.DeepEqual(refused["required"], []string{"messageType", "protocolVersion", "reason"}) {
		t.Fatalf("closed refusal schema=%#v", refused)
	}
	// Every later message of a version 3 claim is closed and requires the custody.
	for name, version := range map[string]any{
		"PreauthorizedClaimInitiationV3": 3, "EnrollmentPlatformPrefixProposalV2": nil,
		"EnrollmentCommitmentChallengeV2": 2, "EnrollmentCommitmentSubmissionV2": 2, "EnrollmentCommitmentReceiptV2": 2,
	} {
		schema := schemas[name].(map[string]any)
		members := schema["properties"].(map[string]any)
		if schema["additionalProperties"] != false || !slices.Contains(schema["required"].([]string), "deviceIdentityCustody") ||
			!reflect.DeepEqual(members["deviceIdentityCustody"].(map[string]any)["enum"], []string{endpoint.PreauthorizedEnrollmentDeviceCustody, "root-key-file-root-signer/v1"}) ||
			!reflect.DeepEqual(members["platform"].(map[string]any)["enum"], []string{"macos", "linux"}) {
			t.Errorf("%s = %#v", name, schema)
		}
		if version != nil && members["protocolVersion"].(map[string]any)["const"] != version {
			t.Errorf("%s version = %#v, want %v", name, members["protocolVersion"], version)
		}
	}
	if _, ok := schemas["EnrollmentCommitmentChallengeV1"].(map[string]any)["properties"].(map[string]any)["deviceIdentityCustody"]; ok {
		t.Error("version 1 gained the custody of version 2")
	}
	properties := refused["properties"].(map[string]any)
	if properties["messageType"].(map[string]any)["const"] != "preauthorized-claim-refused" || properties["protocolVersion"].(map[string]any)["const"] != 2 || properties["reason"].(map[string]any)["const"] != "authorization-refused" {
		t.Fatalf("refusal constants=%#v", properties)
	}
}
