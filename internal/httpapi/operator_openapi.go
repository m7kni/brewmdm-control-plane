package httpapi

import (
	"github.com/m7kni/brewmdm-control-plane/internal/externaldevicemetadata"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	"github.com/m7kni/brewmdm-control-plane/internal/scim"
	"github.com/m7kni/brewmdm-control-plane/internal/update"
)

// Assemble browser operations before applying the credential capabilities.
// The same configuration gates control registration in the router.
func addOperatorOpenAPI(document map[string]any, config RouterConfig) {
	paths := map[string]any{}
	str := dtoSchema[string]()
	uuid := map[string]any{"type": "string", "format": "uuid"}
	query := func(name string, required bool, schema map[string]any) map[string]any {
		return map[string]any{"in": "query", "name": name, "required": required, "schema": schema}
	}
	read := func(summary string, result map[string]any, params ...map[string]any) map[string]any {
		op := waveSixBrowserOperation(summary, nil, result, "200")
		op["parameters"] = params
		delete(op["responses"].(map[string]any), "409")
		return map[string]any{"get": op}
	}
	byID := func(item map[string]any, name string) map[string]any {
		for _, value := range item {
			value.(map[string]any)["responses"].(map[string]any)["404"] = map[string]any{"description": "Resource not found"}
		}
		return withUUIDPath(item, name)
	}
	if config.CommandAnalyticsReads != nil {
		paths["/api/v1/command-analytics/devices/{deviceID}"] = byID(read("Read command activity for a device", dtoSchema[commandAnalyticsDeviceResponse]()), "deviceID")
		paths["/api/v1/command-analytics/fleet"] = read("List command activity across the fleet", dtoSchema[commandAnalyticsFleetResponse](), query("deviceId", false, uuid))
	}
	if config.ExternalDeviceMetadata != nil {
		const providers = "/api/v1/external-device-metadata/providers"
		const provider = providers + "/{providerConfigurationId}"
		paths[providers] = read("List external inventory providers", wireObject(map[string]any{"providers": dtoSchema[[]externaldevicemetadata.ProviderSummary]()}))
		status := map[string]any{"type": "string", "enum": []externaldevicemetadata.CorrelationStatus{externaldevicemetadata.CorrelationVerified, externaldevicemetadata.CorrelationHigh, externaldevicemetadata.CorrelationUncorrelated, externaldevicemetadata.CorrelationConflict}}
		paths[provider+"/devices"] = byID(read("List provider devices by correlation status", dtoSchema[externaldevicemetadata.ExternalDevicePage](), query("status", false, status)), "providerConfigurationId")
		paths[provider+"/uncorrelated/endpoints"] = byID(read("List endpoints without a matching provider device", dtoSchema[externaldevicemetadata.UncorrelatedEndpointPage]()), "providerConfigurationId")
		paths["/api/v1/devices/{deviceId}/external-device-metadata"] = byID(read("Read external inventory for a device", dtoSchema[externaldevicemetadata.DeviceMetadataView](), query("providerConfigurationId", true, uuid)), "deviceId")
	}
	if config.OwnerEndpointUpdate != nil {
		paths["/api/v1/devices/{deviceId}/endpoint-update"] = withUUIDPath(read("Read the latest endpoint update assignment, or null if none exists", wireObject(map[string]any{"assignment": dtoSchema[*update.DeviceUpdateAssignment]()})), "deviceId")
	}
	if config.ConfigurableRetention != nil {
		paths["/api/v1/retention/preview"] = read("Preview the effect of the current retention policy", dtoSchema[retention.RetentionPreview]())
	}
	if config.MDMDevices != nil {
		paths["/api/v1/mdm/uncorrelated-enrolments"] = read("List enrolments without a linked agent", wireObject(map[string]any{"enrolments": dtoSchema[[]deviceread.UncorrelatedEnrolment]()}))
	}
	if config.MDMOnboarding != nil {
		const base = "/api/v1/mdm/onboarding/"
		paths[base+"status"] = read("Check push certificate setup and readiness", dtoSchema[onboarding.Status]())
		empty := map[string]any{"type": "object", "additionalProperties": false}
		result := wireObject(map[string]any{"id": uuid, "signedRequest": str})
		start := waveSixBrowserOperation("Start a push certificate request", empty, result, "200")
		start["parameters"] = []map[string]any{idempotencyKeyOpenAPIParameter()}
		paths[base+"start"] = map[string]any{"post": start}
		paths[base+"recover"] = map[string]any{"post": waveSixBrowserOperation("Recover the pending push certificate request", empty, result, "200")}
	}
	if config.MDMPackageCatalogue != nil {
		result := dtoSchema[pkgcatalogue.CuratedPolicy]()
		item := read("Read the release policy for a catalogue item", result)
		body := closedOpenAPIObject([]string{"curatedTitleId", "expectedPolicyChangeId", "policy"}, map[string]any{
			"policy": map[string]any{"type": "string", "enum": []string{"manual", "follow-latest"}}, "curatedTitleId": str, "expectedPolicyChangeId": map[string]any{"type": []string{"string", "null"}, "format": "uuid"},
		})
		item["post"] = waveSixBrowserOperation("Set the release policy against the last observed change", body, result, "200")
		paths[mdmPackageCatalogueCuratedPolicyPath] = byID(item, "itemId")
	}
	if config.MDMApplications != nil {
		op := waveSixBrowserOperation("Queue an enterprise application for an enrolled Mac", map[string]any{"$ref": "#/components/schemas/MDMAgentDeliveryRequest"}, dtoSchema[appinstall.Delivery](), "202")
		op["parameters"] = []map[string]any{mdmApplicationIdempotencyParameter()}
		op["responses"].(map[string]any)["404"] = map[string]any{"description": "Enrolment or issued access rights not found"}
		paths["/api/v1/mdm/applications"] = map[string]any{"post": op}
	}
	if config.MDMInventory != nil {
		body := closedOpenAPIObject([]string{"enrolmentId", "requestType"}, map[string]any{"enrolmentId": uuid, "requestType": map[string]any{"type": "string", "enum": inventory.QueryTypes()}})
		op := waveSixBrowserOperation("Queue an inventory query for an enrolment", body, dtoSchema[inventory.Delivery](), "202")
		responses := op["responses"].(map[string]any)
		delete(responses, "409")
		responses["404"] = map[string]any{"description": "Enrolment not found"}
		paths["/api/v1/mdm/inventory-queries"] = map[string]any{"post": op}
	}
	if config.SCIM != nil {
		rotate := waveSixBrowserOperation("Rotate the SCIM bearer and display it once", nil, wireObject(map[string]any{"token": str, "notice": str}), "201")
		delete(rotate["responses"].(map[string]any), "409")
		paths["/api/v1/scim/credentials/rotate"] = map[string]any{"post": rotate}
		body := closedOpenAPIObject([]string{"role", "scope", "expectedVersion"}, map[string]any{"scope": accessScopeSchema(), "expectedVersion": accessVersionSchema(), "role": map[string]any{"type": "string", "enum": []scim.ProvisionedRole{scim.RoleAdmin, scim.RoleOperator, scim.RoleAuditor}}})
		op := waveSixBrowserOperation("Set the role for an external SCIM group", body, nil, "204")
		op["responses"].(map[string]any)["404"] = map[string]any{"description": "Resource not found"}
		paths["/api/v1/scim/group-mappings/{externalGroupId}"] = withPathParameter(map[string]any{"put": op}, "externalGroupId", str)
	}
	addBrowserSessionPaths(document, paths)
}
