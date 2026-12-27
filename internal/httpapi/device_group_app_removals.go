package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
)

const deviceGroupAppRemovalsPath = "/api/v1/device-groups/{groupId}/app-removals"

type deviceGroupAppRemovalReader interface {
	PreviewAppRemovals(context.Context, groups.AppRemovalsInput, groups.ProfilePreview) (groups.AppRemovals, error)
}

var deviceGroupAppRemovalsSchema = strictObject{fields: map[string]strictRule{
	"rule": {kind: strictJSONObject}, "endpointIds": {kind: strictStringArray}, "enrolmentIds": {kind: strictStringArray},
}}

// readAppRemovals previews app and profile withdrawals from a group edit. It is a
// POST because the edit is its question; it saves nothing.
func (routes deviceGroupRoutes) readAppRemovals(writer http.ResponseWriter, request *http.Request) {
	if !routes.validPOST(request) || headerPresent(request, "Idempotency-Key") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	input, ok := routes.appRemovalsInput(request)
	if !ok {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	service, ok := routes.config.Service.(deviceGroupAppRemovalReader)
	if !ok {
		writeFailure(writer, FailureSet{Dependency: groups.ErrUnavailable})
		return
	}
	input.UserID, input.SessionID = session.UserID, session.ID
	result, err := service.PreviewAppRemovals(request.Context(), input, layercompose.PreviewProfileRemovals)
	if err != nil {
		writeDeviceGroupFailure(writer, err)
		return
	}
	if encoded, err := json.Marshal(result); err == nil && !routes.fitsResponse(encoded) {
		// The counts matter more than the names.
		for i := range result.Apps {
			result.Apps[i].Devices = []groups.AppRemovalDevice{}
		}
	}
	routes.write(writer, http.StatusOK, result)
}

func (routes deviceGroupRoutes) appRemovalsInput(request *http.Request) (groups.AppRemovalsInput, bool) {
	input := groups.AppRemovalsInput{GroupID: chi.URLParam(request, "groupId")}
	if !canonicalid.Valid(input.GroupID) || request.Body == nil {
		return input, false
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, int64(routes.config.IngressBytes)+1)) // #nosec G115 -- route construction bounds IngressBytes below MaxInt64.
	if err != nil || uint64(len(raw)) > routes.config.IngressBytes {
		return input, false
	}
	fields, err := decodeStrictObject(raw, deviceGroupAppRemovalsSchema)
	if err != nil {
		return input, false
	}
	if rule, present := fields["rule"]; present {
		decoder := json.NewDecoder(bytes.NewReader(rule))
		decoder.DisallowUnknownFields()
		if len(fields) != 1 || decoder.Decode(&input.Rule) != nil {
			return input, false
		}
		return input, input.Rule != nil
	}
	var ok bool
	if input.EndpointIDs, ok = decodeDeviceGroupIDs(fields["endpointIds"]); !ok {
		return input, false
	}
	if enrolments, present := fields["enrolmentIds"]; present {
		if input.EnrolmentIDs, ok = decodeDeviceGroupIDs(enrolments); !ok {
			return input, false
		}
	}
	return input, uint64(len(input.EndpointIDs))+uint64(len(input.EnrolmentIDs)) <= routes.config.MaximumTargets
}

func deviceGroupAppRemovalsOpenAPI(groupID map[string]any, ref func(string) map[string]any) map[string]any {
	uuid := map[string]any{"type": "string", "format": "uuid"}
	name := map[string]any{"type": []string{"string", "null"}}
	device := closedOpenAPIObject([]string{"enrolmentId", "deviceName", "logicalName", "modelName", "serialNumber", "platform", "modelFamily"}, map[string]any{
		"enrolmentId": uuid, "deviceName": name, "logicalName": name, "modelName": name, "serialNumber": name, "platform": name, "modelFamily": name,
	})
	app := closedOpenAPIObject([]string{"bundleIdentifier", "setInGit", "deviceCount", "devices"}, map[string]any{
		"bundleIdentifier": map[string]any{"type": "string"},
		"setInGit":         map[string]any{"type": "boolean", "description": "Git owns an assignment that gives this app to the group."},
		"deviceCount":      map[string]any{"type": "integer", "minimum": 1},
		"devices":          map[string]any{"type": "array", "items": device, "description": "The first devices that would lose the app. Empty without fleet.read, or if the names do not fit the response."},
	})
	ids := map[string]any{"type": "array", "items": uuid}
	operation := waveSixBrowserOperation("Name the apps and Mac profiles that a group edit would remove, without saving it. Send the new rule, or the members as a revision takes them. Items kept by another assignment are left out. The preview is advisory.", map[string]any{"oneOf": []map[string]any{
		closedOpenAPIObject([]string{"rule"}, map[string]any{"rule": ref("DynamicGroupRuleV1")}),
		closedOpenAPIObject([]string{"endpointIds"}, map[string]any{"endpointIds": ids, "enrolmentIds": ids}),
	}}, closedOpenAPIObject([]string{"apps", "atLeast"}, map[string]any{
		"apps": map[string]any{"type": "array", "items": app},
		"profiles": map[string]any{"type": "array", "items": closedOpenAPIObject([]string{"identifier", "name", "deviceCount"}, map[string]any{
			"identifier": map[string]any{"type": "string"}, "name": map[string]any{"type": "string"}, "deviceCount": map[string]any{"type": "integer", "minimum": 1},
		})},
		"atLeast": map[string]any{"type": "boolean", "description": "The edit removes more than one review counts, so each count is a minimum and apps can be missing."},
	}), "200")
	operation["parameters"] = []map[string]any{groupID}
	addCodeOwnedConflict(operation)
	return operation
}
