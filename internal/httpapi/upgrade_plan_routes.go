package httpapi

import (
	"context"
	"encoding/json"
	strictjson "encoding/json/v2"
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

const (
	upgradePlanPath             = "/api/v1/access/upgrade-plan"
	upgradePlanReplacementsPath = upgradePlanPath + "/replacements"
)

type upgradePlanService interface {
	ReadUpgradePlan(context.Context, auth.Session) (access.UpgradePlanView, error)
	ConfirmUpgradePlan(context.Context, auth.Session, access.ConfirmUpgradePlanRequest) (access.UpgradePlanView, error)
	ReplaceLimitedAdmin(context.Context, auth.Session, access.ReplaceLimitedAdminRequest) (access.UpgradePlanView, error)
}

type upgradePlanRoutes struct {
	browser ownerEnrollmentRoutes
	service upgradePlanService
}

func (r upgradePlanRoutes) mount(router chi.Router) {
	router.Method(http.MethodGet, upgradePlanPath, agentOperation{"", r.read})
	router.Method(http.MethodPut, upgradePlanPath, agentOperation{"", r.confirm})
	router.Method(http.MethodPost, upgradePlanReplacementsPath, agentOperation{"", r.replaceLimitedAdmin})
}

func validUpgradePlanTransport(request *http.Request) bool {
	return request.URL.RawQuery == "" && !request.URL.ForceQuery && !headerPresent(request, "Content-Encoding") &&
		!headerPresent(request, "Idempotency-Key") && !headerPresent(request, "Authorization")
}

func (r upgradePlanRoutes) read(w http.ResponseWriter, request *http.Request) {
	origins := request.Header.Values("Origin")
	if !validUpgradePlanTransport(request) || !emptyBody(request) || headerPresent(request, "Content-Type") ||
		len(origins) > 1 || (len(origins) == 1 && origins[0] != r.browser.expectedOrigin) ||
		!ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	view, err := r.service.ReadUpgradePlan(request.Context(), session)
	if err != nil {
		writeUpgradePlanReadFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, view)
}

func (r upgradePlanRoutes) confirm(w http.ResponseWriter, request *http.Request) {
	if !validUpgradePlanTransport(request) || !r.browser.validSchemaRequest(request) || request.Body == nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, int64(browserauth.BrowserAuthOuterIngressBytes)+1))
	if err != nil || uint64(len(raw)) > browserauth.BrowserAuthOuterIngressBytes {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	req, ok := decodeConfirmUpgradePlanBody(raw)
	if !ok {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	view, err := r.service.ConfirmUpgradePlan(request.Context(), session, req)
	if err != nil {
		writeUpgradePlanWriteFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, view)
}

func (r upgradePlanRoutes) replaceLimitedAdmin(w http.ResponseWriter, request *http.Request) {
	if !validUpgradePlanTransport(request) || !r.browser.validSchemaRequest(request) || request.Body == nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, int64(browserauth.BrowserAuthOuterIngressBytes)+1))
	if err != nil || uint64(len(raw)) > browserauth.BrowserAuthOuterIngressBytes {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	req, ok := decodeReplaceLimitedAdminBody(raw)
	if !ok {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	view, err := r.service.ReplaceLimitedAdmin(request.Context(), session, req)
	if err != nil {
		writeUpgradePlanWriteFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, view)
}

func decodeConfirmUpgradePlanBody(raw []byte) (access.ConfirmUpgradePlanRequest, bool) {
	var top map[string]json.RawMessage
	if strictjson.Unmarshal(raw, &top) != nil || len(top) != 3 ||
		top["expectedVersion"] == nil || top["confirmed"] == nil || top["mappings"] == nil {
		return access.ConfirmUpgradePlanRequest{}, false
	}
	var expectedVersion string
	var confirmed bool
	var rawMappings []json.RawMessage
	if strictjson.Unmarshal(top["expectedVersion"], &expectedVersion) != nil ||
		strictjson.Unmarshal(top["confirmed"], &confirmed) != nil ||
		strictjson.Unmarshal(top["mappings"], &rawMappings) != nil ||
		rawMappings == nil {
		return access.ConfirmUpgradePlanRequest{}, false
	}
	mappings := make([]access.ConfirmUpgradePlanMapping, 0, len(rawMappings))
	for _, entry := range rawMappings {
		var fields map[string]json.RawMessage
		if strictjson.Unmarshal(entry, &fields) != nil || len(fields) != 3 ||
			fields["connectionId"] == nil || fields["externalGroupId"] == nil || fields["scope"] == nil {
			return access.ConfirmUpgradePlanRequest{}, false
		}
		var item access.ConfirmUpgradePlanMapping
		if strictjson.Unmarshal(fields["connectionId"], &item.ConnectionID) != nil ||
			strictjson.Unmarshal(fields["externalGroupId"], &item.ExternalGroupID) != nil {
			return access.ConfirmUpgradePlanRequest{}, false
		}
		scope, ok := decodeUpgradeScope(fields["scope"])
		if !ok {
			return access.ConfirmUpgradePlanRequest{}, false
		}
		item.Scope = scope
		mappings = append(mappings, item)
	}
	return access.ConfirmUpgradePlanRequest{
		ExpectedVersion: expectedVersion,
		Confirmed:       confirmed,
		Mappings:        mappings,
	}, true
}

func decodeUpgradeScope(raw []byte) (access.UpgradeScope, bool) {
	var fields map[string]json.RawMessage
	if strictjson.Unmarshal(raw, &fields) != nil || fields["kind"] == nil {
		return access.UpgradeScope{}, false
	}
	var kind access.UpgradeScopeKind
	if strictjson.Unmarshal(fields["kind"], &kind) != nil {
		return access.UpgradeScope{}, false
	}
	switch kind {
	case access.UpgradeScopeFleet:
		if len(fields) != 1 {
			return access.UpgradeScope{}, false
		}
		return access.UpgradeScope{Kind: access.UpgradeScopeFleet}, true
	case access.UpgradeScopeGroups:
		if len(fields) != 2 || fields["deviceGroupIds"] == nil {
			return access.UpgradeScope{}, false
		}
		var groupIDs []string
		if strictjson.Unmarshal(fields["deviceGroupIds"], &groupIDs) != nil || groupIDs == nil {
			return access.UpgradeScope{}, false
		}
		return access.UpgradeScope{Kind: access.UpgradeScopeGroups, DeviceGroupIDs: groupIDs}, true
	default:
		return access.UpgradeScope{}, false
	}
}

func decodeReplaceLimitedAdminBody(raw []byte) (access.ReplaceLimitedAdminRequest, bool) {
	var fields map[string]json.RawMessage
	if strictjson.Unmarshal(raw, &fields) != nil || len(fields) != 2 ||
		fields["expectedVersion"] == nil || fields["userId"] == nil {
		return access.ReplaceLimitedAdminRequest{}, false
	}
	var req access.ReplaceLimitedAdminRequest
	if strictjson.Unmarshal(fields["expectedVersion"], &req.ExpectedVersion) != nil ||
		strictjson.Unmarshal(fields["userId"], &req.UserID) != nil {
		return access.ReplaceLimitedAdminRequest{}, false
	}
	return req, true
}

func writeUpgradePlanReadFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, access.ErrInvalidInput):
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
	case errors.Is(err, access.ErrForbidden):
		writeFailure(w, FailureSet{Authorization: err})
	default:
		writeFailure(w, FailureSet{Dependency: err})
	}
}

func writeUpgradePlanWriteFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, access.ErrInvalidInput):
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
	case errors.Is(err, access.ErrForbidden):
		writeFailure(w, FailureSet{Authorization: err})
	case errors.Is(err, access.ErrUpgradePlanStale):
		writeNoStoreJSON(w, http.StatusConflict, map[string]string{"error": "upgrade-plan-stale"})
	case errors.Is(err, access.ErrUpgradePlanConflict), errors.Is(err, access.ErrConflict):
		writeNoStoreJSON(w, http.StatusConflict, map[string]string{"error": "upgrade-plan-conflict"})
	default:
		writeFailure(w, FailureSet{Dependency: err})
	}
}

func addUpgradePlanOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	uuidSchema := map[string]any{"type": "string", "format": "uuid"}
	nullableUUID := map[string]any{"type": []string{"string", "null"}, "format": "uuid"}
	nullableString := map[string]any{"type": []string{"string", "null"}}
	nullableTimestamp := map[string]any{"type": []string{"string", "null"}, "format": "date-time"}
	sha256Schema := map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$"}
	stringList := map[string]any{"type": "array", "items": map[string]any{"type": "string"}}
	uuidList := map[string]any{"type": "array", "uniqueItems": true, "items": uuidSchema}

	scopeSchema := map[string]any{
		"oneOf": []any{
			closedOpenAPIObject([]string{"kind"}, map[string]any{"kind": map[string]any{"const": "fleet"}}),
			closedOpenAPIObject([]string{"kind", "deviceGroupIds"}, map[string]any{"kind": map[string]any{"const": "groups"}, "deviceGroupIds": uuidList}),
		},
	}
	nullableScope := map[string]any{
		"oneOf": []any{
			map[string]any{"type": "null"},
			closedOpenAPIObject([]string{"kind"}, map[string]any{"kind": map[string]any{"const": "fleet"}}),
			closedOpenAPIObject([]string{"kind", "deviceGroupIds"}, map[string]any{"kind": map[string]any{"const": "groups"}, "deviceGroupIds": uuidList}),
		},
	}
	lossSchema := closedOpenAPIObject([]string{"capability", "alreadyFleetWide", "note"}, map[string]any{
		"capability": map[string]any{"type": "string"}, "alreadyFleetWide": map[string]any{"type": "boolean"}, "note": map[string]any{"type": "string"},
	})
	limitedAdminSchema := closedOpenAPIObject(
		[]string{"name", "capabilities", "conflictingName", "existingRoleId", "roleCatalogueFull", "lostCapabilities"},
		map[string]any{
			"name":              map[string]any{"type": "string"},
			"capabilities":      stringList,
			"conflictingName":   map[string]any{"type": "boolean"},
			"existingRoleId":    nullableUUID,
			"roleCatalogueFull": map[string]any{"type": "boolean"},
			"lostCapabilities":  map[string]any{"type": "array", "items": lossSchema},
		},
	)
	alternativeSchema := closedOpenAPIObject(
		[]string{"role", "customRoleId", "name", "directoryAllowed", "capabilities", "lostCapabilities"},
		map[string]any{
			"role":             map[string]any{"type": "string"},
			"customRoleId":     nullableUUID,
			"name":             map[string]any{"type": "string"},
			"directoryAllowed": map[string]any{"type": "boolean"},
			"capabilities":     stringList,
			"lostCapabilities": stringList,
		},
	)
	groupSchema := closedOpenAPIObject([]string{"id", "name", "eligible"}, map[string]any{
		"id": uuidSchema, "name": map[string]any{"type": "string"}, "eligible": map[string]any{"type": "boolean"},
	})
	personMappingSchema := closedOpenAPIObject([]string{"connectionId", "externalGroupId", "displayName", "role", "winning"}, map[string]any{
		"connectionId":    uuidSchema,
		"externalGroupId": map[string]any{"type": "string"},
		"displayName":     nullableString,
		"role":            map[string]any{"type": "string"},
		"winning":         map[string]any{"type": "boolean"},
	})
	limitedPersonSchema := closedOpenAPIObject(
		[]string{
			"userId", "displayName", "directoryUsername", "state", "removed", "role", "customRoleId", "customRoleName",
			"roleSource", "directoryManaged", "scope", "emptyLimit", "carryOverAutomatically", "needsAdminResolution",
			"directoryAdminRestoreRisk", "missingWinner", "matchingMappings", "lostCapabilities", "resolutionPaths",
		},
		map[string]any{
			"userId":                    uuidSchema,
			"displayName":               nullableString,
			"directoryUsername":         nullableString,
			"state":                     map[string]any{"type": "string", "enum": []string{"active", "disabled"}},
			"removed":                   map[string]any{"type": "boolean"},
			"role":                      map[string]any{"type": "string"},
			"customRoleId":              nullableUUID,
			"customRoleName":            nullableString,
			"roleSource":                nullableString,
			"directoryManaged":          map[string]any{"type": "boolean"},
			"scope":                     scopeSchema,
			"emptyLimit":                map[string]any{"type": "boolean"},
			"carryOverAutomatically":    map[string]any{"type": "boolean"},
			"needsAdminResolution":      map[string]any{"type": "boolean"},
			"directoryAdminRestoreRisk": map[string]any{"type": "boolean"},
			"missingWinner":             map[string]any{"type": "boolean"},
			"matchingMappings":          map[string]any{"type": "array", "items": personMappingSchema},
			"lostCapabilities":          stringList,
			"resolutionPaths":           stringList,
		},
	)
	dormantSchema := closedOpenAPIObject(
		[]string{"userId", "displayName", "directoryUsername", "state", "reason", "deviceGroupIds", "emptyLimit"},
		map[string]any{
			"userId":            uuidSchema,
			"displayName":       nullableString,
			"directoryUsername": nullableString,
			"state":             map[string]any{"type": "string", "enum": []string{"active", "disabled"}},
			"reason":            map[string]any{"type": "string", "enum": []string{"owner-role", "roleless"}},
			"deviceGroupIds":    uuidList,
			"emptyLimit":        map[string]any{"type": "boolean"},
		},
	)
	missingWinnerSchema := closedOpenAPIObject(
		[]string{"userId", "displayName", "directoryUsername", "state", "storedRole", "winningRole", "limited"},
		map[string]any{
			"userId":            uuidSchema,
			"displayName":       nullableString,
			"directoryUsername": nullableString,
			"state":             map[string]any{"type": "string", "enum": []string{"active", "disabled"}},
			"storedRole":        map[string]any{"type": "string"},
			"winningRole":       nullableString,
			"limited":           map[string]any{"type": "boolean"},
		},
	)
	mappingMemberSchema := closedOpenAPIObject(
		[]string{"userId", "displayName", "directoryUsername", "state", "currentRole", "roleSource", "limited", "deviceGroupIds", "emptyLimit", "winning", "protectedOwner", "conflicting"},
		map[string]any{
			"userId":            uuidSchema,
			"displayName":       nullableString,
			"directoryUsername": nullableString,
			"state":             map[string]any{"type": "string", "enum": []string{"active", "disabled"}},
			"currentRole":       nullableString,
			"roleSource":        nullableString,
			"limited":           map[string]any{"type": "boolean"},
			"deviceGroupIds":    uuidList,
			"emptyLimit":        map[string]any{"type": "boolean"},
			"winning":           map[string]any{"type": "boolean"},
			"protectedOwner":    map[string]any{"type": "boolean"},
			"conflicting":       map[string]any{"type": "boolean"},
		},
	)
	mappingPlanSchema := closedOpenAPIObject(
		[]string{"connectionId", "externalGroupId", "displayName", "role", "needsDecision", "savedScope", "proposedScope", "mustSplit", "splitReasons", "affectedMembers"},
		map[string]any{
			"connectionId":    uuidSchema,
			"externalGroupId": map[string]any{"type": "string"},
			"displayName":     nullableString,
			"role":            map[string]any{"type": "string"},
			"needsDecision":   map[string]any{"type": "boolean"},
			"savedScope":      nullableScope,
			"proposedScope":   scopeSchema,
			"mustSplit":       map[string]any{"type": "boolean"},
			"splitReasons":    stringList,
			"affectedMembers": map[string]any{"type": "array", "items": mappingMemberSchema},
		},
	)
	blockerSchema := closedOpenAPIObject([]string{"code", "message"}, map[string]any{
		"code":            map[string]any{"type": "string"},
		"message":         map[string]any{"type": "string"},
		"userId":          uuidSchema,
		"connectionId":    uuidSchema,
		"externalGroupId": map[string]any{"type": "string"},
		"groupId":         uuidSchema,
	})
	planViewSchema := closedOpenAPIObject(
		[]string{
			"version", "planRequired", "confirmed", "drifted", "readyToConfirm", "confirmedAt", "confirmedByUserId",
			"limitedAdministrator", "roleAlternatives", "deviceGroups", "limitedPeople", "dormantLimits",
			"missingWinners", "mappings", "blockers",
		},
		map[string]any{
			"version":              sha256Schema,
			"planRequired":         map[string]any{"type": "boolean"},
			"confirmed":            map[string]any{"type": "boolean"},
			"drifted":              map[string]any{"type": "boolean"},
			"readyToConfirm":       map[string]any{"type": "boolean"},
			"confirmedAt":          nullableTimestamp,
			"confirmedByUserId":    nullableUUID,
			"limitedAdministrator": limitedAdminSchema,
			"roleAlternatives":     map[string]any{"type": "array", "items": alternativeSchema},
			"deviceGroups":         map[string]any{"type": "array", "items": groupSchema},
			"limitedPeople":        map[string]any{"type": "array", "items": limitedPersonSchema},
			"dormantLimits":        map[string]any{"type": "array", "items": dormantSchema},
			"missingWinners":       map[string]any{"type": "array", "items": missingWinnerSchema},
			"mappings":             map[string]any{"type": "array", "items": mappingPlanSchema},
			"blockers":             map[string]any{"type": "array", "items": blockerSchema},
		},
	)

	confirmMappingSchema := closedOpenAPIObject([]string{"connectionId", "externalGroupId", "scope"}, map[string]any{
		"connectionId":    uuidSchema,
		"externalGroupId": map[string]any{"type": "string", "minLength": 1},
		"scope":           scopeSchema,
	})
	confirmBodySchema := closedOpenAPIObject([]string{"expectedVersion", "confirmed", "mappings"}, map[string]any{
		"expectedVersion": sha256Schema,
		"confirmed":       map[string]any{"const": true},
		"mappings":        map[string]any{"type": "array", "items": confirmMappingSchema},
	})
	replaceBodySchema := closedOpenAPIObject([]string{"expectedVersion", "userId"}, map[string]any{
		"expectedVersion": sha256Schema,
		"userId":          uuidSchema,
	})

	buildOp := func(description string, body map[string]any) map[string]any {
		parameters := []map[string]any{
			{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
			{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
			{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
		}
		if body != nil {
			parameters = append(parameters, map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}})
		}
		responses := map[string]any{
			"200": map[string]any{"description": "Access upgrade plan projection", "headers": noStoreOpenAPIHeader(), "content": map[string]any{"application/json": map[string]any{"schema": planViewSchema}}},
			"400": map[string]any{"description": "Invalid request"},
			"401": map[string]any{"description": "Unauthorized"},
			"403": map[string]any{"description": "Owner session or Owner full agent credential required; writes require recent identity-provider confirmation"},
			"503": map[string]any{"description": "Unavailable"},
		}
		op := map[string]any{
			"description": description,
			"parameters":  parameters,
			"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
			"responses":   responses,
		}
		addOpenAPIErrorSchemas(op, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "503": "unavailable"})
		if body != nil {
			op["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": body}}}
			responses["403"].(map[string]any)["content"] = map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []any{ownerErrorBodyOpenAPI("forbidden"), ownerErrorBodyOpenAPI(stepUpRequiredCode)}}}}
			conflictSchema := closedOpenAPIObject([]string{"error"}, map[string]any{"error": map[string]any{"enum": []string{"upgrade-plan-stale", "upgrade-plan-conflict"}}})
			responses["409"] = map[string]any{"description": "Stale version, unresolved blocker, unequal scope union, role conflict or directory-controlled subject", "headers": noStoreOpenAPIHeader(), "content": map[string]any{"application/json": map[string]any{"schema": conflictSchema}}}
		}
		return op
	}

	paths[upgradePlanPath] = map[string]any{
		"get": buildOp("Read the release A access upgrade plan, limited people, dormant limits, directory mappings, split conflicts and Limited administrator capability losses. Strictly read-only; Owner or Owner full agent credential only.", nil),
		"put": buildOp("Confirm and save the singleton release A access upgrade plan under lock, recording access.plan.confirmed without changing live roles, scopes or pending decisions. Rejects stale versions, blockers and unequal scope unions.", confirmBodySchema),
	}
	paths[upgradePlanReplacementsPath] = map[string]any{
		"post": buildOp("Create or reuse the exact 37-capability Limited administrator custom role and replace one local limited Admin while retaining their assigned device-group scope (including an empty group set). Refuses directory-controlled subjects, name conflicts, a full role catalogue and stale versions.", replaceBodySchema),
	}
}
