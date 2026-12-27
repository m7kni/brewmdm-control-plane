package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adeprofile"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/aderead"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
)

// ADEProfileService reads Automated Device Enrolment profiles and records the
// changes an administrator asks for. It calls no provider in a request.
type ADEProfileService interface {
	List(context.Context, auth.Session, string) (adeprofile.Page, error)
	Options(context.Context, auth.Session, adesync.Target) (adeprofile.Options, error)
	Releases(context.Context, auth.Session, string) (adeprofile.ReleaseCatalogue, error)
	Retire(context.Context, auth.Session, string) error
	Change(context.Context, auth.Session, uuid.UUID) (adeprofile.ChangeDetail, error)
	Define(context.Context, auth.Session, adeprofile.DefineInput) (adeprofile.Change, error)
	BackupRestoreDestination(context.Context, auth.Session) (string, error)
	Assign(context.Context, auth.Session, adeprofile.AssignInput) (adeprofile.Change, error)
	SetDefault(context.Context, auth.Session, string, *string) (adeprofile.DefaultSelection, error)
}

type ADEProfileRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        ADEProfileService
	ExpectedOrigin string
	Limits         adminapi.Limits
	RequestBytes   int64
}

const (
	adeProfilesPath           = "/api/v1/mdm/ade-profiles"
	adeProfileAssignmentsPath = "/api/v1/mdm/ade-profiles/{recordId}/assignments"
	adeProfileRestorePath     = "/api/v1/mdm/ade-profiles/restore/{changeId}"
	adeProfileDefaultsPath    = "/api/v1/mdm/ade-profile-defaults/{platform}"
	adeProfileOptionsPath     = "/api/v1/mdm/ade-profile-options/{platform}/{release}"
	adeProfileReleasesPath    = "/api/v1/mdm/ade-profile-options/{platform}"
	adeProfileRetirementPath  = "/api/v1/mdm/ade-profiles/{recordId}/retirement"
	adeProfileChangePath      = "/api/v1/mdm/ade-profile-changes/{changeId}"
)

// MountADEProfileRoutes registers browser and full-access credential reads,
// definition, assignment, default selection and retirement. Backup restore
// remains browser-only; token commissioning stays outside this route family.
func MountADEProfileRoutes(router chi.Router, config ADEProfileRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) ||
		config.Limits.CursorUTF8Bytes == 0 || config.Limits.ResponseBytes == 0 || config.Limits.ResponseBytes >= math.MaxInt64 || config.RequestBytes <= 0 {
		return errors.New("complete ADE profile dependencies are required")
	}
	routes := adeProfileRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}, get: mdmDeviceRoutes{config: MDMDeviceRoutesConfig{ExpectedOrigin: config.ExpectedOrigin}}}
	routes.page = adeReadRoutes{config: ADEReadRoutesConfig{ExpectedOrigin: config.ExpectedOrigin, Limits: config.Limits}, get: routes.get}
	router.Method(http.MethodGet, adeProfilesPath, agentOperation{adeprofile.ReadCapability, routes.list})
	router.Method(http.MethodGet, adeProfileOptionsPath, agentOperation{adeprofile.ReadCapability, routes.options})
	router.Method(http.MethodGet, adeProfileReleasesPath, agentOperation{adeprofile.ReadCapability, routes.releases})
	router.Method(http.MethodGet, adeProfileChangePath, agentOperation{adeprofile.ReadCapability, routes.change})
	router.Method(http.MethodPost, adeProfilesPath, agentOperation{adeprofile.WriteCapability, routes.define})
	router.Method(http.MethodPost, adeProfileAssignmentsPath, agentOperation{adeprofile.WriteCapability, routes.assign})
	router.Post(adeProfileRestorePath, routes.restoreBackup)
	router.Method(http.MethodPost, adeProfileDefaultsPath, agentOperation{adeprofile.WriteCapability, routes.setDefault})
	router.Method(http.MethodPost, adeProfileRetirementPath, agentOperation{adeprofile.WriteCapability, routes.retire})
	return nil
}

type adeProfileRoutes struct {
	config  ADEProfileRoutesConfig
	browser ownerEnrollmentRoutes
	get     mdmDeviceRoutes
	page    adeReadRoutes
}

func (r adeProfileRoutes) list(w http.ResponseWriter, req *http.Request) {
	cursor, ok := r.page.cursor(req)
	if !ok {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, req)
	if !ok {
		return
	}
	out, err := r.config.Service.List(req.Context(), session, cursor)
	r.respond(w, http.StatusOK, out, err)
}

func (r adeProfileRoutes) options(w http.ResponseWriter, req *http.Request) {
	target, ok := adeProfileTarget(chi.URLParam(req, "platform"), chi.URLParam(req, "release"))
	if !ok || !r.get.validGET(req) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, req)
	if !ok {
		return
	}
	out, err := r.config.Service.Options(req.Context(), session, target)
	r.respond(w, http.StatusOK, out, err)
}

func (r adeProfileRoutes) releases(w http.ResponseWriter, req *http.Request) {
	if !r.get.validGET(req) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, req)
	if !ok {
		return
	}
	out, err := r.config.Service.Releases(req.Context(), session, chi.URLParam(req, "platform"))
	r.respond(w, http.StatusOK, out, err)
}

func (r adeProfileRoutes) change(w http.ResponseWriter, req *http.Request) {
	id := chi.URLParam(req, "changeId")
	if !r.get.validGET(req) || !canonicalid.Valid(id) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, req)
	if !ok {
		return
	}
	out, err := r.config.Service.Change(req.Context(), session, uuid.MustParse(id))
	r.respond(w, http.StatusOK, out, err)
}

// adeProfileDefineBody is the strict definition body. Every boolean is
// required, so none is decided by being left out. A contact field that is
// absent takes the organisation's support contact; null means none.
var adeProfileDefineBody = strictObject{fields: map[string]strictRule{
	"changeId": {kind: strictString}, "platform": {kind: strictString}, "osMajor": {kind: strictNumber}, "osMinor": {kind: strictNumber},
	"profileName": {kind: strictString}, "isSupervised": {kind: strictBoolean}, "isMandatory": {kind: strictBoolean},
	"requireSignIn": {kind: strictBoolean}, "prefillPrimaryAccount": {kind: strictBoolean}, "lockPrimaryAccount": {kind: strictBoolean},
	"isMdmRemovable": {kind: strictBoolean}, "awaitDeviceConfigured": {kind: strictBoolean}, "skipSetupItems": {kind: strictStringArray},
	"autoAdvanceSetup": {kind: strictBoolean}, "language": {kind: strictNullableString}, "region": {kind: strictNullableString},
	"department": {kind: strictNullableString}, "supportEmailAddress": {kind: strictNullableString}, "supportPhoneNumber": {kind: strictNullableString},
}, required: required("changeId", "platform", "osMajor", "osMinor", "profileName", "isSupervised", "isMandatory", "isMdmRemovable", "awaitDeviceConfigured", "skipSetupItems", "department")}

var adeProfileAssignBody = strictObject{fields: map[string]strictRule{
	"changeId": {kind: strictString}, "deviceIds": {kind: strictStringArray},
}, required: required("changeId", "deviceIds")}

var adeProfileDefaultBody = strictObject{fields: map[string]strictRule{
	"profileId": {kind: strictNullableString},
}, required: required("profileId")}

func (r adeProfileRoutes) setDefault(w http.ResponseWriter, req *http.Request) {
	session, fields, ok := r.write(w, req, adeProfileDefaultBody)
	if !ok {
		return
	}
	var profile *string
	if string(fields["profileId"]) != "null" {
		id, valid := decodeJSONString(fields["profileId"])
		decoded, err := aderead.Serial(id)
		if !valid || err != nil || uint64(len(id)) > r.config.Limits.CursorUTF8Bytes {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
		profile = &decoded
	}
	out, err := r.config.Service.SetDefault(req.Context(), session, chi.URLParam(req, "platform"), profile)
	r.respond(w, http.StatusOK, out, err)
}

func (r adeProfileRoutes) define(w http.ResponseWriter, req *http.Request) {
	session, fields, ok := r.write(w, req, adeProfileDefineBody)
	if !ok {
		return
	}
	input, ok := decodeADEProfileDefinition(fields)
	if !ok {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	out, err := r.config.Service.Define(req.Context(), session, input)
	r.respond(w, http.StatusAccepted, out, err)
}

func (r adeProfileRoutes) retire(w http.ResponseWriter, req *http.Request) {
	selector := chi.URLParam(req, "recordId")
	profile, err := aderead.Serial(selector)
	if err != nil || uint64(len(selector)) > r.config.Limits.CursorUTF8Bytes {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, _, ok := r.write(w, req, strictObject{fields: map[string]strictRule{}})
	if !ok {
		return
	}
	if err = r.config.Service.Retire(req.Context(), session, profile); err != nil {
		r.respond(w, http.StatusNoContent, nil, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (r adeProfileRoutes) assign(w http.ResponseWriter, req *http.Request) {
	profile, err := aderead.Serial(chi.URLParam(req, "recordId"))
	if err != nil || uint64(len(chi.URLParam(req, "recordId"))) > r.config.Limits.CursorUTF8Bytes {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, fields, ok := r.write(w, req, adeProfileAssignBody)
	if !ok {
		return
	}
	change, changeOK := decodeCanonicalUUID(fields["changeId"])
	ids, idsOK := decodeJSONStringArray(fields["deviceIds"])
	if !changeOK || !idsOK {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	serials := make([]string, 0, len(ids))
	for _, id := range ids {
		serial, err := aderead.Serial(id)
		if err != nil {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
		serials = append(serials, serial)
	}
	out, err := r.config.Service.Assign(req.Context(), session, adeprofile.AssignInput{ChangeID: uuid.MustParse(change), ProfileUUID: profile, Serials: serials})
	r.respond(w, http.StatusAccepted, out, err)
}

// write checks the request's transport, the caller and the strict
// body, in that order. The change identifier in the body makes a repeat safe,
// so no Idempotency-Key is accepted.
func (r adeProfileRoutes) write(w http.ResponseWriter, req *http.Request, body strictObject) (auth.Session, map[string]json.RawMessage, bool) {
	if req.URL == nil || req.URL.RawQuery != "" || req.URL.ForceQuery || headerPresent(req, "Content-Encoding") || headerPresent(req, "Idempotency-Key") || !r.browser.validSchemaRequest(req) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, nil, false
	}
	session, ok := r.browser.authorizeRequest(w, req)
	if !ok {
		return auth.Session{}, nil, false
	}
	fields, ok := readStrictBody(w, req, body, r.config.RequestBytes)
	return session, fields, ok
}

func decodeADEProfileDefinition(fields map[string]json.RawMessage) (adeprofile.DefineInput, bool) {
	input := adeprofile.DefineInput{}
	change, ok := decodeCanonicalUUID(fields["changeId"])
	if !ok {
		return input, false
	}
	input.ChangeID = uuid.MustParse(change)
	platform, ok := decodeJSONString(fields["platform"])
	if !ok || json.Unmarshal(fields["osMajor"], &input.Target.Major) != nil || json.Unmarshal(fields["osMinor"], &input.Target.Minor) != nil {
		return input, false
	}
	input.Target.Platform = platform
	if input.Profile.ProfileName, ok = decodeJSONString(fields["profileName"]); !ok {
		return input, false
	}
	for name, target := range map[string]*bool{
		"isSupervised": &input.Profile.IsSupervised, "isMandatory": &input.Profile.IsMandatory,
		"isMdmRemovable": &input.Profile.IsMDMRemovable, "awaitDeviceConfigured": &input.Profile.AwaitDeviceConfigured,
	} {
		if json.Unmarshal(fields[name], target) != nil {
			return input, false
		}
	}
	for name, target := range map[string]*bool{"requireSignIn": &input.RequireSignIn, "prefillPrimaryAccount": &input.PrefillPrimaryAccount, "lockPrimaryAccount": &input.LockPrimaryAccount} {
		if raw, ok := fields[name]; ok && json.Unmarshal(raw, target) != nil {
			return input, false
		}
	}
	if raw, present := fields["autoAdvanceSetup"]; present {
		if json.Unmarshal(raw, &input.Profile.AutoAdvanceSetup) != nil {
			return input, false
		}
	}
	for name, target := range map[string]**string{"language": &input.Profile.Language, "region": &input.Profile.Region} {
		if raw, present := fields[name]; present {
			if *target, ok = decodeADEProfileText(raw); !ok {
				return input, false
			}
		}
	}
	if input.Profile.SkipSetupItems, ok = decodeJSONStringArray(fields["skipSetupItems"]); !ok {
		return input, false
	}
	if input.Profile.Department, ok = decodeADEProfileText(fields["department"]); !ok {
		return input, false
	}
	for _, field := range adesync.ContactFields {
		name, target := "supportEmailAddress", &input.Profile.SupportEmailAddress
		if field == "support_phone_number" {
			name, target = "supportPhoneNumber", &input.Profile.SupportPhoneNumber
		}
		raw, stated := fields[name]
		if !stated {
			input.OmittedContact = append(input.OmittedContact, field)
			continue
		}
		if *target, ok = decodeADEProfileText(raw); !ok {
			return input, false
		}
	}
	return input, true
}

// decodeADEProfileText reads a nullable text field. Null and empty both mean
// the profile carries no value.
func decodeADEProfileText(raw json.RawMessage) (*string, bool) {
	if string(raw) == "null" {
		return nil, true
	}
	value, ok := decodeJSONString(raw)
	if !ok {
		return nil, false
	}
	if value == "" {
		return nil, true
	}
	return &value, true
}

// adeProfileTarget reads a platform and a canonical major.minor release. The
// service decides which of them a profile may name.
func adeProfileTarget(platform, release string) (adesync.Target, bool) {
	major, minor, ok := strings.Cut(release, ".")
	if !ok {
		return adesync.Target{}, false
	}
	m, e1 := strconv.Atoi(major)
	n, e2 := strconv.Atoi(minor)
	if e1 != nil || e2 != nil || strconv.Itoa(m) != major || strconv.Itoa(n) != minor {
		return adesync.Target{}, false
	}
	return adesync.Target{Platform: platform, Major: m, Minor: n}, true
}

// The reasons below are fixed and name nothing from the request or Apple.
func (r adeProfileRoutes) respond(w http.ResponseWriter, status int, out any, err error) {
	refuse := func(status int, code, cause, parameter string) {
		body := map[string]any{"error": code, "cause": cause, "retryable": false, "requestId": ensureRequestID(w)}
		if parameter != "" {
			body["parameter"] = parameter
		}
		writeNoStoreJSON(w, status, body)
	}
	if codeownership.WriteConflict(w, err) {
		return
	}
	switch {
	case err == nil:
	case errors.Is(err, adeprofile.ErrNonRemovableUnsupervised):
		refuse(http.StatusBadRequest, "invalid-request", "A management profile that people cannot remove needs supervision turned on.", "isMdmRemovable")
		return
	case errors.Is(err, adeprofile.ErrInvalid):
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	case errors.Is(err, adeprofile.ErrForbidden):
		writeFailure(w, FailureSet{Authorization: err})
		return
	case errors.Is(err, adeprofile.ErrNotFound):
		writeFailure(w, FailureSet{Resource: err})
		return
	case errors.Is(err, adeprofile.ErrNoToken):
		refuse(http.StatusConflict, "invalid-state", "No Automated Device Enrolment server token is stored, so there is no account to change.", "")
		return
	case errors.Is(err, adeprofile.ErrBusy):
		refuse(http.StatusConflict, "invalid-state", "Another profile change is still in progress. Wait for its result, then try again.", "")
		return
	case errors.Is(err, adeprofile.ErrConflict):
		refuse(http.StatusConflict, "invalid-state", "This request was already used for a different change. Start again.", "")
		return
	case errors.Is(err, adeprofile.ErrProfileIsDefault):
		refuse(http.StatusConflict, "invalid-state", "Clear the platform default before retiring this profile.", "")
		return
	case errors.Is(err, adeprofile.ErrProfileInUse):
		refuse(http.StatusConflict, "invalid-state", "Devices still use this profile, or an assignment has not been settled. The profile was not retired.", "")
		return
	case errors.Is(err, adeprofile.ErrUnknownDevice):
		refuse(http.StatusConflict, "invalid-state", "A selected device is no longer in the last device sync. Refresh the list and select again.", "")
		return
	default:
		writeFailure(w, FailureSet{Dependency: adeprofile.ErrUnavailable})
		return
	}
	body, err := json.Marshal(out)
	if err != nil || uint64(len(body)) > r.config.Limits.ResponseBytes {
		writeFailure(w, FailureSet{Dependency: adeprofile.ErrUnavailable})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

var _ ADEProfileService = (*adeprofile.Service)(nil)

func addADEProfileOpenAPI(document map[string]any) {
	_, schemas := openAPIComponents(document)
	paths, ok := document["paths"].(map[string]any)
	limits, err := adminapi.LimitsV1()
	if !ok || err != nil {
		return
	}
	bounds, err := adeprofile.LimitsV1()
	if err != nil {
		return
	}
	text := map[string]any{"type": "string"}
	boolean := map[string]any{"type": "boolean"}
	id := map[string]any{"type": "string", "format": "uuid"}
	timestamp := map[string]any{"type": "string", "format": "date-time"}
	count := map[string]any{"type": "integer", "minimum": 0}
	recordID := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]+$", "maxLength": limits.CursorUTF8Bytes, "description": "Canonical unpadded base64url of the profile identifier or device serial."}
	enum := func(values ...string) map[string]any { return map[string]any{"type": "string", "enum": values} }
	nullable := func(value map[string]any) map[string]any {
		return map[string]any{"oneOf": []any{value, map[string]any{"type": "null"}}}
	}
	list := func(items map[string]any) map[string]any { return map[string]any{"type": "array", "items": items} }
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	platform := enum("macos", "ios", "ipados")
	definition := map[string]any{
		"platform": platform, "osMajor": map[string]any{"type": "integer", "minimum": 1}, "osMinor": count,
		"requireSignIn": boolean, "prefillPrimaryAccount": boolean, "lockPrimaryAccount": boolean,
		"profileName": text, "isSupervised": boolean, "isMandatory": boolean, "isMdmRemovable": boolean, "awaitDeviceConfigured": boolean,
		"autoAdvanceSetup": boolean, "language": nullable(text), "region": nullable(text),
		"skipSetupItems": list(text), "department": nullable(text), "supportEmailAddress": nullable(text), "supportPhoneNumber": nullable(text),
	}
	definitionKeys := []string{"platform", "osMajor", "osMinor", "profileName", "isSupervised", "isMandatory", "isMdmRemovable", "awaitDeviceConfigured", "skipSetupItems", "department"}
	with := func(base, extra map[string]any) map[string]any {
		out := make(map[string]any, len(base)+len(extra))
		for key, value := range base {
			out[key] = value
		}
		for key, value := range extra {
			out[key] = value
		}
		return out
	}
	schemas["ADEProfile"] = closedOpenAPIObject(append([]string{"id", "profileUuid", "definedHere", "observedDevices", "supportEmailAddress", "supportPhoneNumber"}, definitionKeys...),
		with(definition, map[string]any{"id": recordID, "profileUuid": text, "definedHere": boolean, "isDefault": boolean, "observedDevices": count, "retired": boolean, "defaultOwnership": codeOwnershipMetadataSchema(), "defaultOwnershipResourceId": text}))
	schemas["ADEProfileUnmatched"] = closedOpenAPIObject([]string{"profileUuid", "observedDevices"}, map[string]any{"profileUuid": text, "observedDevices": count})
	outcomes := enum(adeprofile.OutcomePending, adeprofile.OutcomeCompleted, adeprofile.OutcomePartial, adeprofile.OutcomeRefused, adeprofile.OutcomeUnknown)
	changeKeys := []string{"id", "kind", "profileUuid", "profileName", "outcome", "started", "cause", "deviceCount", "assignedCount", "readback", "requestedAt", "resolvedAt"}
	change := map[string]any{
		"id": id, "kind": enum(adeprofile.KindDefine, adeprofile.KindAssign), "profileUuid": nullable(text), "profileName": nullable(text),
		"outcome": outcomes, "started": boolean, "automatic": boolean, "cause": nullable(enum(adeprofile.Causes()...)), "deviceCount": count, "assignedCount": nullable(count),
		"readback":    nullable(closedOpenAPIObject([]string{"current", "notCurrent"}, map[string]any{"current": count, "notCurrent": count})),
		"requestedAt": timestamp, "resolvedAt": nullable(timestamp),
	}
	schemas["ADEProfileChange"] = closedOpenAPIObject(changeKeys, change)
	device := closedOpenAPIObject([]string{"id", "serial", "result", "observedProfileUuid", "observedProfileStatus", "unansweredRequest"}, map[string]any{
		"id": recordID, "serial": text, "result": nullable(enum(adeprofile.Results()...)), "observedProfileUuid": nullable(text),
		"observedProfileStatus": nullable(enum("empty", "assigned", "pushed", "removed")), "unansweredRequest": boolean,
	})
	schemas["ADEProfileChangeDetail"] = closedOpenAPIObject(append(append([]string{}, changeKeys...), "devices"), with(change, map[string]any{"devices": list(device)}))
	schemas["ADEProfilePage"] = closedOpenAPIObject([]string{"status", "asOf", "devicesPerAssignment", "profiles", "nextCursor", "unmatched", "changes"}, map[string]any{
		"status": enum("observed", "no-token"), "asOf": timestamp, "devicesPerAssignment": count, "profiles": list(ref("ADEProfile")),
		"nextCursor": nullable(recordID), "unmatched": list(ref("ADEProfileUnmatched")), "changes": list(ref("ADEProfileChange")),
		"defaultEligibleDevices": closedOpenAPIObject([]string{"macos", "ios", "ipados"}, map[string]any{"macos": count, "ios": count, "ipados": count}),
	})
	schemas["ADEProfileOptions"] = closedOpenAPIObject([]string{"platform", "osMajor", "osMinor", "setupItems"}, map[string]any{
		"platform": platform, "osMajor": count, "osMinor": count, "offersAutoAdvance": boolean,
		"setupItems": list(closedOpenAPIObject([]string{"key", "label", "description"}, map[string]any{"key": text, "label": text, "description": text})),
	})
	schemas["ADEProfileReleaseCatalogue"] = closedOpenAPIObject([]string{"platform", "releases"}, map[string]any{
		"platform": platform, "releases": list(closedOpenAPIObject([]string{"osMajor", "osMinor"}, map[string]any{"osMajor": count, "osMinor": count})),
	})
	operation := func(summary, description, status, schema string, parameters []map[string]any) map[string]any {
		responses := map[string]any{status: map[string]any{"description": "Success", "headers": map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}}, "content": map[string]any{"application/json": map[string]any{"schema": ref(schema)}}}}
		codes := map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "503": "unavailable"}
		described := map[string]string{"400": "Invalid request or definition", "401": "Unauthorized", "403": "Forbidden", "404": "Record not found", "503": "Storage unavailable or bounded response exceeded"}
		switch {
		case schema == "ADEProfileDefaultSelection":
			codes["409"] = "invalid-state"
			described["409"] = "No stored token"
		case status == "204":
			delete(responses[status].(map[string]any), "content")
			codes["409"] = "invalid-state"
			described["409"] = "No stored token, a configured default, or a profile in use"
		case status == "202":
			codes["409"] = "invalid-state"
			described["409"] = "No stored token, a change in progress, a reused change identifier, or a device the last sync does not hold"
		}
		for code, value := range described {
			responses[code] = map[string]any{"description": value}
		}
		headers := []map[string]any{{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": text}, {"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}}, {"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}}}
		value := map[string]any{"summary": summary, "description": description, "security": []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}, "parameters": append(headers, parameters...), "responses": responses}
		addOpenAPIErrorSchemas(value, codes)
		return value
	}
	body := func(value map[string]any, schema map[string]any) map[string]any {
		value["parameters"] = browserSessionParameters(value["parameters"], true)
		value["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
		return value
	}
	parameter := func(name string, schema map[string]any) map[string]any {
		return map[string]any{"name": name, "in": "path", "required": true, "schema": schema}
	}
	paths[adeProfilesPath] = map[string]any{
		"get": operation("List Automated Device Enrolment profiles, observed profiles defined elsewhere and recent changes",
			"fleet.read. One read-only snapshot of local records: no provider call. observedDevices counts devices whose last sync reported the profile assigned or pushed. defaultEligibleDevices counts the devices a new default could queue by platform at this snapshot. Unmatched profiles and changes come with the first page only.",
			"200", "ADEProfilePage", []map[string]any{{"name": "cursor", "in": "query", "required": false, "schema": recordID}}),
		"post": body(operation("Request a new Automated Device Enrolment profile",
			"mdm.ade.manage in a live browser session or through a full-access Owner or Admin agent credential. Records a pending change with its audit event and answers at once. A worker then defines the profile at Apple, after checking the authority and the account again. The profile URL is the server's own. All four booleans are required. A support contact field that is absent takes the organisation's support contact; null means none. changeId is chosen by the caller: the same request repeated answers the same change. No Idempotency-Key.",
			"202", "ADEProfileChange", nil),
			closedOpenAPIObject(append([]string{"changeId"}, definitionKeys...), with(definition, map[string]any{"changeId": id}))),
	}
	paths[adeProfileAssignmentsPath] = map[string]any{"post": body(operation("Request assignment of a recorded profile to selected devices",
		"Requires mdm.ade.manage in a live browser session or a full-access credential issued by an authorised Owner or Admin. Records a pending change with its devices and audit event and answers at once. A worker then syncs, assigns, and syncs again for the readback. Read the change for the per-device result: only completed means every selected device was accepted, partial means some were, and unknown means an answer was lost and nothing is sent again. No Idempotency-Key.",
		"202", "ADEProfileChange", []map[string]any{parameter("recordId", recordID)}),
		closedOpenAPIObject([]string{"changeId", "deviceIds"}, map[string]any{"changeId": id, "deviceIds": map[string]any{"type": "array", "minItems": 1, "maxItems": bounds.AssignmentDevices, "uniqueItems": true, "items": recordID}}))}
	digest := map[string]any{"type": "string", "pattern": "^[a-f0-9]{64}$"}
	schemas["ADEBackupReview"] = closedOpenAPIObject([]string{"name", "platform", "osMajor", "osMinor", "assignmentCount", "planDigest", "status"}, map[string]any{
		"name": text, "platform": platform, "osMajor": count, "osMinor": count, "assignmentCount": count, "planDigest": digest,
		"status": enum("definition-ready", "assignment-restore-blocked", "retired", "retirement-unknown"),
	})
	backup := map[string]any{"type": "string", "contentMediaType": "application/json", "contentSchema": closedOpenAPIObject([]string{"apiVersion", "kind", "key", "desiredState", "spec"}, map[string]any{
		"apiVersion": enum(fleetconfig.APIVersion), "kind": enum("ADEProfile"), "key": text, "desiredState": enum("present"), "spec": fleetADEProfileSpec(text, text, bounds.AssignmentDevices),
	})}
	restore := operation("Review or restore an ADE profile definition from a fleet backup",
		"Requires mdm.ade.manage. Plan reads but queues nothing. Definitions-only requires the reviewed digest and an explicitly active source definition. The destination writer sets its own enrolment URL. Source provider references and device selection are never applied. Assignment restore is unavailable. No Idempotency-Key.",
		"202", "ADEProfileChange", []map[string]any{parameter("changeId", id), {"name": "Origin", "in": "header", "required": true, "schema": text}})
	responses := restore["responses"].(map[string]any)
	responses["200"] = map[string]any{"description": "Read-only review of the backed-up definition", "headers": map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}}, "content": map[string]any{"application/json": map[string]any{"schema": ref("ADEBackupReview")}}}
	conflict := responses["409"].(map[string]any)
	conflict["description"] = "The review is stale, the definition is not restorable, or the destination writer refused the change."
	conflict["content"] = map[string]any{"application/json": map[string]any{"schema": map[string]any{"oneOf": []any{
		ownerErrorBodyOpenAPI("stale-plan"), ownerErrorBodyOpenAPI("resource-conflict"), ownerErrorBodyOpenAPI("invalid-state"),
	}}}}
	paths[adeProfileRestorePath] = map[string]any{"post": body(restore, map[string]any{"oneOf": []any{
		closedOpenAPIObject([]string{"mode", "resource"}, map[string]any{"mode": enum("plan"), "resource": backup}),
		closedOpenAPIObject([]string{"mode", "resource", "expectedPlanDigest"}, map[string]any{"mode": enum("definitions-only"), "resource": backup, "expectedPlanDigest": digest}),
	}})}
	selection := closedOpenAPIObject([]string{"profileId"}, map[string]any{"profileId": nullable(recordID)})
	schemas["ADEProfileDefaultSelection"] = selection
	paths[adeProfileDefaultsPath] = map[string]any{"post": body(operation("Set or clear the default Automated Device Enrolment profile for a platform",
		"mdm.ade.manage in a live browser session or through a full-access Owner or Admin agent credential. Select an active profile defined here for the named platform, or send null to clear. Queues the default for eligible devices with no profile without replacing existing or pending assignments. No Idempotency-Key.",
		"200", "ADEProfileDefaultSelection", []map[string]any{parameter("platform", platform)}), selection)}
	addCodeOwnedConflict(paths[adeProfileDefaultsPath].(map[string]any)["post"].(map[string]any))
	paths[adeProfileRetirementPath] = map[string]any{"post": body(operation("Retire an unused Automated Device Enrolment profile",
		"Requires mdm.ade.manage in a live browser session or through a full-access Owner or Admin agent credential. Hides a locally defined profile without deleting its history or calling Apple. Clear the platform default before retiring it. A profile in use cannot be retired. A repeat preserves the first retirement and its attribution. No Idempotency-Key.",
		"204", "", []map[string]any{parameter("recordId", recordID)}), closedOpenAPIObject([]string{}, map[string]any{}))}
	paths[adeProfileReleasesPath] = map[string]any{"get": operation("List Setup Assistant releases for a platform",
		"fleet.read. The first entry is the newest supported public release.", "200", "ADEProfileReleaseCatalogue", []map[string]any{parameter("platform", platform)})}
	paths[adeProfileOptionsPath] = map[string]any{"get": operation("List the Setup Assistant panes a profile may skip",
		"fleet.read. The panes the definition service accepts for this platform and major.minor release, with what a person sees when a pane is kept.",
		"200", "ADEProfileOptions", []map[string]any{parameter("platform", platform), parameter("release", map[string]any{"type": "string", "pattern": "^[0-9]+\\.[0-9]+$"})})}
	paths[adeProfileChangePath] = map[string]any{"get": operation("Read one profile change and its selected devices",
		"fleet.read. result is what Apple answered for the device in this change. observedProfileUuid is the profile the last sync reports now. unansweredRequest is true while any assignment request that named the device has no recorded answer.",
		"200", "ADEProfileChangeDetail", []map[string]any{parameter("changeId", id)})}
}
