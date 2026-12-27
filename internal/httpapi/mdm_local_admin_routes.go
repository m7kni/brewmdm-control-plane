package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/localadmin"
)

type MDMLocalAdminRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        *localadmin.Service
	ExpectedOrigin string
}

const (
	mdmLocalAdminPoliciesPath  = "/api/v1/mdm/ade-local-admin-policies"
	mdmLocalAdminPath          = "/api/v1/mdm/enrolments/{enrolmentId}/local-admin"
	mdmLocalAdminRotationsPath = "/api/v1/mdm/enrolments/{enrolmentId}/local-admin/rotations"
	mdmLocalAdminRevealPath    = "/api/v1/mdm/enrolments/{enrolmentId}/local-admin/reveal"
)

// MountMDMLocalAdminRoutes registers the value-free ADE managed administrator
// policy read, the Owner policy save, the value-free per-enrolment custody
// status, and the password rotation and reveal routes. Password actions use
// the device-secrets tier and fresh browser proof, or the existing Owner or Admin agent
// grant. Authority is rechecked in the transaction; reveal is never cached.
func MountMDMLocalAdminRoutes(router chi.Router, config MDMLocalAdminRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("MDM local administrator routes require browser dependencies and HTTPS origin")
	}
	browser := ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}
	policies := func(writer http.ResponseWriter, request *http.Request) {
		if !validOwnerOrAgentGET(request, config.ExpectedOrigin) {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		session, ok := browser.authorizeRequest(writer, request)
		if !ok {
			return
		}
		result, err := config.Service.ListPolicies(request.Context(), session)
		if err != nil {
			writeLocalAdminFailure(writer, err)
			return
		}
		writeNoStoreJSON(writer, http.StatusOK, result)
	}
	router.Method(http.MethodGet, mdmLocalAdminPoliciesPath, deviceSecretsOperation(localadmin.StatusCapability, policies))
	status := func(writer http.ResponseWriter, request *http.Request) {
		if !validOwnerOrAgentGET(request, config.ExpectedOrigin) {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		id, ok := lostModeEnrolmentID(request)
		if !ok {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		session, ok := browser.authorizeRequest(writer, request)
		if !ok {
			return
		}
		result, err := config.Service.Status(request.Context(), session, id)
		if err != nil {
			writeLocalAdminFailure(writer, err)
			return
		}
		writeNoStoreJSON(writer, http.StatusOK, result)
	}
	router.Method(http.MethodGet, mdmLocalAdminPath, deviceSecretsOperation(localadmin.StatusCapability, status))
	post := func(writer http.ResponseWriter, request *http.Request, idempotent bool) bool {
		if request.URL == nil || request.URL.RawQuery != "" || request.URL.ForceQuery || !browser.validSchemaRequest(request) || headerPresent(request, "Content-Encoding") || !idempotent && headerPresent(request, "Idempotency-Key") {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return false
		}
		return true
	}
	policy := func(writer http.ResponseWriter, request *http.Request) {
		if !post(writer, request, false) {
			return
		}
		fields, ok := browser.strictBody(writer, request, localAdminPolicyBody)
		if !ok {
			return
		}
		key, policy, revision, ok := decodeLocalAdminPolicy(fields)
		if !ok {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		session, ok := browser.authorizeRequest(writer, request)
		if !ok {
			return
		}
		result, err := config.Service.PutPolicy(request.Context(), session, key, policy, revision)
		if err != nil {
			writeLocalAdminFailure(writer, err)
			return
		}
		writeNoStoreJSON(writer, http.StatusOK, result)
	}
	router.Method(http.MethodPost, mdmLocalAdminPoliciesPath, deviceSecretsOperation("", policy))
	rotation := func(writer http.ResponseWriter, request *http.Request) {
		if !post(writer, request, true) {
			return
		}
		id, ok := lostModeEnrolmentID(request)
		if !ok {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		if _, ok = browser.strictBody(writer, request, strictObject{fields: map[string]strictRule{}, required: required()}); !ok {
			return
		}
		key, ok := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
		if !ok || !adminapi.MDMIdempotencyKeyLengthOK(len(key)) {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		session, ok := browser.authorizeRequest(writer, request)
		if !ok {
			return
		}
		result, err := config.Service.RequestRotation(request.Context(), session, id, key)
		if err != nil {
			writeLocalAdminFailure(writer, err)
			return
		}
		writeNoStoreJSON(writer, http.StatusAccepted, result)
	}
	router.Method(http.MethodPost, mdmLocalAdminRotationsPath, deviceSecretsOperation(localadmin.PasswordCapability, rotation))
	reveal := func(writer http.ResponseWriter, request *http.Request) {
		if !post(writer, request, false) {
			return
		}
		id, ok := lostModeEnrolmentID(request)
		if !ok {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		fields, ok := browser.strictBody(writer, request, strictObject{fields: map[string]strictRule{
			"credentialId": {kind: strictString}, "reasonCode": {kind: strictString},
		}, required: required("credentialId", "reasonCode")})
		if !ok {
			return
		}
		credential, credentialOK := decodeCanonicalUUID(fields["credentialId"])
		reason, reasonOK := decodeJSONString(fields["reasonCode"])
		if !credentialOK || !reasonOK || !localadmin.ValidReasonCode(reason) {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		session, ok := browser.authorizeRequest(writer, request)
		if !ok {
			return
		}
		result, err := config.Service.Reveal(request.Context(), session, id, uuid.MustParse(credential), reason)
		if err != nil {
			writeLocalAdminFailure(writer, err)
			return
		}
		writeNoStoreJSON(writer, http.StatusOK, result)
	}
	router.Method(http.MethodPost, mdmLocalAdminRevealPath, deviceSecretsOperation(localadmin.PasswordCapability, reveal))
	return nil
}

// localAdminPolicyBody is the strict policy save body: every field is
// required and none has a default.
var localAdminPolicyBody = strictObject{fields: map[string]strictRule{
	"serverId": {kind: strictString}, "profileUuid": {kind: strictString},
	"adminShortName": {kind: strictString}, "adminFullName": {kind: strictNullableString},
	"adminHidden": {kind: strictBoolean}, "primaryAccount": {kind: strictString},
	"rotationIntervalDays": {kind: strictNumber}, "expectedRevision": {kind: strictNumber},
}, required: required("serverId", "profileUuid", "adminShortName", "adminFullName", "adminHidden", "primaryAccount", "rotationIntervalDays", "expectedRevision")}

// maximumLocalAdminPolicyRevision keeps a revision exact in a browser number.
const maximumLocalAdminPolicyRevision = 1<<53 - 1

// decodeLocalAdminPolicy reads the strict policy body. adminFullName is
// required but may be null; expectedRevision is the revision the Owner's read
// showed (0 when the profile had no policy). There is no default for any
// field.
func decodeLocalAdminPolicy(fields map[string]json.RawMessage) (localadmin.ProfileKey, localadmin.Policy, int64, bool) {
	var key localadmin.ProfileKey
	var policy localadmin.Policy
	var revision int64
	var ok bool
	if key.ServerID, ok = decodeJSONString(fields["serverId"]); !ok {
		return key, policy, 0, false
	}
	if key.ProfileUUID, ok = decodeJSONString(fields["profileUuid"]); !ok {
		return key, policy, 0, false
	}
	if policy.ShortName, ok = decodeJSONString(fields["adminShortName"]); !ok {
		return key, policy, 0, false
	}
	if policy.PrimaryAccount, ok = decodeJSONString(fields["primaryAccount"]); !ok {
		return key, policy, 0, false
	}
	if string(fields["adminFullName"]) != "null" {
		name, ok := decodeJSONString(fields["adminFullName"])
		if !ok {
			return key, policy, 0, false
		}
		policy.FullName = &name
	}
	if json.Unmarshal(fields["adminHidden"], &policy.Hidden) != nil || json.Unmarshal(fields["rotationIntervalDays"], &policy.RotationIntervalDays) != nil {
		return key, policy, 0, false
	}
	if json.Unmarshal(fields["expectedRevision"], &revision) != nil || revision < 0 || revision > maximumLocalAdminPolicyRevision {
		return key, policy, 0, false
	}
	return key, policy, revision, localadmin.ValidPolicy(policy)
}

// Domain errors carry no request or secret values.
func writeLocalAdminFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, localadmin.ErrInvalid), errors.Is(err, localadmin.ErrIneligible):
		writeFailure(writer, FailureSet{Schema: localadmin.ErrInvalid})
	case errors.Is(err, localadmin.ErrForbidden):
		writeFailure(writer, FailureSet{Authorization: localadmin.ErrForbidden})
	case errors.Is(err, localadmin.ErrConflict), errors.Is(err, localadmin.ErrNotFound):
		writeFailure(writer, FailureSet{State: localadmin.ErrConflict})
	default:
		writeFailure(writer, FailureSet{Dependency: errors.New("managed administrator dependency unavailable")})
	}
}

func addMDMLocalAdminOpenAPI(document map[string]any) {
	paths, ok := document["paths"].(map[string]any)
	if !ok {
		return
	}
	enrolment := map[string]any{"name": "enrolmentId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}
	timestamp := map[string]any{"type": []string{"string", "null"}, "format": "date-time"}
	nullableName := map[string]any{"type": []string{"string", "null"}, "minLength": 1, "maxLength": 128}
	primary := map[string]any{"type": "string", "enum": []string{localadmin.PrimaryStandard, localadmin.PrimaryAdministrator}}
	shortName := map[string]any{"type": "string", "pattern": "^[a-z][a-z0-9._-]{0,30}$"}
	days := map[string]any{"type": "integer", "minimum": 1, "maximum": 365}
	policy := closedOpenAPIObject([]string{"adminShortName", "adminFullName", "adminHidden", "primaryAccount", "rotationIntervalDays"}, map[string]any{
		"adminShortName": shortName, "adminFullName": nullableName, "adminHidden": map[string]any{"type": "boolean"}, "primaryAccount": primary, "rotationIntervalDays": days,
	})
	nullablePolicy := map[string]any{"oneOf": []any{policy, map[string]any{"type": "null"}}}
	conflict := closedOpenAPIObject([]string{"enrolmentId", "reason"}, map[string]any{
		"enrolmentId": map[string]any{"type": "string", "format": "uuid"}, "reason": map[string]any{"type": "string", "enum": []string{localadmin.ConflictShortNameExists}},
	})
	revision := map[string]any{"type": "integer", "minimum": 0, "maximum": maximumLocalAdminPolicyRevision}
	profile := closedOpenAPIObject([]string{"serverId", "profileUuid", "profileName", "awaitDeviceConfigured", "policy", "revision", "updatedAt", "conflicts", "lateReleaseCount"}, map[string]any{
		"serverId": map[string]any{"type": "string"}, "profileUuid": map[string]any{"type": "string"}, "profileName": map[string]any{"type": "string"},
		"awaitDeviceConfigured": map[string]any{"type": "boolean"}, "policy": nullablePolicy, "revision": revision, "updatedAt": timestamp,
		"conflicts":        map[string]any{"type": "array", "items": conflict},
		"lateReleaseCount": map[string]any{"type": "integer", "minimum": 0},
	})
	states := []string{localadmin.StatePending, localadmin.StateCurrent, localadmin.StateSuperseded, localadmin.StateFailed, localadmin.StateUncertain}
	credential := closedOpenAPIObject([]string{"credentialId", "operation", "state", "generationCurrent", "revealable", "requestedAt", "resolvedAt"}, map[string]any{
		"credentialId":      map[string]any{"type": "string", "format": "uuid"},
		"operation":         map[string]any{"type": "string", "enum": []string{localadmin.OperationCreate, localadmin.OperationRotate}},
		"state":             map[string]any{"type": "string", "enum": states},
		"generationCurrent": map[string]any{"type": "boolean"}, "revealable": map[string]any{"type": "boolean"},
		"requestedAt": map[string]any{"type": "string", "format": "date-time"}, "resolvedAt": timestamp,
	})
	account := closedOpenAPIObject([]string{"adminShortName", "adminFullName", "adminHidden", "primaryAccount"}, map[string]any{
		"adminShortName": shortName, "adminFullName": nullableName, "adminHidden": map[string]any{"type": "boolean"}, "primaryAccount": primary,
	})
	status := closedOpenAPIObject([]string{"enrolmentId", "account", "currentCredentialId", "rotationDueAt", "rotationDue", "rotationBlockedReason", "credentials"}, map[string]any{
		"enrolmentId":           map[string]any{"type": "string", "format": "uuid"},
		"account":               map[string]any{"oneOf": []any{account, map[string]any{"type": "null"}}},
		"currentCredentialId":   map[string]any{"type": []string{"string", "null"}, "format": "uuid"},
		"rotationDueAt":         timestamp,
		"rotationDue":           map[string]any{"type": "boolean"},
		"rotationBlockedReason": map[string]any{"type": []string{"string", "null"}, "enum": []any{localadmin.BlockedNoManagedAccount, localadmin.BlockedChangeOpen, localadmin.BlockedAccountUnknown, localadmin.BlockedGenerationUnknown, localadmin.BlockedRotationNotConfirmed, nil}},
		"credentials":           map[string]any{"type": "array", "items": credential},
	})
	errorsFor := func(extra map[string]any) map[string]any {
		responses := map[string]any{"400": map[string]any{"description": "Invalid request or ineligible target"}, "401": map[string]any{"description": "Invalid browser session or CSRF"}, "409": map[string]any{"description": "Unknown target or conflicting custody state"}, "503": map[string]any{"description": "Unavailable"}}
		for code, response := range extra {
			responses[code] = response
		}
		return responses
	}
	paths[mdmLocalAdminPoliciesPath] = map[string]any{
		"get": map[string]any{
			"parameters":   browserSessionHeaders(false),
			"summary":      "Read every macOS ADE profile's managed local administrator policy",
			"description":  "Requires a live browser session holding fleet.read and double-submit CSRF. Value-free. Lists every macOS ADE profile, those holding a policy first. A policy always creates one managed local administrator through AccountConfiguration while Setup Assistant awaits configuration, and chooses a standard or administrator primary account and a hidden or visible managed administrator. awaitDeviceConfigured false means the profile cannot take a policy. revision is the policy's revision (0 with no policy); a save names it as expectedRevision. conflicts lists every active enrolment of devices the profile is assigned to whose own UserList answer already reports an account with the managed short name and which got no managed administrator: AccountConfiguration only runs in Setup Assistant, so such a Mac keeps its existing account. lateReleaseCount is how many enrolled Macs of the profile were released from Setup Assistant before the policy existed, counted only on positive evidence in the Mac's current Authenticate generation (a DeviceConfigured queued after that generation began and before the policy's first save, no account created, profile still assigned); it names no Mac and is 0 when the evidence is unknown, older, unassigned or the policy has been revised.",
			"x-capability": string(localadmin.StatusCapability),
			"responses": errorsFor(map[string]any{"200": map[string]any{"description": "Policies", "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"profiles"}, map[string]any{
				"profiles": map[string]any{"type": "array", "items": profile},
			})}}}, "403": map[string]any{"description": "fleet.read required"}}),
		},
		"post": map[string]any{
			"summary":     "Save one macOS ADE profile's managed local administrator policy",
			"description": mdmFreshNativeOwnerOpenAPI + ", double-submit CSRF and canonical same-origin JSON. No field has a default: the operator names the account. The profile must be a macOS profile with await_device_configured. expectedRevision is the revision the administrator's read showed (0 when the profile had no policy); if the stored revision differs, another save came first and this one is refused with 409 and changes nothing. A saved policy has the next revision and applies to AccountConfiguration commands queued afterwards; a queued command keeps the account it was created with. One mdm.local-admin.policy-saved audit event (profile, primary account role, hidden, interval; never the account name) is appended. Idempotency-Key is refused: saving is a replace.",
			"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"serverId", "profileUuid", "adminShortName", "adminFullName", "adminHidden", "primaryAccount", "rotationIntervalDays", "expectedRevision"}, "properties": map[string]any{
				"serverId": map[string]any{"type": "string"}, "profileUuid": map[string]any{"type": "string"}, "adminShortName": shortName, "adminFullName": nullableName,
				"adminHidden": map[string]any{"type": "boolean"}, "primaryAccount": primary, "rotationIntervalDays": days, "expectedRevision": revision,
			}}}}},
			"responses": errorsFor(map[string]any{"200": map[string]any{"description": "Saved policy", "content": map[string]any{"application/json": map[string]any{"schema": profile}}}, "403": map[string]any{"description": "Fresh native Owner or Admin session required"}, "409": map[string]any{"description": "Unknown profile, or expectedRevision is not the stored revision"}}),
		},
	}
	paths[mdmLocalAdminPath] = map[string]any{"get": map[string]any{
		"summary":      "Read the managed local administrator and its password custody for an enrolment's device",
		"description":  "Requires a live browser session holding fleet.read and double-submit CSRF. Never returns a password or hash. Every version described is this enrolment's own. account is the managed administrator and primary account role this enrolment's AccountConfiguration created in the device's current MDM Authenticate generation (a wiped Mac that runs Setup Assistant again gets a new one), else its latest one. currentCredentialId names only a confirmed password in the current generation. credentials lists every version the device holds or may hold (every state but failed), then at most the " + strconv.Itoa(localadmin.MaximumListedFailedVersions) + " newest failed versions, newest first; no history hides the current version. Each custody version is pending until its AccountConfiguration or SetAutoAdminPassword is answered, then current (acknowledged), failed (refused or never sent; the previous version stays current) or uncertain (sent but unanswered; the device may hold it). An acknowledged rotation supersedes every other version; superseded passwords stay revealable because Apple changes only the login password of an administrator that holds a secure token. The server queues rotation at the earlier of the confirmed password's age limit and the first-reveal deadline of any version that may still be the current login password (rotationDueAt). rotationBlockedReason: no-managed-account (MDM never created this administrator; Apple's SetAutoAdminPassword cannot change it), change-open, account-guid-unknown (the device's own DeviceInformation AutoSetupAdminAccounts answer from its current MDM Authenticate generation does not name exactly one account with the managed short name), generation-unknown, rotation-not-confirmed (the Mac refused or did not answer an automatic rotation; manual retry is still available).",
		"x-capability": string(localadmin.StatusCapability),
		"parameters":   browserSessionParameters([]any{enrolment}, false),
		"responses":    errorsFor(map[string]any{"200": map[string]any{"description": "Status", "content": map[string]any{"application/json": map[string]any{"schema": status}}}, "403": map[string]any{"description": "fleet.read required"}}),
	}}
	const passwordAuthority = "Requires device-secrets.reveal (Owner and Admin presets only) and a recent confirmation on the same browser session"
	const passwordRefusal = "Device-secrets authority required. Returns step-up-required when only the browser confirmation is missing or too old."
	paths[mdmLocalAdminRotationsPath] = map[string]any{"post": map[string]any{
		"summary":      "Queue a managed local administrator password rotation",
		"x-capability": string(localadmin.PasswordCapability),
		"description":  passwordAuthority + ", double-submit CSRF and canonical same-origin JSON (an empty object). Queues SetAutoAdminPassword for the administrator this enrolment's AccountConfiguration created, named by the GUID the device itself reported. The server generates and seals the new password; the queued command holds only a sealed placeholder and the salted SHA-512 PBKDF2 hash exists only at delivery. A refused or unanswered rotation leaves the previous version current and revealable. One change may be open per device. 202 means queued, never executed. Idempotency-Key is actor-scoped; equal replay returns the original receipt.",
		"parameters":   []any{enrolment, map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": mdmIdempotencyKeySchema()}},
		"requestBody":  map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{}}}}},
		"responses": errorsFor(map[string]any{"202": map[string]any{"description": "Queued receipt", "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"enrolmentId", "credentialId", "commandUuid", "operation", "state", "requestedAt"}, map[string]any{
			"enrolmentId": map[string]any{"type": "string", "format": "uuid"}, "credentialId": map[string]any{"type": "string", "format": "uuid"}, "commandUuid": map[string]any{"type": "string", "format": "uuid"},
			"operation": map[string]any{"type": "string", "enum": []string{localadmin.OperationRotate}}, "state": map[string]any{"type": "string", "enum": []string{localadmin.StatePending}},
			"requestedAt": map[string]any{"type": "string", "format": "date-time"},
		})}}}, "403": map[string]any{"description": passwordRefusal}}),
	}}
	paths[mdmLocalAdminRevealPath] = map[string]any{"post": map[string]any{
		"summary":      "Reveal one managed local administrator custody version's password",
		"x-capability": string(localadmin.PasswordCapability),
		"description":  passwordAuthority + ", double-submit CSRF and canonical same-origin JSON. Only a version of this enrolment is found through it. Every version except a failed one is revealable, including a superseded one (it may still be the secure-token password) and one from an earlier MDM Authenticate generation (generationCurrent false). One mdm.local-admin.password-revealed audit event (version id, state, reason code, never the password) is appended in the reveal transaction; if it cannot be written the reveal fails and returns nothing. Response is Cache-Control: no-store.",
		"parameters":   []any{enrolment},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"credentialId", "reasonCode"}, "properties": map[string]any{
			"credentialId": map[string]any{"type": "string", "format": "uuid"}, "reasonCode": map[string]any{"type": "string", "enum": audit.MDMSecretRevealReasonCodes},
		}}}}},
		"responses": errorsFor(map[string]any{"200": map[string]any{"description": "The password", "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"enrolmentId", "credentialId", "adminShortName", "password", "state", "generationCurrent"}, map[string]any{
			"enrolmentId": map[string]any{"type": "string", "format": "uuid"}, "credentialId": map[string]any{"type": "string", "format": "uuid"}, "adminShortName": shortName,
			"password": map[string]any{"type": "string", "minLength": 1, "maxLength": 64}, "state": map[string]any{"type": "string", "enum": []string{localadmin.StatePending, localadmin.StateCurrent, localadmin.StateUncertain, localadmin.StateSuperseded}},
			"generationCurrent": map[string]any{"type": "boolean"},
		})}}}, "403": map[string]any{"description": passwordRefusal}}),
	}}
}
