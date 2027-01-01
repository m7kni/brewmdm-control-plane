package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/custompref"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault/rotation"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

// MDMProfileService performs fresh OperationsCreate authority checks in its
// storage transaction. The route establishes only the browser session, CSRF,
// origin and request-shape boundary before dispatch.
type MDMProfileService interface {
	Upload(context.Context, auth.Session, string, []byte, string) (profiles.Delivery, error)
	Remove(context.Context, auth.Session, string, string, string) (profiles.Removal, error)
	ListForEnrolment(context.Context, auth.Session, string) ([]profiles.Delivery, error)
}

type mdmProfileImportService interface {
	Import(context.Context, auth.Session, []byte, string) (profiles.LibraryImport, error)
}

// mdmProfileReplaceService stores a new revision of a library profile.
type mdmProfileReplaceService interface {
	Replace(context.Context, auth.Session, string, []byte, int, bool, string) (profiles.LibraryReplacement, error)
}

// mdmProfileFormRevisionService stores a server-rendered form revision or
// local group copy of a library profile.
type mdmProfileFormRevisionService interface {
	SaveFormRevision(context.Context, auth.Session, string, profiles.FormRevisionRequest, string) (profiles.FormRevisionResult, error)
}

type mdmFileVaultEditorService interface {
	FileVaultAnomalies(context.Context, auth.Session, string) (profiles.FileVaultAnomalies, error)
	FileVaultEditorSchema(context.Context, auth.Session, string) (map[string]any, error)
	SaveFileVaultEditor(context.Context, auth.Session, profiles.FileVaultEditorSaveRequest, string) (profiles.FileVaultEditorSaveResponse, error)
	GetFileVaultEditor(context.Context, auth.Session, string) (profiles.FileVaultEditorDocument, error)
}

// mdmFileVaultRotationScheduleService sets the scheduled key rotation
// interval of one FileVault document (BMC-0385).
type mdmFileVaultRotationScheduleService interface {
	SetFileVaultRotationSchedule(context.Context, auth.Session, string, *int) (profiles.FileVaultRotationSchedule, error)
}

type mdmProfileEditorService interface {
	PPPCEditorSchema(context.Context, auth.Session, string) (profiles.PPPCEditorSchemaResponse, error)
	SavePPPCEditor(context.Context, auth.Session, profiles.PPPCEditorSaveRequest, string) (profiles.PPPCEditorSaveResponse, error)
	GetPPPCEditor(context.Context, auth.Session, string) (profiles.PPPCEditorDocument, error)
}

type mdmSystemExtensionsEditorService interface {
	SystemExtensionsEditorSchema(context.Context, auth.Session, string) (profiles.SystemExtensionsEditorSchemaResponse, error)
	SaveSystemExtensionsEditor(context.Context, auth.Session, profiles.SystemExtensionsEditorSaveRequest, string) (profiles.SystemExtensionsEditorSaveResponse, error)
	GetSystemExtensionsEditor(context.Context, auth.Session, string) (profiles.SystemExtensionsEditorDocument, error)
}

type mdmCustomPreferenceService interface {
	SaveCustomPreference(context.Context, auth.Session, profiles.CustomPreferenceSaveRequest, string) (profiles.CustomPreferenceSaveResponse, error)
}

type MDMProfileRoutesConfig struct {
	Sessions               OwnerEnrollmentSessions
	Service                MDMProfileService
	ExpectedOrigin         string
	UploadBytes            uint64
	FileVaultPool          *pgxpool.Pool
	FileVaultEscrowEnabled bool
}

func MountMDMProfileRoutes(router chi.Router, config MDMProfileRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) || config.UploadBytes == 0 || config.UploadBytes > 16<<20 {
		return errors.New("MDM profile routes require browser dependencies and a bounded upload")
	}
	routes := mdmProfileRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodPost, "/api/v1/mdm/profiles", agentOperation{authz.OperationsCreate, routes.upload})
	router.Method(http.MethodPost, "/api/v1/mdm/profiles/removals", agentOperation{authz.OperationsCreate, routes.remove})
	router.Method(http.MethodPost, mdmProfileLibraryRevisionsPath, agentOperation{authz.OperationsCreate, routes.replaceLibraryProfile})
	router.Method(http.MethodPost, mdmProfileLibraryFormRevisionsPath, agentOperation{authz.OperationsCreate, routes.saveLibraryFormRevision})
	router.Method(http.MethodGet, "/api/v1/mdm/profiles/enrolments/{enrolmentId}", agentOperation{authz.OperationsRead, routes.list})
	router.Method(http.MethodGet, mdmAssignmentDownloadPath, agentOperation{authz.OperationsRead, routes.downloadAssignment})
	router.Method(http.MethodGet, mdmProfileDownloadPath, agentOperation{authz.OperationsRead, routes.downloadDelivery})
	router.Method(http.MethodGet, mdmSavedProfileDownloadPath, agentOperation{authz.OperationsRead, routes.downloadSavedProfile})
	router.Method(http.MethodPost, mdmProfileBackupRestorePath, agentOperation{authz.OperationsCreate, routes.restoreProfileBackup})
	router.Method(http.MethodGet, mdmProfileDeliveryIssuesPath, agentOperation{authz.OperationsRead, routes.deliveryIssues})
	router.Method(http.MethodPost, mdmProfileDeliveryRetryPath, agentOperation{authz.OperationsCreate, routes.retryDelivery})
	if config.FileVaultEscrowEnabled && config.FileVaultPool != nil {
		router.Method(http.MethodPost, "/api/v1/mdm/filevault/devices/{deviceChannelId}/anomalies/{anomalyAuditId}/resolve", agentOperation{"", routes.resolveFileVaultAnomaly})
		router.Method(http.MethodPost, mdmFileVaultRotationPath, deviceSecretsOperation("", routes.requestFileVaultRotation))
	}
	if _, ok := config.Service.(mdmFileVaultEditorService); ok && config.FileVaultEscrowEnabled {
		router.Method(http.MethodGet, "/api/v1/mdm/profile-editors/filevault/schema", agentOperation{authz.OperationsRead, routes.fileVaultSchema})
		router.Method(http.MethodGet, "/api/v1/mdm/filevault/enrolments/{enrolmentId}/anomalies", agentOperation{authz.OperationsRead, routes.fileVaultAnomalies})
		router.Method(http.MethodGet, "/api/v1/mdm/profile-editors/filevault/{documentId}", agentOperation{authz.OperationsRead, routes.fileVaultDocument})
		routes.mountEditorRevisionDownload(router, mdmFileVaultRevisionDownloadPath, "filevault")
		router.Method(http.MethodPost, "/api/v1/mdm/profile-editors/filevault", agentOperation{authz.OperationsCreate, routes.saveFileVaultEditor})
		if _, ok := config.Service.(mdmFileVaultRotationScheduleService); ok {
			router.Method(http.MethodPut, mdmFileVaultRotationSchedulePath, agentOperation{authz.OperationsCreate, routes.setFileVaultRotationSchedule})
		}
	}
	if _, ok := config.Service.(mdmProfileEditorService); ok {
		router.Method(http.MethodGet, mdmPPPCEditorPath+"/schema", agentOperation{authz.OperationsRead, routes.editorSchema})
		router.Method(http.MethodGet, mdmPPPCEditorPath+"/{documentId}", agentOperation{authz.OperationsRead, routes.editorDocument})
		routes.mountEditorRevisionDownload(router, mdmPPPCRevisionDownloadPath, "pppc")
		router.Method(http.MethodPost, mdmPPPCEditorPath, agentOperation{authz.OperationsCreate, routes.saveEditor})
		router.Method(http.MethodPost, mdmPPPCBackupRestorePath, agentOperation{authz.OperationsCreate, routes.restorePPPCBackup})
	}
	if _, ok := config.Service.(mdmSystemExtensionsEditorService); ok {
		router.Method(http.MethodGet, "/api/v1/mdm/profile-editors/sysext/schema", agentOperation{authz.OperationsRead, routes.systemExtensionsEditorSchema})
		router.Method(http.MethodGet, "/api/v1/mdm/profile-editors/sysext/{documentId}", agentOperation{authz.OperationsRead, routes.systemExtensionsEditorDocument})
		routes.mountEditorRevisionDownload(router, mdmSystemExtensionsRevisionDownloadPath, "sysext")
		router.Method(http.MethodPost, "/api/v1/mdm/profile-editors/sysext", agentOperation{authz.OperationsCreate, routes.saveSystemExtensionsEditor})
	}
	if _, ok := config.Service.(mdmCustomPreferenceService); ok {
		router.Method(http.MethodPost, "/api/v1/mdm/profile-editors/custom-preferences", agentOperation{authz.OperationsCreate, routes.saveCustomPreference})
	}
	return nil
}

const (
	mdmPPPCEditorPath                  = "/api/v1/mdm/profile-editors/pppc"
	mdmProfileLibraryRevisionsPath     = "/api/v1/mdm/profiles/library/{profileId}/revisions"
	mdmProfileLibraryFormRevisionsPath = "/api/v1/mdm/profiles/library/{profileId}/form-revisions"
	rawCompiledProfileCause            = "server-compiled-profile"
	payloadEnabledCause                = "payload-enabled-not-true"
	reservedPatcherDomainCause         = "reserved-patcher-domain"
	reservedPatcherDomainGuidance      = "Open Software > Third-Party-Patcher to change App Auto-Patch settings."
)

type mdmProfileRoutes struct {
	config  MDMProfileRoutesConfig
	browser ownerEnrollmentRoutes
}

var mdmProfileUploadSchema = strictObject{fields: map[string]strictRule{
	"presentation": {kind: strictString},
	"visibleName":  {kind: strictString},
	"profile":      {kind: strictString},
	"enrolmentId":  {kind: strictString},
}, required: required("profile")}

// A replacement names no target and has no default distribution: reinstall
// must be chosen explicitly.
var mdmProfileLibraryRevisionSchema = strictObject{fields: map[string]strictRule{
	"restoreProfileId": {kind: strictString},
	"profile":          {kind: strictString},
	"expectedRevision": {kind: strictNumber},
	"reinstall":        {kind: strictBoolean},
}, required: required("expectedRevision", "reinstall")}

var mdmProfileFormRevisionSettingsSchema = strictObject{fields: map[string]strictRule{
	"displayName":  {kind: strictString},
	"payloadType":  {kind: strictString},
	"payloadScope": {kind: strictString},
	"payload":      {kind: strictJSONObject},
}, required: required("displayName", "payloadType", "payload")}

var mdmProfileLibraryFormRevisionSchema = strictObject{fields: map[string]strictRule{
	"expectedRevision": {kind: strictNumber},
	"settings":         {kind: strictObjectKind, object: mdmProfileFormRevisionSettingsSchema},
	"reinstall":        {kind: strictBoolean},
	"groupIds":         {kind: strictStringArray},
	"copy":             {kind: strictBoolean},
}, required: required("expectedRevision", "settings", "reinstall", "groupIds", "copy")}

var mdmProfileRemovalSchema = strictObject{fields: map[string]strictRule{
	"enrolmentId":       {kind: strictString},
	"payloadIdentifier": {kind: strictString},
}, required: required("enrolmentId", "payloadIdentifier")}

var mdmFileVaultEditorSaveSchema = strictObject{fields: map[string]strictRule{
	"documentId": {kind: strictNullableString}, "enrolmentId": {kind: strictString}, "displayName": {kind: strictString}, "profileIdentifier": {kind: strictString}, "payload": {kind: strictJSONObject},
}, required: required("enrolmentId", "displayName", "profileIdentifier", "payload")}

// An omitted interval clears the schedule.
var mdmFileVaultRotationScheduleSchema = strictObject{fields: map[string]strictRule{
	"intervalMonths": {kind: strictNumber},
}}

var mdmCustomPreferenceSaveSchema = strictObject{fields: map[string]strictRule{
	"enrolmentId": {kind: strictString}, "displayName": {kind: strictString}, "profileIdentifier": {kind: strictString},
	"domain": {kind: strictString}, "values": {kind: strictJSONObject}, "valueTypes": {kind: strictJSONObject},
}, required: required("enrolmentId", "displayName", "profileIdentifier", "domain", "values")}

var mdmFileVaultResolutionSchema = strictObject{fields: map[string]strictRule{
	"heldCount": {kind: strictNumber},
}, required: required("heldCount")}

var mdmPPPCEditorSaveSchema = strictObject{fields: map[string]strictRule{
	"documentId": {kind: strictNullableString}, "enrolmentId": {kind: strictString},
	"displayName": {kind: strictString}, "profileIdentifier": {kind: strictString},
	"payload": {kind: strictJSONObject},
}, required: required("enrolmentId", "displayName", "profileIdentifier", "payload")}

func (routes mdmProfileRoutes) editorSchema(writer http.ResponseWriter, request *http.Request) {
	if !routes.validRead(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	enrolmentID, ok := optionalEditorSchemaEnrolmentID(request)
	if !ok {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.(mdmProfileEditorService).PPPCEditorSchema(request.Context(), session, enrolmentID)
	if err != nil {
		routes.writeFailure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}

func optionalEditorSchemaEnrolmentID(request *http.Request) (string, bool) {
	if request.URL.ForceQuery {
		return "", false
	}
	values := request.URL.Query()
	if len(values) == 0 {
		return "", true
	}
	if len(values) != 1 || len(values["enrolmentId"]) != 1 || !canonicalid.Valid(values.Get("enrolmentId")) {
		return "", false
	}
	return values.Get("enrolmentId"), true
}

func (routes mdmProfileRoutes) editorDocument(writer http.ResponseWriter, request *http.Request) {
	if request.URL.RawQuery != "" || !routes.validRead(request) || !canonicalid.Valid(chi.URLParam(request, "documentId")) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.(mdmProfileEditorService).GetPPPCEditor(request.Context(), session, chi.URLParam(request, "documentId"))
	if err != nil {
		if errors.Is(err, profiles.ErrNotFound) {
			writeFailure(writer, FailureSet{Resource: err})
			return
		}
		routes.writeFailure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]profiles.PPPCEditorDocument{"document": result})
}

func (routes mdmProfileRoutes) saveEditor(writer http.ResponseWriter, request *http.Request) {
	if !routes.validMutation(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.browser.strictBody(writer, request, mdmPPPCEditorSaveSchema)
	if !ok {
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	var input profiles.PPPCEditorSaveRequest
	if raw, exists := fields["documentId"]; exists && string(raw) != "null" {
		value, valid := decodeJSONString(raw)
		if !valid {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		input.DocumentID = value
	}
	input.EnrolmentID, _ = decodeJSONString(fields["enrolmentId"])
	input.DisplayName, _ = decodeJSONString(fields["displayName"])
	input.ProfileIdentifier, _ = decodeJSONString(fields["profileIdentifier"])
	input.Payload = append([]byte(nil), fields["payload"]...)
	// Reuse the MDM JSON boundary's recursive duplicate/Unicode/depth checks;
	// unmarshalling a dynamic object alone silently accepts duplicate keys.
	if !validMDMDeclarationPayloadJSON(input.Payload) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	key, keyOK := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if !keyOK || !adminapi.MDMIdempotencyKeyLengthOK(len(key)) || !canonicalid.Valid(input.EnrolmentID) || !validMDMPayloadIdentifier(input.ProfileIdentifier) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	result, err := routes.config.Service.(mdmProfileEditorService).SavePPPCEditor(request.Context(), session, input, key)
	if err != nil {
		routes.writeFailure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusAccepted, result)
}

func (routes mdmProfileRoutes) fileVaultAnomalies(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" || !routes.validRead(r) || !canonicalid.Valid(chi.URLParam(r, "enrolmentId")) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	result, err := routes.config.Service.(mdmFileVaultEditorService).FileVaultAnomalies(r.Context(), session, chi.URLParam(r, "enrolmentId"))
	if err != nil {
		routes.writeFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, result)
}
func (routes mdmProfileRoutes) fileVaultSchema(w http.ResponseWriter, r *http.Request) {
	if !routes.validRead(r) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	enrolmentID, ok := optionalEditorSchemaEnrolmentID(r)
	if !ok {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	result, err := routes.config.Service.(mdmFileVaultEditorService).FileVaultEditorSchema(r.Context(), session, enrolmentID)
	if err != nil {
		routes.writeFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, result)
}
func (routes mdmProfileRoutes) fileVaultDocument(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" || !routes.validRead(r) || !canonicalid.Valid(chi.URLParam(r, "documentId")) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	result, err := routes.config.Service.(mdmFileVaultEditorService).GetFileVaultEditor(r.Context(), session, chi.URLParam(r, "documentId"))
	if err != nil {
		if errors.Is(err, profiles.ErrNotFound) {
			writeFailure(w, FailureSet{Resource: err})
			return
		}
		routes.writeFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{"document": result})
}
func (routes mdmProfileRoutes) saveFileVaultEditor(w http.ResponseWriter, r *http.Request) {
	if !routes.validMutation(r) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.browser.strictBody(w, r, mdmFileVaultEditorSaveSchema)
	if !ok {
		return
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	var input profiles.FileVaultEditorSaveRequest
	if raw, exists := fields["documentId"]; exists && string(raw) != "null" {
		input.DocumentID, _ = decodeJSONString(raw)
	}
	input.EnrolmentID, _ = decodeJSONString(fields["enrolmentId"])
	input.ProfileIdentifier, _ = decodeJSONString(fields["profileIdentifier"])
	input.DisplayName, _ = decodeJSONString(fields["displayName"])
	input.Payload = append([]byte(nil), fields["payload"]...)
	key, keyOK := exactNonEmptyVisibleHeader(r, "Idempotency-Key")
	if !keyOK || !adminapi.MDMIdempotencyKeyLengthOK(len(key)) || !canonicalid.Valid(input.EnrolmentID) || !validMDMPayloadIdentifier(input.ProfileIdentifier) || !validMDMDeclarationPayloadJSON(input.Payload) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	result, err := routes.config.Service.(mdmFileVaultEditorService).SaveFileVaultEditor(r.Context(), session, input, key)
	if err != nil {
		routes.writeFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusAccepted, result)
}

func (routes mdmProfileRoutes) resolveFileVaultAnomaly(writer http.ResponseWriter, request *http.Request) {
	if !routes.validMutation(request) || len(chi.URLParam(request, "deviceChannelId")) == 0 || len(chi.URLParam(request, "deviceChannelId")) > 255 || !canonicalid.Valid(chi.URLParam(request, "anomalyAuditId")) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.browser.strictBody(writer, request, mdmFileVaultResolutionSchema)
	if !ok {
		return
	}
	var held int
	if err := json.Unmarshal(fields["heldCount"], &held); err != nil || held < 0 || held > 8 {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	owner, sessionID, identityErr := auth.OperationIdentity(session)
	if identityErr != nil {
		writeFailure(writer, FailureSet{Authorization: auth.ErrSessionUnavailable})
		return
	}
	result, err := filevault.ResolveAnomaly(request.Context(), routes.config.FileVaultPool, chi.URLParam(request, "deviceChannelId"), uuid.MustParse(chi.URLParam(request, "anomalyAuditId")), owner, sessionID, held, time.Now().UTC())
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrSessionUnavailable):
			writeFailure(writer, FailureSet{Authorization: err})
		case errors.Is(err, filevault.ErrAnomalyNotOpen), errors.Is(err, filevault.ErrHeldCountChanged):
			writeNoStoreJSON(writer, http.StatusConflict, map[string]string{"error": "invalid-state"})
		default:
			writeFailure(writer, FailureSet{Dependency: err})
		}
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}

// mdmFileVaultRotationPath is the r2.1 section 5.2 step 1 Owner route. It is
// mounted only while the FileVault escrow switch is on.
const mdmFileVaultRotationPath = "/api/v1/mdm/filevault/devices/{deviceChannelId}/recovery-key/rotations"

// requestFileVaultRotation queues one on-demand RotateFileVaultKey as a fresh
// native Owner. The body is the empty object; the response is the value-free
// receipt and never any key material.
func (routes mdmProfileRoutes) requestFileVaultRotation(writer http.ResponseWriter, request *http.Request) {
	device := chi.URLParam(request, "deviceChannelId")
	if !routes.validMutation(request) || len(device) == 0 || len(device) > 255 {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if _, ok := routes.browser.strictBody(writer, request, emptyObject); !ok {
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	owner, sessionID, identityErr := auth.OperationIdentity(session)
	if identityErr != nil {
		writeFailure(writer, FailureSet{Authorization: auth.ErrSessionUnavailable})
		return
	}
	receipt, err := rotation.Request(request.Context(), routes.config.FileVaultPool, routes.config.FileVaultEscrowEnabled, device, owner, sessionID)
	if err != nil {
		switch {
		case errors.Is(err, rotation.ErrForbidden):
			writeFailure(writer, FailureSet{Authorization: rotation.ErrForbidden})
		case errors.Is(err, rotation.ErrNotFound), errors.Is(err, rotation.ErrConflict), errors.Is(err, rotation.ErrIneligible), errors.Is(err, rotation.ErrDisabled):
			writeFailure(writer, FailureSet{State: rotation.ErrConflict})
		default:
			writeFailure(writer, FailureSet{Dependency: errors.New("FileVault rotation dependency unavailable")})
		}
		return
	}
	writeNoStoreJSON(writer, http.StatusAccepted, receipt)
}

// mdmFileVaultRotationSchedulePath is the Owner route that sets the
// scheduled recovery key rotation interval of one FileVault document. It is
// mounted only while the FileVault escrow switch is on.
const mdmFileVaultRotationSchedulePath = "/api/v1/mdm/profile-editors/filevault/{documentId}/rotation-schedule"

// setFileVaultRotationSchedule sets, or with no interval clears, the
// document's rotation interval as a fresh native Owner. It takes no
// Idempotency-Key: setting the same interval again changes nothing.
func (routes mdmProfileRoutes) setFileVaultRotationSchedule(writer http.ResponseWriter, request *http.Request) {
	document := chi.URLParam(request, "documentId")
	if !routes.validMutation(request) || !canonicalid.Valid(document) || headerPresent(request, "Idempotency-Key") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.browser.strictBody(writer, request, mdmFileVaultRotationScheduleSchema)
	if !ok {
		return
	}
	var months *int
	if raw, present := fields["intervalMonths"]; present {
		var value int
		if err := json.Unmarshal(raw, &value); err != nil {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: "intervalMonths"})
			return
		}
		months = &value
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.(mdmFileVaultRotationScheduleService).SetFileVaultRotationSchedule(request.Context(), session, document, months)
	if err != nil {
		routes.writeFailure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}

func (routes mdmProfileRoutes) systemExtensionsEditorSchema(writer http.ResponseWriter, request *http.Request) {
	if !routes.validRead(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	enrolmentID, ok := optionalEditorSchemaEnrolmentID(request)
	if !ok {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.(mdmSystemExtensionsEditorService).SystemExtensionsEditorSchema(request.Context(), session, enrolmentID)
	if err != nil {
		routes.writeFailure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}

func (routes mdmProfileRoutes) systemExtensionsEditorDocument(writer http.ResponseWriter, request *http.Request) {
	if request.URL.RawQuery != "" || !routes.validRead(request) || !canonicalid.Valid(chi.URLParam(request, "documentId")) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.(mdmSystemExtensionsEditorService).GetSystemExtensionsEditor(request.Context(), session, chi.URLParam(request, "documentId"))
	if err != nil {
		if errors.Is(err, profiles.ErrNotFound) {
			writeFailure(writer, FailureSet{Resource: err})
			return
		}
		routes.writeFailure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]profiles.SystemExtensionsEditorDocument{"document": result})
}

func (routes mdmProfileRoutes) saveSystemExtensionsEditor(writer http.ResponseWriter, request *http.Request) {
	if !routes.validMutation(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	// Same closed document envelope and recursive JSON rules as PPPC. Payload
	// type/value/semantic validation and fresh authority remain server-owned.
	fields, ok := routes.browser.strictBody(writer, request, mdmPPPCEditorSaveSchema)
	if !ok {
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	var input profiles.SystemExtensionsEditorSaveRequest
	if raw, exists := fields["documentId"]; exists && string(raw) != "null" {
		value, valid := decodeJSONString(raw)
		if !valid {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		input.DocumentID = value
	}
	input.EnrolmentID, _ = decodeJSONString(fields["enrolmentId"])
	input.DisplayName, _ = decodeJSONString(fields["displayName"])
	input.ProfileIdentifier, _ = decodeJSONString(fields["profileIdentifier"])
	input.Payload = append([]byte(nil), fields["payload"]...)
	if !validMDMDeclarationPayloadJSON(input.Payload) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	key, keyOK := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if !keyOK || !adminapi.MDMIdempotencyKeyLengthOK(len(key)) || !canonicalid.Valid(input.EnrolmentID) || !validMDMPayloadIdentifier(input.ProfileIdentifier) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	result, err := routes.config.Service.(mdmSystemExtensionsEditorService).SaveSystemExtensionsEditor(request.Context(), session, input, key)
	if err != nil {
		routes.writeFailure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusAccepted, result)
}

func (routes mdmProfileRoutes) saveCustomPreference(writer http.ResponseWriter, request *http.Request) {
	if !routes.validMutation(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.browser.strictBody(writer, request, mdmCustomPreferenceSaveSchema)
	if !ok {
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	var input profiles.CustomPreferenceSaveRequest
	input.EnrolmentID, _ = decodeJSONString(fields["enrolmentId"])
	input.DisplayName, _ = decodeJSONString(fields["displayName"])
	input.ProfileIdentifier, _ = decodeJSONString(fields["profileIdentifier"])
	input.Domain, _ = decodeJSONString(fields["domain"])
	input.Values = append([]byte(nil), fields["values"]...)
	input.ValueTypes = append([]byte(nil), fields["valueTypes"]...)
	// The compiler owns type and size checks. Both objects must first pass
	// the shared recursive duplicate-key and Unicode checks.
	if !validMDMDeclarationPayloadJSON(input.Values) || (input.ValueTypes != nil && !validMDMDeclarationPayloadJSON(input.ValueTypes)) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	key, keyOK := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if !keyOK || !adminapi.MDMIdempotencyKeyLengthOK(len(key)) || !canonicalid.Valid(input.EnrolmentID) || !validMDMPayloadIdentifier(input.ProfileIdentifier) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	result, err := routes.config.Service.(mdmCustomPreferenceService).SaveCustomPreference(request.Context(), session, input, key)
	if err != nil {
		routes.writeFailure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusAccepted, result)
}

func (routes mdmProfileRoutes) validRead(request *http.Request) bool {
	return request != nil && emptyBody(request) && !headerPresent(request, "Content-Type") && !headerPresent(request, "Content-Encoding") && ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") && ownerTransportHeader(request, "Sec-Fetch-Mode", "cors")
}

func (routes mdmProfileRoutes) upload(writer http.ResponseWriter, request *http.Request) {
	if !routes.validMutation(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	encodedLimit := base64.StdEncoding.EncodedLen(int(routes.config.UploadBytes)) // #nosec G115 -- route construction bounds UploadBytes to 16 MiB.
	// Keep the ordinary JSON byte budget for syntax, the enrolment ID and
	// whitespace, with a separate allowance for the profile's base64 value.
	bodyLimit := int64(encodedLimit) + int64(browserauth.BrowserAuthOuterIngressBytes)
	fields, ok := readStrictBody(writer, request, mdmProfileUploadSchema, bodyLimit)
	if !ok {
		return
	}
	encoded, encodedOK := decodeJSONString(fields["profile"])
	enrolmentRaw, targeted := fields["enrolmentId"]
	mode, explicit := fields["presentation"]
	presentation, _ := decodeJSONString(mode)
	name, named := fields["visibleName"]
	visibleName, _ := decodeJSONString(name)
	if (explicit && (!targeted || (presentation != "automatic" && presentation != "interactive"))) || named != (presentation == "interactive") || (named && visibleName == "") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	enrolmentID, enrolmentOK := decodeJSONString(enrolmentRaw)
	key, keyOK := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if !encodedOK || (targeted && (!enrolmentOK || !canonicalid.Valid(enrolmentID))) || !keyOK || !adminapi.MDMIdempotencyKeyLongEnough(len(key)) || (!targeted && !adminapi.MDMIdempotencyKeyLengthOK(len(key))) || strings.ContainsAny(encoded, "\r\n") || len(encoded) > encodedLimit {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(raw) == 0 || uint64(len(raw)) > routes.config.UploadBytes || base64.StdEncoding.EncodeToString(raw) != encoded {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if !targeted {
		importer, ok := routes.config.Service.(mdmProfileImportService)
		if !ok {
			writeFailure(writer, FailureSet{Dependency: errors.New("profile library import unavailable")})
			return
		}
		result, err := importer.Import(request.Context(), session, raw, key)
		if err != nil {
			routes.writeFailure(writer, err)
			return
		}
		writeNoStoreJSON(writer, http.StatusCreated, result)
		return
	}
	var delivery profiles.Delivery
	if presentation == "interactive" {
		service, ok := routes.config.Service.(interface {
			UploadInteractive(context.Context, auth.Session, string, []byte, string, string) (profiles.Delivery, error)
		})
		if !ok {
			writeFailure(writer, FailureSet{Dependency: errors.New("interactive profiles unavailable")})
			return
		}
		delivery, err = service.UploadInteractive(request.Context(), session, enrolmentID, raw, key, visibleName)
	} else {
		delivery, err = routes.config.Service.Upload(request.Context(), session, enrolmentID, raw, key)
	}
	if err != nil {
		routes.writeFailure(writer, err)
		return
	}
	if delivery.LayerAssignmentID != "" {
		writer.Header().Set("Link", "</api/v1/mdm/profiles/enrolments/"+enrolmentID+">; rel=\"monitor\"")
	}
	writeNoStoreJSON(writer, http.StatusAccepted, delivery)
}

// replaceLibraryProfile stores a new revision of a library profile from its
// own page. The file keeps the profile's identifier and no target is chosen.
func (routes mdmProfileRoutes) replaceLibraryProfile(writer http.ResponseWriter, request *http.Request) {
	profileID := chi.URLParam(request, "profileId")
	key, keyOK := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if !routes.validMutation(request) || !canonicalid.Valid(profileID) || !keyOK || !adminapi.MDMIdempotencyKeyLengthOK(len(key)) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	replacer, ok := routes.config.Service.(mdmProfileReplaceService)
	if !ok {
		writeFailure(writer, FailureSet{Dependency: errors.New("profile library replacement unavailable")})
		return
	}
	encodedLimit := base64.StdEncoding.EncodedLen(int(routes.config.UploadBytes)) // #nosec G115 -- route construction bounds UploadBytes to 16 MiB.
	bodyLimit := int64(encodedLimit) + int64(browserauth.BrowserAuthOuterIngressBytes)
	fields, ok := readStrictBody(writer, request, mdmProfileLibraryRevisionSchema, bodyLimit)
	if !ok {
		return
	}
	encoded, encodedOK := decodeJSONString(fields["profile"])
	var expected int
	expectedErr := json.Unmarshal(fields["expectedRevision"], &expected)
	if source, restore := fields["restoreProfileId"]; restore {
		sourceID, valid := decodeJSONString(source)
		service, available := routes.config.Service.(interface {
			RestoreLibraryProfile(context.Context, auth.Session, string, string, int, string) (profiles.LibraryReplacement, error)
		})
		if !available || !valid || !canonicalid.Valid(sourceID) || expectedErr != nil || expected < 1 || fields["profile"] != nil || string(fields["reinstall"]) != "false" {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		result, err := service.RestoreLibraryProfile(request.Context(), session, profileID, sourceID, expected, key)
		routes.writeLibraryRevision(writer, result, err)
		return
	}
	if !encodedOK || expectedErr != nil || expected < 1 || strings.ContainsAny(encoded, "\r\n") || len(encoded) > encodedLimit {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(raw) == 0 || uint64(len(raw)) > routes.config.UploadBytes || base64.StdEncoding.EncodeToString(raw) != encoded {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	result, err := replacer.Replace(request.Context(), session, profileID, raw, expected, string(fields["reinstall"]) == "true", key)
	routes.writeLibraryRevision(writer, result, err)
}
func (routes mdmProfileRoutes) writeLibraryRevision(writer http.ResponseWriter, result profiles.LibraryReplacement, err error) {
	switch {
	case errors.Is(err, profiles.ErrNotFound):
		writeNoStoreJSON(writer, http.StatusNotFound, map[string]string{"error": "not-found"})
		return
	case err != nil:
		routes.writeFailure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusCreated, result)
}

// saveLibraryFormRevision renders validated settings on the server and saves
// either a new revision of a local form profile or a distinct copy assigned to
// the caller's authorised named groups.
func (routes mdmProfileRoutes) saveLibraryFormRevision(writer http.ResponseWriter, request *http.Request) {
	profileID := chi.URLParam(request, "profileId")
	key, keyOK := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if !routes.validMutation(request) || !canonicalid.Valid(profileID) || !keyOK || !adminapi.MDMIdempotencyKeyLengthOK(len(key)) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	saver, ok := routes.config.Service.(mdmProfileFormRevisionService)
	if !ok {
		writeFailure(writer, FailureSet{Dependency: errors.New("profile form revision unavailable")})
		return
	}
	fields, ok := routes.browser.strictBody(writer, request, mdmProfileLibraryFormRevisionSchema)
	if !ok {
		return
	}
	var expected int
	if json.Unmarshal(fields["expectedRevision"], &expected) != nil || expected < 0 {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	settingsFields, err := decodeStrictObject(fields["settings"], mdmProfileFormRevisionSettingsSchema)
	if err != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	displayName, nameOK := decodeJSONString(settingsFields["displayName"])
	payloadType, typeOK := decodeJSONString(settingsFields["payloadType"])
	payloadScope := ""
	if rawScope, hasScope := settingsFields["payloadScope"]; hasScope {
		var scopeOK bool
		payloadScope, scopeOK = decodeJSONString(rawScope)
		if !scopeOK {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
	}
	if !nameOK || !typeOK || !validMDMDeclarationPayloadJSON(settingsFields["payload"]) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	var groupIDs []string
	if json.Unmarshal(fields["groupIds"], &groupIDs) != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	for _, id := range groupIDs {
		if !canonicalid.Valid(id) {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
	}
	input := profiles.FormRevisionRequest{
		ExpectedRevision: expected,
		Settings: profiles.FormRevisionSettings{
			DisplayName:  displayName,
			PayloadType:  payloadType,
			PayloadScope: payloadScope,
			Payload:      append([]byte(nil), settingsFields["payload"]...),
		},
		Reinstall: string(fields["reinstall"]) == "true",
		GroupIDs:  groupIDs,
		Copy:      string(fields["copy"]) == "true",
	}
	if !input.Copy && input.ExpectedRevision < 1 {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	result, err := saver.SaveFormRevision(request.Context(), session, profileID, input, key)
	switch {
	case errors.Is(err, profiles.ErrNotFound):
		writeNoStoreJSON(writer, http.StatusNotFound, map[string]string{"error": "not-found"})
		return
	case err != nil:
		routes.writeFailure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusCreated, result)
}

func (routes mdmProfileRoutes) remove(writer http.ResponseWriter, request *http.Request) {
	if !routes.validMutation(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	fields, ok := routes.browser.strictBody(writer, request, mdmProfileRemovalSchema)
	if !ok {
		return
	}
	enrolmentID, enrolmentOK := decodeJSONString(fields["enrolmentId"])
	payloadIdentifier, identifierOK := decodeJSONString(fields["payloadIdentifier"])
	key, keyOK := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if !enrolmentOK || !identifierOK || !canonicalid.Valid(enrolmentID) || !validMDMPayloadIdentifier(payloadIdentifier) || !keyOK || !adminapi.MDMIdempotencyKeyLongEnough(len(key)) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	removal, err := routes.config.Service.Remove(request.Context(), session, enrolmentID, payloadIdentifier, key)
	if err != nil {
		routes.writeFailure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusAccepted, map[string]profiles.Removal{"removal": removal})
}

func (routes mdmProfileRoutes) list(writer http.ResponseWriter, request *http.Request) {
	if request.URL.RawQuery != "" || !emptyBody(request) || headerPresent(request, "Content-Type") || !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	enrolmentID := chi.URLParam(request, "enrolmentId")
	if !canonicalid.Valid(enrolmentID) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	deliveries, err := routes.config.Service.ListForEnrolment(request.Context(), session, enrolmentID)
	if err != nil {
		routes.writeFailure(writer, err)
		return
	}
	if deliveries == nil {
		deliveries = []profiles.Delivery{}
	}
	result := struct {
		Deliveries          []profiles.Delivery           `json:"deliveries"`
		AssignmentDownloads []profiles.AssignmentDownload `json:"assignmentDownloads,omitempty"`
	}{Deliveries: deliveries}
	if service, ok := routes.config.Service.(mdmAssignmentDownloadService); ok {
		result.AssignmentDownloads, err = service.AssignmentDownloads(request.Context(), session, enrolmentID, deliveries)
		if err != nil {
			routes.writeFailure(writer, err)
			return
		}
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}

func (routes mdmProfileRoutes) validMutation(request *http.Request) bool {
	return request != nil && request.URL.RawQuery == "" && !headerPresent(request, "Content-Encoding") && exactSingletonHeader(request, "Content-Type", "application/json") && ownerTransportHeader(request, "Origin", routes.config.ExpectedOrigin) && ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") && ownerTransportHeader(request, "Sec-Fetch-Mode", "cors")
}

func writePublishedProfileConflict(writer http.ResponseWriter, err error) bool {
	var conflict *profiles.PublishedClaimConflict
	if !errors.As(err, &conflict) {
		return false
	}
	failures := FailureSet{State: err}
	failure := ResolveFailure(failures)
	attributeResolvedFailure(writer, failures, failure)
	// The typed cause contains fixed guidance and only a receipt-backed UUID
	// that the store authorised for disclosure, never request text.
	writeNoStoreJSON(writer, failure.Status, map[string]string{"error": failure.PublicCode, "cause": conflict.Error()})
	return true
}

func (routes mdmProfileRoutes) writeFailure(writer http.ResponseWriter, err error) {
	if writePublishedProfileConflict(writer, err) || codeownership.WriteConflict(writer, err) {
		return
	}
	var refused *profiles.ErrRefusedPayloadType
	var field *profiles.ErrFileVaultParameter
	var competing *profiles.ErrCompetingFileVaultProfile
	var duplicate *profiles.ErrDuplicateLayerClaim
	var apple *custompref.AppleDomainError
	var supervised *profiles.ErrSupervisedKey
	var keyRefused *profiles.ErrRefusedKey
	var enabled *profiles.ErrPayloadEnabled
	var patcher *custompref.PatcherDomainError
	switch {
	case errors.As(err, &patcher):
		writeNoStoreJSON(writer, http.StatusBadRequest, map[string]string{
			"error": "invalid-request", "cause": reservedPatcherDomainCause, "parameter": patcher.Field,
			"domain": patcher.Domain, "guidance": reservedPatcherDomainGuidance,
		})
	case errors.As(err, &enabled):
		body := map[string]string{"error": "invalid-request", "cause": payloadEnabledCause, "parameter": "PayloadEnabled"}
		if enabled.Payload != "" {
			body["payloadType"] = enabled.Payload
		}
		writeNoStoreJSON(writer, http.StatusBadRequest, body)
	case errors.As(err, &keyRefused):
		// The key (or whole payload type) is named with the closed reason it was
		// refused for; a removed key also names its replacement declaration when
		// the generated metadata has one.
		body := typedKeyRefusalBody(keyRefused.Cause, keyRefused.Key, keyRefused.Payload)
		if keyRefused.Replacement != "" {
			body["replacement"] = keyRefused.Replacement
		}
		writeNoStoreJSON(writer, http.StatusBadRequest, body)
	case errors.As(err, &supervised):
		// The key (or whole payload type) the generated table marks supervised-only
		// is named; the cause is the closed supervision reason, never validation text.
		cause := "requires-supervision"
		if errors.Is(err, mdmschema.ErrKnownSupervisionRequired) {
			cause = "requires-known-supervision"
		}
		writeNoStoreJSON(writer, http.StatusBadRequest, typedKeyRefusalBody(cause, supervised.Key, supervised.Payload))
	case errors.As(err, &field):
		// The generic writer owns the body: the fixed cause, and the field name only
		// when it is short and made of safe characters. The key came from the
		// request, so an empty, long or unprintable name is dropped, never echoed.
		writeFailure(writer, FailureSet{Schema: err, Parameter: field.Key})
	case errors.As(err, &duplicate):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{
			"error": "invalid-state", "cause": "duplicate-layer-claim", "retryable": false,
			"key": duplicate.Key, "claimant": duplicate.Claimant,
		})
	case errors.As(err, &competing):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]string{"error": "invalid-state", "profileIdentifier": competing.Identifier})
	case errors.As(err, &refused):
		writeNoStoreJSON(writer, http.StatusBadRequest, map[string]string{"error": "invalid-request", "cause": "invalid-profile", "parameter": "payloadType", "payloadType": refused.PayloadType})
	case errors.Is(err, profiles.ErrSignedProfile):
		writeNoStoreJSON(writer, http.StatusBadRequest, map[string]string{"error": "invalid-request", "cause": "unsigned profiles only: MDM delivery does not use the signature"})
	case errors.Is(err, profiles.ErrRawCompiledPPPC):
		writeNoStoreJSON(writer, http.StatusBadRequest, map[string]string{
			"error": "invalid-request", "cause": rawCompiledProfileCause, "editor": mdmPPPCEditorPath,
		})
	case errors.As(err, &apple):
		// An Apple domain is never a custom preference domain; say whether a
		// generated payload type exists to author instead.
		writeNoStoreJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid-request", "cause": "apple-domain", "parameter": "domain", "generatedType": apple.Generated})
	case errors.Is(err, profiles.ErrInvalidProfile), errors.Is(err, profiles.ErrInvalidDelivery):
		writeFailure(writer, FailureSet{Schema: err})
	case errors.Is(err, profiles.ErrForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, profiles.ErrNotFound), errors.Is(err, profiles.ErrConflict):
		writeFailure(writer, FailureSet{State: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}

// typedKeyRefusalBody is the 400 body of a supervision or raw-key refusal. It
// names the refused key path, or the payload type when the whole payload is
// refused, as `parameter` only when that text is short and made of safe
// characters (boundedRefusalParameter); an over-long or unprintable path is left
// out, not cut down, and the payload type still says where the key lives.
func typedKeyRefusalBody(cause, key, payload string) map[string]string {
	body := map[string]string{"error": "invalid-request", "cause": cause, "payloadType": payload}
	named := key
	if named == "" {
		named = payload
	}
	if parameter := boundedRefusalParameter(named); parameter != "" {
		body["parameter"] = parameter
	}
	return body
}

func validMDMPayloadIdentifier(value string) bool {
	return utf8.ValidString(value) && len(value) > 0 && len(value) <= 1024 && !strings.ContainsRune(value, '\x00')
}
