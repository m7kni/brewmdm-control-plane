package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"slices"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
)

type AppsCatalogueReadService interface {
	Read(context.Context, auth.Session) (appsbooks.CatalogueRead, error)
}

// AppsAssignmentService reads and edits the groups each Apps and Books asset is
// assigned to, with separate licence evidence for the asset.
type AppsAssignmentService interface {
	ReadAssignmentView(context.Context, auth.Session, bool) (appsbooks.AssignmentRead, error)
	ReadAssignmentDevicePage(context.Context, auth.Session, uuid.UUID, appsbooks.Asset, uuid.UUID, *uuid.UUID) (appsbooks.AssignmentDeviceRead, error)
	ReplaceInstallAssignment(context.Context, auth.Session, string, string, string, []string, *bool, string, []string, []string, map[string]string, ...appsbooks.GroupConfiguration) error
	EditDeviceAssignment(context.Context, auth.Session, uuid.UUID, appsbooks.Asset, uuid.UUID, appsbooks.DeviceAssignmentEdit) (appsbooks.DeviceAssignmentResult, error)
	// ReadDeviceInstalls reads the installs assignments created for one device.
	ReadDeviceInstalls(context.Context, auth.Session, uuid.UUID) (appsbooks.DeviceInstallRead, error)
}

// AppsCatalogueRemovalService previews, admits and reads managed app removal requests.
type AppsCatalogueRemovalService interface {
	PreviewRemoval(context.Context, auth.Session, appsbooks.RemovalRequest) (appsbooks.RemovalPreview, error)
	RequestRemoval(context.Context, auth.Session, appsbooks.RemovalRequest, string) (appsbooks.RemovalReceipt, error)
	ReadRemoval(context.Context, auth.Session, uuid.UUID) ([]appsbooks.RemovalOutcome, error)
}

// AppsBooksLocationRegistration registers a location, renews its credential
// and reports recorded registration state. These routes are served together.
type AppsBooksLocationRegistration interface {
	Locations(context.Context, auth.Session) (appsbooks.LocationsRead, error)
	Preview(context.Context, auth.Session, []byte) (appsbooks.LocationPreview, error)
	Register(context.Context, auth.Session, appsbooks.RegistrationInput) (appsbooks.LocationRegistration, error)
	Renew(context.Context, auth.Session, uuid.UUID, []byte) (appsbooks.LocationRegistration, error)
}

type AppsCatalogueRoutesConfig struct {
	Sessions           OwnerEnrollmentSessions
	Service            AppsCatalogueReadService
	Configurations     *appconfig.Service
	Registration       AppsBooksLocationRegistration
	Assignments        AppsAssignmentService
	Removals           AppsCatalogueRemovalService
	RegistrationLogger *slog.Logger
	ExpectedOrigin     string
	Limits             adminapi.Limits
}

const appsCataloguePath = "/api/v1/mdm/apps-catalogue"
const appsAssignmentDevicesPath = appsCataloguePath + "/assignments/devices"
const appsDeviceInstallsPath = appsCataloguePath + "/installs"
const appsBooksLocationRenewPath = appsCataloguePath + "/locations/{unitId}/renew"

// MountAppsCatalogueRoutes exposes the authored iOS app catalogue and local
// Apps and Books observations. The catalogue read does not call Apple.
func MountAppsCatalogueRoutes(router chi.Router, config AppsCatalogueRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) || config.Limits.ResponseBytes == 0 || config.Limits.ResponseBytes >= math.MaxInt64 {
		return errors.New("complete Apps catalogue read dependencies are required")
	}
	routes := appsCatalogueRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}, get: mdmDeviceRoutes{config: MDMDeviceRoutesConfig{ExpectedOrigin: config.ExpectedOrigin}}}
	router.Method(http.MethodGet, appsCataloguePath, agentOperation{authz.FleetRead, routes.read})
	if config.Configurations != nil {
		router.Method(http.MethodGet, appsConfigurationsPath, agentOperation{authz.OperationsCreate, routes.listConfigurations})
		router.Method(http.MethodPost, appsConfigurationsPath, agentOperation{authz.OperationsCreate, routes.saveConfiguration})
	}
	if config.Assignments != nil || config.Removals != nil {
		limits, err := adminapi.LibraryAssignmentLimitsV1()
		if err != nil {
			return err
		}
		routes.assignmentLimits = limits
	}
	if config.Removals != nil {
		router.Method(http.MethodPost, appsCatalogueRemovalsPath, agentOperation{authz.DeviceDestructive, routes.requestRemoval})
		router.Method(http.MethodGet, appsCatalogueRemovalReadPath, agentOperation{authz.FleetRead, routes.readRemoval})
	}
	if config.Assignments != nil {
		router.Method(http.MethodGet, appsCataloguePath+"/assignments", agentOperation{authz.FleetRead, routes.readAssignments})
		router.Method(http.MethodGet, appsAssignmentDevicesPath, agentOperation{authz.FleetRead, routes.readAssignmentDevices})
		router.Method(http.MethodPut, appsCataloguePath+"/assignments", agentOperation{authz.OperationsCreate, routes.replaceAssignment})
		router.Method(http.MethodGet, appsDeviceInstallsPath, agentOperation{authz.FleetRead, routes.readDeviceInstalls})
	}
	if config.Registration != nil {
		tokenBytes, err := appsbooks.LocationTokenLimit()
		if err != nil || int64(tokenBytes) >= math.MaxInt64-int64(browserauth.BrowserAuthOuterIngressBytes) {
			return errors.New("a bounded Apps and Books location token limit is required")
		}
		routes.registrationTokenBytes = tokenBytes
		router.Method(http.MethodGet, appsCataloguePath+"/locations", agentOperation{authz.FleetRead, routes.readLocations})
		router.Method(http.MethodPost, appsCataloguePath+"/locations", agentOperation{authz.OperationsCreate, routes.register})
		router.Post(appsBooksLocationRenewPath, routes.renew)
	}
	return nil
}

type appsCatalogueRoutes struct {
	config                 AppsCatalogueRoutesConfig
	browser                ownerEnrollmentRoutes
	get                    mdmDeviceRoutes
	registrationTokenBytes int
	assignmentLimits       adminapi.LibraryAssignmentLimits
}

func (r appsCatalogueRoutes) read(w http.ResponseWriter, req *http.Request) {
	if !r.get.validGET(req) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, req)
	if !ok {
		return
	}
	out, err := r.config.Service.Read(req.Context(), session)
	r.writeRead(w, out, err)
}

// readLocations reports the recorded registration state of each location. It
// calls nothing at Apple and answers no credential material.
func (r appsCatalogueRoutes) readLocations(w http.ResponseWriter, req *http.Request) {
	if !r.get.validGET(req) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, req)
	if !ok {
		return
	}
	out, err := r.config.Registration.Locations(req.Context(), session)
	r.writeRead(w, out, err)
}

func (r appsCatalogueRoutes) writeRead(w http.ResponseWriter, out any, err error) {
	if err != nil {
		if errors.Is(err, appsbooks.ErrCatalogueForbidden) {
			writeFailure(w, FailureSet{Authorization: err})
			return
		}
		writeFailure(w, FailureSet{Dependency: appsbooks.ErrCatalogueUnavailable})
		return
	}
	body, err := json.Marshal(out)
	if err != nil || uint64(len(body)) > r.config.Limits.ResponseBytes {
		writeFailure(w, FailureSet{Dependency: appsbooks.ErrCatalogueUnavailable})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (r appsCatalogueRoutes) readAssignments(w http.ResponseWriter, req *http.Request) {
	include := req.URL.RawQuery == "includeConfiguration=true"
	transport := req.Clone(req.Context())
	if include {
		transport.URL.RawQuery = ""
	}
	if !r.get.validGET(transport) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, req)
	if !ok {
		return
	}
	out, err := r.config.Assignments.ReadAssignmentView(req.Context(), session, include)
	if err != nil {
		r.assignmentFailure(w, err)
		return
	}
	body, err := json.Marshal(out)
	if err != nil || uint64(len(body)) > r.config.Limits.ResponseBytes {
		writeFailure(w, FailureSet{Dependency: appsbooks.ErrAssignmentUnavailable})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (r appsCatalogueRoutes) readAssignmentDevices(w http.ResponseWriter, req *http.Request) {
	copyRequest := req.Clone(req.Context())
	copyRequest.URL.RawQuery = ""
	if !r.get.validGET(copyRequest) || len(req.URL.RawQuery) > r.assignmentLimits.RequestBytes {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	query, err := url.ParseQuery(req.URL.RawQuery)
	unit, adam, price, after := query.Get("unitId"), query.Get("adamId"), query.Get("pricingParam"), query.Get("after")
	enrolment := query.Get("enrolmentId")
	_, hasAfter := query["after"]
	_, hasEnrolment := query["enrolmentId"]
	if err != nil || len(query["unitId"]) != 1 || len(query["adamId"]) != 1 || len(query["pricingParam"]) != 1 ||
		(!hasAfter && !hasEnrolment && len(query) != 3) || (hasAfter && (len(query) != 4 || len(query["after"]) != 1 || !canonicalid.Valid(after))) ||
		(hasEnrolment && (len(query) != 4 || len(query["enrolmentId"]) != 1 || !canonicalid.Valid(enrolment))) ||
		!canonicalid.Valid(unit) || adam == "" || price == "" ||
		!validRouteText(adam, uint64(r.assignmentLimits.AdamIDBytes)) || !validRouteText(price, uint64(r.assignmentLimits.PricingParamBytes)) { // #nosec G115 -- the limits loader requires positive byte bounds.
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, req)
	if !ok {
		return
	}
	cursor := uuid.Nil
	if hasAfter {
		cursor = uuid.MustParse(after)
	}
	var exact *uuid.UUID
	if hasEnrolment {
		id := uuid.MustParse(enrolment)
		exact = &id
	}
	out, err := r.config.Assignments.ReadAssignmentDevicePage(req.Context(), session, uuid.MustParse(unit), appsbooks.Asset{AdamID: adam, PricingParam: price}, cursor, exact)
	if err != nil {
		r.assignmentFailure(w, err)
		return
	}
	r.writeRead(w, out, nil)
}

// readDeviceInstalls lists the app installs assignments have created for one
// enrolment, with each install's outcome.
func (r appsCatalogueRoutes) readDeviceInstalls(w http.ResponseWriter, req *http.Request) {
	copyRequest := req.Clone(req.Context())
	copyRequest.URL.RawQuery = ""
	if !r.get.validGET(copyRequest) || len(req.URL.RawQuery) > r.assignmentLimits.RequestBytes {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	query, err := url.ParseQuery(req.URL.RawQuery)
	enrolment := query.Get("enrolmentId")
	if err != nil || len(query) != 1 || len(query["enrolmentId"]) != 1 || !canonicalid.Valid(enrolment) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, req)
	if !ok {
		return
	}
	out, err := r.config.Assignments.ReadDeviceInstalls(req.Context(), session, uuid.MustParse(enrolment))
	if err != nil {
		r.assignmentFailure(w, err)
		return
	}
	r.writeRead(w, out, nil)
}

var groupConfigurationSchema = strictObject{fields: map[string]strictRule{
	"groupId": {kind: strictString}, "assignmentId": {kind: strictString},
	"configuration": {kind: strictObjectKind, object: strictObject{fields: map[string]strictRule{
		"bundleIdentifier": {kind: strictString}, "revision": {kind: strictNumber}, "assigned": {kind: strictBoolean}, "assignmentId": {kind: strictString},
	}, required: required("bundleIdentifier", "revision", "assigned")}},
	"credentialRefs": {kind: strictObjectArray, object: strictObject{fields: map[string]strictRule{
		"kind": {kind: strictString}, "identifier": {kind: strictString}, "declarationId": {kind: strictString}, "revisionId": {kind: strictString},
	}, required: required("kind", "identifier", "declarationId", "revisionId")}},
}, required: required("groupId")}

var groupAutomaticUpdatesSchema = strictObject{fields: map[string]strictRule{
	"groupId": {kind: strictString}, "automaticUpdates": {kind: strictString},
}, required: required("groupId", "automaticUpdates")}

// decodeGroupAutomaticUpdates reads the choice for each named group. A group
// named twice is refused, so no choice is silently dropped.
func decodeGroupAutomaticUpdates(raw json.RawMessage) (map[string]string, bool) {
	var entries []struct {
		GroupID          string `json:"groupId"`
		AutomaticUpdates string `json:"automaticUpdates"`
	}
	if json.Unmarshal(raw, &entries) != nil {
		return nil, false
	}
	out := make(map[string]string, len(entries))
	for _, entry := range entries {
		if _, repeated := out[entry.GroupID]; repeated || !canonicalid.Valid(entry.GroupID) || !slices.Contains(appsbooks.AutomaticUpdateChoices(), entry.AutomaticUpdates) {
			return nil, false
		}
		out[entry.GroupID] = entry.AutomaticUpdates
	}
	return out, true
}

// replaceAssignment replaces the asset's exact groups or sets one direct
// device assignment. Group and device fields cannot be mixed.
func (r appsCatalogueRoutes) replaceAssignment(w http.ResponseWriter, req *http.Request) {
	if req.URL.RawQuery != "" || req.URL.ForceQuery || headerPresent(req, "Content-Encoding") || headerPresent(req, "Idempotency-Key") || !r.browser.validSchemaRequest(req) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, req)
	if !ok {
		return
	}
	fields, ok := readStrictBody(w, req, strictObject{
		fields: map[string]strictRule{
			"unitId":                   {kind: strictString},
			"adamId":                   {kind: strictString},
			"pricingParam":             {kind: strictString},
			"groupIds":                 {kind: strictStringArray},
			"groupConfigurations":      {kind: strictObjectArray, object: groupConfigurationSchema},
			"allocateDeviceLicences":   {kind: strictBoolean},
			"installMode":              {kind: strictString},
			"enrolmentId":              {kind: strictString},
			"assigned":                 {kind: strictBoolean},
			"removeOnUnassign":         {kind: strictBoolean},
			"removeOnUnassignGroupIds": {kind: strictStringArray},
			"removeOnUnenrol":          {kind: strictBoolean},
			"removeOnUnenrolGroupIds":  {kind: strictStringArray},
			"automaticUpdates":         {kind: strictString},
			"groupAutomaticUpdates":    {kind: strictObjectArray, object: groupAutomaticUpdatesSchema},
			"previewRemoval":           {kind: strictBoolean},
			"confirmation":             {kind: strictString},
		},
		required: required("unitId", "adamId", "pricingParam"),
	}, int64(r.assignmentLimits.RequestBytes))
	if !ok {
		return
	}
	unit, unitOK := decodeJSONString(fields["unitId"])
	adam, adamOK := decodeJSONString(fields["adamId"])
	pricing, pricingOK := decodeJSONString(fields["pricingParam"])
	if !unitOK || !adamOK || !pricingOK || !canonicalid.Valid(unit) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	_, hasTarget := fields["enrolmentId"]
	_, hasAssigned := fields["assigned"]
	_, hasUnassign := fields["removeOnUnassign"]
	_, hasUnenrol := fields["removeOnUnenrol"]
	_, hasUpdates := fields["automaticUpdates"]
	_, hasPreview := fields["previewRemoval"]
	_, hasConfirmation := fields["confirmation"]
	if hasTarget || hasAssigned || hasUnassign || hasUnenrol || hasUpdates || hasPreview || hasConfirmation {
		enrolment, decoded := decodeJSONString(fields["enrolmentId"])
		if !decoded || !hasAssigned || !canonicalid.Valid(enrolment) {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
		r.editDeviceAssignment(w, req, session, uuid.MustParse(unit), appsbooks.Asset{AdamID: adam, PricingParam: pricing}, uuid.MustParse(enrolment), fields)
		return
	}
	groups, groupsOK := decodeJSONStringArray(fields["groupIds"])
	if !groupsOK {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	for _, group := range groups {
		if !canonicalid.Valid(group) {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
	}
	var mode string
	if raw, present := fields["installMode"]; present {
		mode, ok = decodeJSONString(raw)
		if !ok || (mode != "required" && mode != "optional") {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
	}
	var allocate *bool
	if raw, present := fields["allocateDeviceLicences"]; present {
		value := string(raw) == "true"
		allocate = &value
	}
	var unassign, unenrol []string
	for key, subset := range map[string]*[]string{"removeOnUnassignGroupIds": &unassign, "removeOnUnenrolGroupIds": &unenrol} {
		if raw, present := fields[key]; present {
			*subset, ok = decodeJSONStringArray(raw)
			if !ok {
				writeFailure(w, FailureSet{Schema: errInvalidRequest})
				return
			}
		}
	}
	var updates map[string]string
	if raw, present := fields["groupAutomaticUpdates"]; present {
		if updates, ok = decodeGroupAutomaticUpdates(raw); !ok {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
	}
	var selections []appsbooks.GroupConfiguration
	if raw, ok := fields["groupConfigurations"]; ok && json.Unmarshal(raw, &selections) != nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	r.writeAssignment(w, r.config.Assignments.ReplaceInstallAssignment(req.Context(), session, unit, adam, pricing, groups, allocate, mode, unassign, unenrol, updates, selections...))
}

func (r appsCatalogueRoutes) editDeviceAssignment(w http.ResponseWriter, req *http.Request, session auth.Session, unit uuid.UUID, asset appsbooks.Asset, enrolment uuid.UUID, fields map[string]json.RawMessage) {
	edit := appsbooks.DeviceAssignmentEdit{Assigned: string(fields["assigned"]) == "true"}
	wantFields := 5
	if raw, ok := fields["removeOnUnassign"]; ok && edit.Assigned {
		optIn := string(raw) == "true"
		edit.RemoveOnUnassign = &optIn
		wantFields++
	}
	if raw, ok := fields["removeOnUnenrol"]; ok && edit.Assigned {
		optIn := string(raw) == "true"
		edit.RemoveOnUnenrol = &optIn
		wantFields++
	}
	if raw, ok := fields["automaticUpdates"]; ok && edit.Assigned {
		choice, decoded := decodeJSONString(raw)
		if !decoded || !slices.Contains(appsbooks.AutomaticUpdateChoices(), choice) {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
		edit.AutomaticUpdates = &choice
		wantFields++
	}
	if raw, ok := fields["previewRemoval"]; ok && !edit.Assigned && string(raw) == "true" {
		edit.PreviewRemoval = true
		wantFields++
	}
	if raw, ok := fields["confirmation"]; ok && !edit.Assigned && !edit.PreviewRemoval {
		value, decoded := decodeJSONString(raw)
		if !decoded || !removalConfirmation.MatchString(value) {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
		edit.Confirmation = value
		wantFields++
	}
	if len(fields) != wantFields {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	result, err := r.config.Assignments.EditDeviceAssignment(req.Context(), session, unit, asset, enrolment, edit)
	switch {
	case errors.Is(err, appsbooks.ErrDirectRemovalOff), errors.Is(err, appsbooks.ErrDirectRemovalDelivery):
		writeRegistrationFailure(w, FailureSet{State: err}, "invalid-state", err.Error()+". No removal was requested.")
	case err != nil:
		r.removalFailure(w, err)
	case result.Preview != nil:
		r.writeRead(w, result.Preview, nil)
	case result.Receipt != nil:
		writeNoStoreJSON(w, http.StatusAccepted, result.Receipt)
	default:
		r.writeAssignment(w, nil)
	}
}

func (r appsCatalogueRoutes) writeAssignment(w http.ResponseWriter, err error) {
	if err != nil {
		r.assignmentFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusNoContent, nil)
}

func (r appsCatalogueRoutes) assignmentFailure(w http.ResponseWriter, err error) {
	if codeownership.WriteConflict(w, err) {
		return
	}
	switch {
	case errors.Is(err, appsbooks.ErrInvalid):
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
	case errors.Is(err, appsbooks.ErrAssignmentForbidden):
		writeFailure(w, FailureSet{Authorization: err})
	case errors.Is(err, appsbooks.ErrAssignmentNotFound):
		writeFailure(w, FailureSet{Resource: err})
	case errors.Is(err, appsbooks.ErrDeviceLicenceAsset):
		writeNoStoreJSON(w, http.StatusConflict, map[string]any{
			"error": "invalid-state", "cause": "Device licensing requires an eligible device enrolment and an app Apple reports as device-assignable, revocable and supported on its platform.",
			"retryable": false, "requestId": ensureRequestID(w),
		})
	case errors.Is(err, appsbooks.ErrRemovalTooLarge):
		writeRegistrationFailure(w, FailureSet{State: err}, "invalid-state", "This edit would check too many devices for app removal. Withdraw fewer groups at a time.")
	case errors.Is(err, mdm.ErrTargetMutationSetChanged):
		writeRegistrationFailure(w, FailureSet{State: err}, "invalid-state", "The assignment's removal targets changed. Reload the assignment and try again.")
	case errors.Is(err, appsbooks.ErrSelectionConflict):
		writeRegistrationFailure(w, FailureSet{State: err}, "invalid-state", "Reload the assignment and check the configuration revision, credential types and existing device coverage. No change was saved.")
	case errors.Is(err, appsbooks.ErrAssignmentCapReached):
		// The cap is a public, fixed limit, so the refusal names it.
		writeNoStoreJSON(w, http.StatusConflict, map[string]any{
			"error":     "invalid-state",
			"cause":     fmt.Sprintf("This would exceed the installation-wide limit of %d Apps and Books assignments. Remove an assignment before adding another.", r.assignmentLimits.AssignmentRows),
			"retryable": false,
			"requestId": ensureRequestID(w),
		})
	default:
		writeFailure(w, FailureSet{Dependency: appsbooks.ErrAssignmentUnavailable})
	}
}

func (r appsCatalogueRoutes) register(w http.ResponseWriter, req *http.Request) {
	if req.URL.RawQuery != "" || req.URL.ForceQuery || headerPresent(req, "Content-Encoding") || !exactSingletonHeader(req, "Content-Type", "application/json") ||
		!ownerTransportHeader(req, "Origin", r.config.ExpectedOrigin) ||
		!ownerTransportHeader(req, "Sec-Fetch-Site", "same-origin") ||
		!ownerTransportHeader(req, "Sec-Fetch-Mode", "cors") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, req)
	if !ok {
		return
	}
	bodyLimit := int64(r.registrationTokenBytes) + int64(browserauth.BrowserAuthOuterIngressBytes)
	fields, ok := readStrictBody(w, req, strictObject{
		fields: map[string]strictRule{
			"preview":                  {kind: strictBoolean},
			"expectedLibraryUid":       {kind: strictString},
			"displayName":              {kind: strictString},
			"contentToken":             {kind: strictString},
			"confirmExclusiveLocation": {kind: strictBoolean},
			"recoverIncomplete":        {kind: strictBoolean},
		},
		required: required("contentToken"),
	}, bodyLimit)
	if !ok {
		return
	}
	value, tokenOK := decodeJSONString(fields["contentToken"])
	if !tokenOK || len(value) > r.registrationTokenBytes {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	token := []byte(value)
	defer clear(token)
	if preview, present := fields["preview"]; present {
		if string(preview) != "true" || len(fields) != 2 {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
		out, err := r.config.Registration.Preview(req.Context(), session, token)
		if err != nil {
			r.registrationFailure(w, err)
			return
		}
		r.writeRead(w, out, nil)
		return
	}
	if string(fields["confirmExclusiveLocation"]) != "true" {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	library, _ := decodeJSONString(fields["expectedLibraryUid"])
	if _, present := fields["expectedLibraryUid"]; present && library == "" {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	name, _ := decodeJSONString(fields["displayName"])
	out, err := r.config.Registration.Register(req.Context(), session, appsbooks.RegistrationInput{
		ContentToken: token, DisplayName: name, ExpectedLibraryUID: library, RecoverIncomplete: string(fields["recoverIncomplete"]) == "true",
	})
	if err != nil {
		if errors.Is(err, appsbooks.ErrRegistrationIncomplete) && r.config.RegistrationLogger != nil {
			keys := []any{"request.id", ensureRequestID(w)}
			if session.AgentGrant != nil {
				keys = append(keys, "agent.use.id", session.AgentGrant.UseID.String())
			}
			r.config.RegistrationLogger.WarnContext(req.Context(), "Apple location registration ended after claim admission", keys...)
		}
		r.registrationFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, out)
}

func (r appsCatalogueRoutes) renew(w http.ResponseWriter, req *http.Request) {
	unit, err := canonicalid.Read(chi.URLParam(req, "unitId"))
	if err != nil ||
		req.URL.RawQuery != "" || req.URL.ForceQuery || headerPresent(req, "Content-Encoding") ||
		headerPresent(req, "Idempotency-Key") || !r.browser.validSchemaRequest(req) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, req)
	if !ok {
		return
	}
	fields, ok := readStrictBody(w, req, strictObject{
		fields:   map[string]strictRule{"contentToken": {kind: strictString}},
		required: required("contentToken"),
	}, int64(r.registrationTokenBytes)+int64(browserauth.BrowserAuthOuterIngressBytes))
	if !ok {
		return
	}
	value, ok := decodeJSONString(fields["contentToken"])
	if !ok || len(value) > r.registrationTokenBytes {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	token := []byte(value)
	defer clear(token)
	out, err := r.config.Registration.Renew(req.Context(), session, unit, token)
	switch {
	case err == nil:
		writeNoStoreJSON(w, http.StatusOK, out)
	case errors.Is(err, appsbooks.ErrRenewalLocationMismatch):
		writeRegistrationFailure(w, FailureSet{State: err}, "invalid-state", "This token belongs to a different Apps and Books location. Download the token for the selected location.")
	case errors.Is(err, appsbooks.ErrOwnership):
		writeRegistrationFailure(w, FailureSet{State: err}, "invalid-state", "Apple did not confirm this server's existing claim with a current token. Check the token's expiry and that this server still manages the location.")
	case errors.Is(err, appsbooks.ErrConflict):
		writeRegistrationFailure(w, FailureSet{State: err}, "invalid-state", "This location has no active credential, was withdrawn from use, or changed during renewal. Read the location status before trying again.")
	default:
		r.registrationFailure(w, err)
	}
}

func (r appsCatalogueRoutes) registrationFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, appsbooks.ErrRegistrationIncomplete):
		writeRegistrationFailure(w, FailureSet{Dependency: appsbooks.ErrCustody}, "apps-books-registration-incomplete", "Apple location registration is pending. Retry with the same token using a fresh Owner or Admin session or a live Owner or Admin agent credential. If the token expired or was revoked, set recoverIncomplete to true and supply a replacement token for the same location.")
	case errors.Is(err, appsbooks.ErrTokenRejected):
		writeRegistrationFailure(w, FailureSet{Schema: errInvalidRequest}, "apps-books-token-rejected", "Apple did not accept this content token. Download a new location token from Apple Business Manager or Apple School Manager and try again.")
	case errors.Is(err, appsbooks.ErrInvalid):
		writeFailure(w, FailureSet{Schema: err})
	case errors.Is(err, appsbooks.ErrCustodyForbidden):
		writeFailure(w, FailureSet{Authorization: err})
	case errors.Is(err, appsbooks.ErrOwnership):
		writeRegistrationFailure(w, FailureSet{State: err}, "invalid-state", "Apple reports a different location for this token, or another management service has claimed it. Check the content token or release the location from that service first.")
	case errors.Is(err, appsbooks.ErrConflict):
		writeRegistrationFailure(w, FailureSet{State: err}, "invalid-state", "The request does not match this location's recorded registration or its current state: the token may differ, the stored token may be withdrawn from use, or another attempt changed it.")
	default:
		writeFailure(w, FailureSet{Dependency: appsbooks.ErrCustody})
	}
}

// writeRegistrationFailure uses fixed public causes, never Apple's error body.
func writeRegistrationFailure(w http.ResponseWriter, failures FailureSet, code, cause string) {
	failure := ResolveFailure(failures)
	failure.PublicCode, failure.Cause = code, cause
	attributeResolvedFailure(w, failures, failure)
	writeNoStoreJSON(w, failure.Status, map[string]any{
		"error": failure.PublicCode, "cause": failure.Cause, "retryable": failure.Retryable, "requestId": ensureRequestID(w),
	})
}
