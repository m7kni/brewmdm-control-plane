package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cohort"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
)

// MDMUpdateLatestService serves the per-cohort enforce-latest intents. The
// implementation re-authorises the live session in each transaction; the
// browser never supplies a trusted role. Nothing it does contacts a device or
// publishes a declaration: publication into a cohort workload revision stays
// with the cohort publish routes and their deadline-continuity floor. An
// exclude-mode major withdrawal only removes devices from a stored group
// record (audited); the next prepared preview withdraws their enforcement.
type MDMUpdateLatestService interface {
	View(context.Context, auth.Session) (softwareupdate.LatestOwnerView, error)
	Set(context.Context, auth.Session, softwareupdate.LatestSetRequest) (softwareupdate.LatestRoleState, error)
	Resolve(context.Context, auth.Session, softwareupdate.LatestResolveRequest) (softwareupdate.LatestResolveResult, error)
	WithdrawMajor(context.Context, auth.Session, softwareupdate.LatestMajorWithdrawalRequest) (softwareupdate.LatestMajorWithdrawal, error)
}

// MDMUpdateLatestPublications prepares a stored hardware-group resolution for
// the cohort publish path: it saves the enforcement declaration and returns a
// cohort preview of the group's one workload. The owner then publishes that
// preview through the existing cohort publish route (BMC-0404 AC3).
type MDMUpdateLatestPublications interface {
	PrepareLatestPublication(ctx context.Context, session auth.Session, role, groupKey string) (cohort.LatestPublication, error)
}

type MDMUpdateLatestRoutesConfig struct {
	Sessions OwnerEnrollmentSessions
	Service  MDMUpdateLatestService
	// Publications serves the prepare-publication route. The composed runtime
	// always supplies the cohort service; without it the route is not mounted.
	Publications   MDMUpdateLatestPublications
	ExpectedOrigin string
	// Limits supplies the delay bound echoed to the console; zero loads the
	// embedded Owner API limits. The reason bound comes from the cohort limits.
	Limits adminapi.Limits
}

const (
	mdmUpdateLatestPath        = "/api/v1/mdm/update-latest"
	mdmUpdateLatestRolePath    = "/api/v1/mdm/update-latest/{role}"
	mdmUpdateLatestResolvePath = "/api/v1/mdm/update-latest/resolutions"
	// The per-group routes (BMC-0404 AC3). groupKey is the group's normalized
	// version; the service validates it.
	mdmUpdateLatestPublicationPath = "/api/v1/mdm/update-latest/{role}/groups/{groupKey}/publications"
	mdmUpdateLatestWithdrawalPath  = "/api/v1/mdm/update-latest/{role}/groups/{groupKey}/major-withdrawals"
)

// MountMDMUpdateLatestRoutes registers the owner-console routes. The
// application runtime owns composition.
func MountMDMUpdateLatestRoutes(router chi.Router, config MDMUpdateLatestRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("enforce-latest routes require browser sessions, a service, and an HTTPS origin")
	}
	if config.Limits.SoftwareUpdateLatestMaximumDelayDays == 0 {
		limits, err := adminapi.LimitsV1()
		if err != nil {
			return err
		}
		config.Limits = limits
	}
	cohort, err := adminapi.CohortLimitsV1()
	if err != nil {
		return err
	}
	routes := mdmUpdateLatestRoutes{config: config, reasonBytes: cohort.ReasonUTF8Bytes, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, mdmUpdateLatestPath, agentOperation{authz.OperationsRead, routes.view})
	router.Method(http.MethodPut, mdmUpdateLatestRolePath, agentOperation{authz.OperationsCreate, routes.set})
	router.Method(http.MethodPost, mdmUpdateLatestResolvePath, agentOperation{authz.OperationsCreate, routes.resolve})
	router.Method(http.MethodPost, mdmUpdateLatestWithdrawalPath, agentOperation{authz.OperationsCreate, routes.withdrawMajor})
	if config.Publications != nil {
		router.Method(http.MethodPost, mdmUpdateLatestPublicationPath, agentOperation{authz.OperationsCreate, routes.preparePublication})
	}
	return nil
}

type mdmUpdateLatestRoutes struct {
	config      MDMUpdateLatestRoutesConfig
	reasonBytes uint64
	browser     ownerEnrollmentRoutes
}

var mdmUpdateLatestSetSchema = strictObject{
	fields: map[string]strictRule{"delayDays": {kind: strictNumber}, "deadlineTime": {kind: strictString}, "majorUpgrades": {kind: strictString}, "expectedRevision": {kind: strictNumber}, "groupPriority": {kind: strictNumber}},
	// majorUpgrades may be omitted: the default is include (BMC-0440).
	required: required("delayDays", "deadlineTime", "expectedRevision"),
}

var mdmUpdateLatestWithdrawalSchema = strictObject{
	fields:   map[string]strictRule{"deviceIds": {kind: strictStringArray}, "expectedResolutionRevision": {kind: strictNumber}},
	required: required("deviceIds", "expectedResolutionRevision"),
}

var mdmUpdateLatestPublicationSchema = strictObject{
	fields:   map[string]strictRule{},
	required: map[string]struct{}{},
}

var mdmUpdateLatestAcknowledgementSchema = strictObject{
	fields:   map[string]strictRule{"version": {kind: strictString}, "beforeDeadline": {kind: strictString}, "afterDeadline": {kind: strictString}, "reason": {kind: strictString}},
	required: required("version", "beforeDeadline", "afterDeadline", "reason"),
}

var mdmUpdateLatestResolveSchema = strictObject{
	fields:   map[string]strictRule{"acknowledgements": {kind: strictJSONObject}},
	required: required("acknowledgements"),
}

// validGET is the owner GET contract: same-origin Fetch Metadata, no body,
// query, Content-Type, Content-Encoding or Idempotency-Key. The CSRF header and
// cookie are checked by authorizeRequest, GET included.
func (r mdmUpdateLatestRoutes) validGET(request *http.Request) bool {
	if request == nil || request.URL.RawQuery != "" || request.URL.ForceQuery || !emptyBody(request) ||
		!ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") ||
		headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") ||
		headerPresent(request, "Authorization") {
		return false
	}
	origins := request.Header.Values("Origin")
	return len(origins) <= 1 && (len(origins) == 0 || origins[0] == r.config.ExpectedOrigin)
}

// validMutation checks the common mutation headers and returns the
// Idempotency-Key when one is wanted. The intent update is replace-with-revision
// and so rejects an Idempotency-Key; the re-resolution requires one and replays
// by it.
func (r mdmUpdateLatestRoutes) validMutation(request *http.Request, wantKey bool) (string, bool) {
	if request == nil || request.URL.RawQuery != "" || request.URL.ForceQuery || headerPresent(request, "Content-Encoding") || headerPresent(request, "Authorization") ||
		!exactSingletonHeader(request, "Content-Type", "application/json") || !ownerTransportHeader(request, "Origin", r.config.ExpectedOrigin) ||
		!ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") {
		return "", false
	}
	if !wantKey {
		return "", !headerPresent(request, "Idempotency-Key")
	}
	key, ok := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	return key, ok && len(key) >= 16 && len(key) <= 128
}

func (r mdmUpdateLatestRoutes) failure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, softwareupdate.ErrLatestRequestInvalid), errors.Is(err, softwareupdate.ErrLatestIntentInvalid), errors.Is(err, softwareupdate.ErrLatestUnknownRole):
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
	case errors.Is(err, softwareupdate.ErrLatestForbidden), errors.Is(err, cohort.ErrForbidden):
		writeFailure(w, FailureSet{Authorization: err})
	case errors.Is(err, softwareupdate.ErrLatestConflict), errors.Is(err, softwareupdate.ErrLatestNotFound), errors.Is(err, softwareupdate.ErrLatestGroupNotFound),
		errors.Is(err, cohort.ErrLatestGroupHeld), errors.Is(err, cohort.ErrConflict):
		writeFailure(w, FailureSet{State: err})
	case errors.Is(err, cohort.ErrInvalid):
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
	default:
		writeFailure(w, FailureSet{Dependency: errInvalidRequest})
	}
}

type mdmUpdateLatestViewBody struct {
	SchemaVersion int `json:"schemaVersion"`
	softwareupdate.LatestOwnerView
	MaximumDelayDays uint64   `json:"maximumDelayDays"`
	ReasonUTF8Bytes  uint64   `json:"reasonUtf8Bytes"`
	MajorUpgrades    []string `json:"majorUpgrades"`
}

func (r mdmUpdateLatestRoutes) view(w http.ResponseWriter, request *http.Request) {
	if !r.validGET(request) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	view, err := r.config.Service.View(request.Context(), session)
	if err != nil {
		r.failure(w, err)
		return
	}
	if view.Roles == nil {
		view.Roles = []softwareupdate.LatestRoleState{}
	}
	writeNoStoreJSON(w, http.StatusOK, mdmUpdateLatestViewBody{
		SchemaVersion: 1, LatestOwnerView: view, MaximumDelayDays: r.config.Limits.SoftwareUpdateLatestMaximumDelayDays, ReasonUTF8Bytes: r.reasonBytes,
		MajorUpgrades: []string{softwareupdate.MajorUpgradesExclude, softwareupdate.MajorUpgradesInclude},
	})
}

func (r mdmUpdateLatestRoutes) set(w http.ResponseWriter, request *http.Request) {
	if _, ok := r.validMutation(request, false); !ok {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	role := chi.URLParam(request, "role")
	fields, ok := r.browser.strictBody(w, request, mdmUpdateLatestSetSchema)
	if !ok {
		return
	}
	var intent softwareupdate.LatestIntent
	var revision int64
	var priority *int32
	if raw, present := fields["groupPriority"]; present && json.Unmarshal(raw, &priority) != nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	deadline, deadlineOK := decodeJSONString(fields["deadlineTime"])
	mode, modeOK := softwareupdate.MajorUpgradesInclude, true
	if raw, present := fields["majorUpgrades"]; present {
		mode, modeOK = decodeJSONString(raw)
	}
	if json.Unmarshal(fields["delayDays"], &intent.DelayDays) != nil || json.Unmarshal(fields["expectedRevision"], &revision) != nil || !deadlineOK || !modeOK || revision < 0 {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	intent.DeadlineTime, intent.MajorUpgrades = deadline, mode
	// The role and the intent are validated by the service against the stored
	// limits file; the handler only shapes the request.
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	state, err := r.config.Service.Set(request.Context(), session, softwareupdate.LatestSetRequest{Role: role, Intent: intent, ExpectedRevision: revision, GroupPriority: priority})
	if err != nil {
		r.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, struct {
		SchemaVersion int                            `json:"schemaVersion"`
		Cohort        softwareupdate.LatestRoleState `json:"cohort"`
	}{1, state})
}

func (r mdmUpdateLatestRoutes) resolve(w http.ResponseWriter, request *http.Request) {
	key, ok := r.validMutation(request, true)
	if !ok {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := r.browser.strictBody(w, request, mdmUpdateLatestResolveSchema)
	if !ok {
		return
	}
	resolve := softwareupdate.LatestResolveRequest{Acknowledgements: map[string]softwareupdate.LatestAcknowledgement{}, Key: key}
	// Discover the policy keys, then use the strict decoder to reject duplicate
	// keys and validate each nested acknowledgement just like the role defaults.
	var keys map[string]json.RawMessage
	if json.Unmarshal(fields["acknowledgements"], &keys) != nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	schema := strictObject{fields: make(map[string]strictRule, len(keys))}
	for key := range keys {
		if softwareupdate.ValidLatestScope(key) {
			schema.fields[key] = strictRule{kind: strictNullableObjectKind, object: mdmUpdateLatestAcknowledgementSchema}
		}
	}
	acknowledgements, err := decodeStrictObject(fields["acknowledgements"], schema)
	if err != nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	for role, value := range acknowledgements {
		if string(value) == "null" {
			continue
		}
		ack, ok := r.acknowledgement(value)
		if !ok {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
		resolve.Acknowledgements[role] = ack
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	result, err := r.config.Service.Resolve(request.Context(), session, resolve)
	if err != nil {
		r.failure(w, err)
		return
	}
	if result.Roles == nil {
		result.Roles = []softwareupdate.LatestCohortResult{}
	}
	writeNoStoreJSON(w, http.StatusOK, struct {
		SchemaVersion int `json:"schemaVersion"`
		softwareupdate.LatestResolveResult
	}{1, result})
}

func (r mdmUpdateLatestRoutes) acknowledgement(raw json.RawMessage) (softwareupdate.LatestAcknowledgement, bool) {
	fields, err := decodeStrictObject(raw, mdmUpdateLatestAcknowledgementSchema)
	if err != nil {
		return softwareupdate.LatestAcknowledgement{}, false
	}
	version, versionOK := decodeJSONString(fields["version"])
	before, beforeOK := decodeJSONString(fields["beforeDeadline"])
	after, afterOK := decodeJSONString(fields["afterDeadline"])
	reason, reasonOK := decodeJSONString(fields["reason"])
	if !versionOK || !beforeOK || !afterOK || !reasonOK {
		return softwareupdate.LatestAcknowledgement{}, false
	}
	return softwareupdate.LatestAcknowledgement{LatestHold: softwareupdate.LatestHold{Version: version, BeforeDeadline: before, AfterDeadline: after}, Reason: reason}, true
}

// withdrawMajor removes the exact devices named from one stored group record
// under exclude mode. It is a compare-and-set on the cohort's resolution
// revision, so it rejects an Idempotency-Key as the intent update does.
func (r mdmUpdateLatestRoutes) withdrawMajor(w http.ResponseWriter, request *http.Request) {
	if _, ok := r.validMutation(request, false); !ok {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := r.browser.strictBody(w, request, mdmUpdateLatestWithdrawalSchema)
	if !ok {
		return
	}
	devices, devicesOK := decodeJSONStringArray(fields["deviceIds"])
	var revision int64
	if !devicesOK || json.Unmarshal(fields["expectedResolutionRevision"], &revision) != nil || revision < 0 {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	result, err := r.config.Service.WithdrawMajor(request.Context(), session, softwareupdate.LatestMajorWithdrawalRequest{
		Role: chi.URLParam(request, "role"), GroupKey: chi.URLParam(request, "groupKey"), DeviceIDs: devices, ExpectedResolutionRevision: revision,
	})
	if err != nil {
		r.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, struct {
		SchemaVersion int `json:"schemaVersion"`
		softwareupdate.LatestMajorWithdrawal
	}{1, result})
}

// preparePublication saves the group's accepted target as its enforcement
// declaration and returns the cohort preview of its workload. It publishes
// nothing; a repeat prepares a fresh preview of the same workload, so it takes
// no Idempotency-Key. The body is an empty JSON object.
func (r mdmUpdateLatestRoutes) preparePublication(w http.ResponseWriter, request *http.Request) {
	if _, ok := r.validMutation(request, false); !ok {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	if _, ok := r.browser.strictBody(w, request, mdmUpdateLatestPublicationSchema); !ok {
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	result, err := r.config.Publications.PrepareLatestPublication(request.Context(), session, chi.URLParam(request, "role"), chi.URLParam(request, "groupKey"))
	if err != nil {
		r.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, struct {
		SchemaVersion int `json:"schemaVersion"`
		cohort.LatestPublication
	}{1, result})
}
