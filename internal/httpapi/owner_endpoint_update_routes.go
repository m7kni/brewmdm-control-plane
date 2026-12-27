package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"math/bits"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/update"
	"github.com/m7kni/brewmdm-protocol/go/endpointupdate"
)

// OwnerEndpointUpdateService is the narrow rollout authority boundary. The
// implementation establishes fresh Owner/Admin capability inside its
// transaction; this browser adapter only supplies the authenticated session.
type OwnerEndpointUpdateService interface {
	AssignRing(context.Context, auth.Session, string, update.Ring) error
	CreateRelease(context.Context, auth.Session, update.Variant, update.RingManifests) (update.Release, error)
	StoreRollbackDirective(context.Context, auth.Session, update.SignedRollbackDirective) error
	Promote(context.Context, auth.Session, string) (update.Release, error)
	Halt(context.Context, auth.Session, string) (update.Release, error)
	ListReleases(context.Context, auth.Session, update.ReleaseQuery) (update.ReleasePage, error)
	GetRelease(context.Context, auth.Session, string) (update.ReleaseDetail, error)
	GetDeviceUpdateAssignment(context.Context, auth.Session, string) (*update.DeviceUpdateAssignment, error)
}

// OwnerEndpointUpdateRoutesConfig is the frozen browser adapter seam for
// rollout administration.
type OwnerEndpointUpdateRoutesConfig struct {
	Sessions        OwnerEnrollmentSessions
	Service         OwnerEndpointUpdateService
	ExpectedOrigin  string
	CursorUTF8Bytes uint64
	ResponseBytes   uint64
}

func MountOwnerEndpointUpdateRoutes(router chi.Router, config OwnerEndpointUpdateRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) ||
		config.CursorUTF8Bytes == 0 || config.CursorUTF8Bytes >= uint64(math.MaxInt64) || config.ResponseBytes == 0 || config.ResponseBytes >= uint64(math.MaxInt64) {
		return errors.New("endpoint update owner routes require browser sessions, rollout authority, and canonical HTTPS origin")
	}
	routes := ownerEndpointUpdateRoutes{
		browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin},
		service: config.Service,
		config:  config,
	}
	router.Method(http.MethodPut, "/api/v1/devices/{deviceId}/update-ring", agentOperation{authz.FleetRingManage, routes.assignRing})
	router.Method(http.MethodGet, "/api/v1/devices/{deviceId}/endpoint-update", agentOperation{authz.EndpointUpdateRead, routes.readDeviceUpdateAssignment})
	router.Method(http.MethodGet, "/api/v1/endpoint-update/releases", agentOperation{authz.EndpointUpdateRead, routes.listReleases})
	router.Method(http.MethodPost, "/api/v1/endpoint-update/releases", agentOperation{authz.EndpointUpdateManage, routes.createRelease})
	router.Method(http.MethodGet, "/api/v1/endpoint-update/releases/{releaseId}", agentOperation{authz.EndpointUpdateRead, routes.readRelease})
	router.Method(http.MethodPost, "/api/v1/endpoint-update/rollback-directives", agentOperation{authz.EndpointUpdateManage, routes.storeRollbackDirective})
	router.Method(http.MethodPost, "/api/v1/endpoint-update/releases/{releaseId}/promote", agentOperation{authz.EndpointUpdateManage, routes.promote})
	router.Method(http.MethodPost, "/api/v1/endpoint-update/releases/{releaseId}/halt", agentOperation{authz.EndpointUpdateManage, routes.halt})
	return nil
}

func (routes ownerEndpointUpdateRoutes) readDeviceUpdateAssignment(writer http.ResponseWriter, request *http.Request) {
	if len(request.URL.Query()) != 0 || !canonicalid.Valid(chi.URLParam(request, "deviceId")) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.authorizeGET(writer, request)
	if !ok {
		return
	}
	result, err := routes.service.GetDeviceUpdateAssignment(request.Context(), session, chi.URLParam(request, "deviceId"))
	if err != nil {
		writeOwnerEndpointUpdateFailure(writer, err)
		return
	}
	if result != nil && !validOwnerEndpointUpdateDeviceAssignment(*result) {
		writeFailure(writer, FailureSet{Dependency: update.ErrUnavailable})
		return
	}
	routes.writeBoundedRead(writer, map[string]*update.DeviceUpdateAssignment{"assignment": result})
}

func (routes ownerEndpointUpdateRoutes) listReleases(writer http.ResponseWriter, request *http.Request) {
	query, ok := routes.releaseQuery(request)
	if !ok {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.authorizeGET(writer, request)
	if !ok {
		return
	}
	result, err := routes.service.ListReleases(request.Context(), session, query)
	if err != nil {
		writeOwnerEndpointUpdateFailure(writer, err)
		return
	}
	if !validOwnerEndpointUpdateReleasePage(result) {
		writeFailure(writer, FailureSet{Dependency: update.ErrUnavailable})
		return
	}
	if result.NextCursor != nil && uint64(len([]byte(*result.NextCursor))) > routes.config.CursorUTF8Bytes {
		writeFailure(writer, FailureSet{Dependency: update.ErrUnavailable})
		return
	}
	routes.writeBoundedRead(writer, result)
}

func (routes ownerEndpointUpdateRoutes) readRelease(writer http.ResponseWriter, request *http.Request) {
	if len(request.URL.Query()) != 0 {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	releaseID := chi.URLParam(request, "releaseId")
	if !canonicalid.Valid(releaseID) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.authorizeGET(writer, request)
	if !ok {
		return
	}
	result, err := routes.service.GetRelease(request.Context(), session, releaseID)
	if err != nil {
		writeOwnerEndpointUpdateFailure(writer, err)
		return
	}
	if result.ID != releaseID || !validOwnerEndpointUpdateReleaseDetail(result) {
		writeFailure(writer, FailureSet{Dependency: update.ErrUnavailable})
		return
	}
	routes.writeBoundedRead(writer, map[string]update.ReleaseDetail{"release": result})
}

func (routes ownerEndpointUpdateRoutes) releaseQuery(request *http.Request) (update.ReleaseQuery, bool) {
	values := request.URL.Query()
	result := update.ReleaseQuery{}
	for key, entries := range values {
		if len(entries) != 1 || entries[0] == "" || !utf8.ValidString(entries[0]) || uint64(len([]byte(entries[0]))) > routes.config.CursorUTF8Bytes {
			return update.ReleaseQuery{}, false
		}
		value := entries[0]
		switch key {
		case "search":
			if strings.TrimSpace(value) == "" || uint64(len([]byte(value))) > endpointupdate.EndpointUpdateV1ReleaseVersionUTF8Bytes {
				return update.ReleaseQuery{}, false
			}
			result.Search = value
		case "state":
			result.State = update.ReleaseState(value)
		case "sort":
			result.Sort = update.ReleaseSort(value)
		case "direction":
			result.Direction = update.SortDirection(value)
		case "cursor":
			result.Cursor = value
		default:
			return update.ReleaseQuery{}, false
		}
	}
	if result.State != "" && result.State != update.ReleaseStateActive && result.State != update.ReleaseStateHalted && result.State != update.ReleaseStateComplete {
		return update.ReleaseQuery{}, false
	}
	if (result.Sort == "") != (result.Direction == "") || result.Sort != "" &&
		((result.Sort != update.ReleaseSortCreatedAt && result.Sort != update.ReleaseSortVersion) ||
			(result.Direction != update.SortAscending && result.Direction != update.SortDescending)) {
		return update.ReleaseQuery{}, false
	}
	return result, true
}

func (routes ownerEndpointUpdateRoutes) authorizeGET(writer http.ResponseWriter, request *http.Request) (auth.Session, bool) {
	if !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") ||
		headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, false
	}
	origins := request.Header.Values("Origin")
	if len(origins) > 1 || len(origins) == 1 && origins[0] != routes.config.ExpectedOrigin {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, false
	}
	return routes.browser.authorizeRequest(writer, request)
}

type ownerEndpointUpdateRoutes struct {
	browser ownerEnrollmentRoutes
	service OwnerEndpointUpdateService
	config  OwnerEndpointUpdateRoutesConfig
}

var ownerEndpointUpdateAssignmentSchema = strictObject{
	fields:   map[string]strictRule{"ring": {kind: strictString}},
	required: required("ring"),
}

var ownerEndpointUpdateCompatibilitySchema = strictObject{
	fields: map[string]strictRule{
		"minimumAgentVersion": {kind: strictString}, "maximumAgentVersion": {kind: strictString},
		"minimumMacOSVersion": {kind: strictString}, "maximumMacOSVersion": {kind: strictString},
	},
	required: required("minimumAgentVersion", "maximumAgentVersion", "minimumMacOSVersion", "maximumMacOSVersion"),
}

var ownerEndpointUpdateManifestSchema = strictObject{
	fields: map[string]strictRule{
		"schemaId": {kind: strictString}, "protocolVersion": {kind: strictNumber}, "manifestId": {kind: strictString},
		"projectTrustRootId": {kind: strictString}, "packageIdentifier": {kind: strictString}, "developerTeamIdentifier": {kind: strictString},
		"releaseVersion": {kind: strictString}, "packageSizeBytes": {kind: strictNumber}, "packageSha256": {kind: strictString},
		"compatibility": {kind: strictObjectKind, object: ownerEndpointUpdateCompatibilitySchema}, "channel": {kind: strictString},
		"rolloutRing": {kind: strictString}, "rollbackFloor": {kind: strictNumber}, "issuedAt": {kind: strictNumber},
		"expiresAt": {kind: strictNumber}, "signature": {kind: strictString},
	},
	required: required("schemaId", "protocolVersion", "manifestId", "projectTrustRootId", "packageIdentifier", "developerTeamIdentifier", "releaseVersion", "packageSizeBytes", "packageSha256", "compatibility", "channel", "rolloutRing", "rollbackFloor", "issuedAt", "expiresAt", "signature"),
}

var ownerEndpointUpdateManifestsSchema = strictObject{
	fields: map[string]strictRule{
		"canary": {kind: strictObjectKind, object: ownerEndpointUpdateManifestSchema},
		"early":  {kind: strictObjectKind, object: ownerEndpointUpdateManifestSchema},
		"broad":  {kind: strictObjectKind, object: ownerEndpointUpdateManifestSchema},
	},
	required: required("canary", "early", "broad"),
}

var ownerEndpointUpdateReleaseSchema = strictObject{
	fields: map[string]strictRule{
		"endpointUpdateVariant": {kind: strictString},
		"manifests":             {kind: strictObjectKind, object: ownerEndpointUpdateManifestsSchema},
	},
	required: required("endpointUpdateVariant", "manifests"),
}

var ownerEndpointUpdateRollbackDirectiveSchema = strictObject{
	fields: map[string]strictRule{
		"schemaId": {kind: strictString}, "protocolVersion": {kind: strictNumber}, "directiveId": {kind: strictString},
		"rollbackTrustRootId": {kind: strictString}, "fromManifestDigest": {kind: strictString}, "toManifestDigest": {kind: strictString},
		"rollbackFloor": {kind: strictNumber}, "issuedAt": {kind: strictNumber}, "expiresAt": {kind: strictNumber}, "signature": {kind: strictString},
	},
	required: required("schemaId", "protocolVersion", "directiveId", "rollbackTrustRootId", "fromManifestDigest", "toManifestDigest", "rollbackFloor", "issuedAt", "expiresAt", "signature"),
}

func (routes ownerEndpointUpdateRoutes) assignRing(writer http.ResponseWriter, request *http.Request) {
	if !routes.validMutation(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.strictBody(writer, request, ownerEndpointUpdateAssignmentSchema)
	if !ok {
		return
	}
	deviceID := chi.URLParam(request, "deviceId")
	ring, ringOK := decodeJSONString(fields["ring"])
	if !canonicalid.Valid(deviceID) || !ringOK || !ownerEndpointUpdateRing(update.Ring(ring)) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	if err := routes.service.AssignRing(request.Context(), session, deviceID, update.Ring(ring)); err != nil {
		writeOwnerEndpointUpdateFailure(writer, err)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusNoContent)
}

func (routes ownerEndpointUpdateRoutes) createRelease(writer http.ResponseWriter, request *http.Request) {
	if !routes.validMutation(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.strictBody(writer, request, ownerEndpointUpdateReleaseSchema)
	if !ok {
		return
	}
	manifests, ok := ownerEndpointUpdateManifests(fields["manifests"])
	if !ok {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	variantText, ok := decodeJSONString(fields["endpointUpdateVariant"])
	variant := update.Variant(variantText)
	if !ok || !variant.Valid() {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	release, err := routes.service.CreateRelease(request.Context(), session, variant, manifests)
	if err != nil {
		writeOwnerEndpointUpdateFailure(writer, err)
		return
	}
	routes.writeRelease(writer, http.StatusCreated, release)
}

func (routes ownerEndpointUpdateRoutes) storeRollbackDirective(writer http.ResponseWriter, request *http.Request) {
	if !routes.validMutation(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	body, _, ok := routes.strictRawBody(writer, request, ownerEndpointUpdateRollbackDirectiveSchema)
	if !ok {
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	if err := routes.service.StoreRollbackDirective(request.Context(), session, update.SignedRollbackDirective(body)); err != nil {
		writeOwnerEndpointUpdateFailure(writer, err)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusNoContent)
}

func (routes ownerEndpointUpdateRoutes) promote(writer http.ResponseWriter, request *http.Request) {
	routes.transition(writer, request, routes.service.Promote)
}

func (routes ownerEndpointUpdateRoutes) halt(writer http.ResponseWriter, request *http.Request) {
	routes.transition(writer, request, routes.service.Halt)
}

func (routes ownerEndpointUpdateRoutes) transition(writer http.ResponseWriter, request *http.Request, transition func(context.Context, auth.Session, string) (update.Release, error)) {
	if !routes.validMutation(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if _, ok := routes.strictBody(writer, request, emptyObject); !ok {
		return
	}
	releaseID := chi.URLParam(request, "releaseId")
	if !canonicalid.Valid(releaseID) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	release, err := transition(request.Context(), session, releaseID)
	if err != nil {
		writeOwnerEndpointUpdateFailure(writer, err)
		return
	}
	routes.writeRelease(writer, http.StatusOK, release)
}

func (routes ownerEndpointUpdateRoutes) validMutation(request *http.Request) bool {
	return routes.browser.validSchemaRequest(request) && !headerPresent(request, "Content-Encoding") && !headerPresent(request, "Idempotency-Key")
}

func (routes ownerEndpointUpdateRoutes) strictBody(writer http.ResponseWriter, request *http.Request, schema strictObject) (map[string]json.RawMessage, bool) {
	_, fields, ok := routes.strictRawBody(writer, request, schema)
	return fields, ok
}

func (routes ownerEndpointUpdateRoutes) strictRawBody(writer http.ResponseWriter, request *http.Request, schema strictObject) ([]byte, map[string]json.RawMessage, bool) {
	if request.Body == nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return nil, nil, false
	}
	maximum := int64(endpointupdate.EndpointUpdateV1OuterIngressBytes)
	body, err := io.ReadAll(io.LimitReader(request.Body, maximum+1))
	if err != nil || int64(len(body)) > maximum {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return nil, nil, false
	}
	fields, err := decodeStrictObject(body, schema)
	if err != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return nil, nil, false
	}
	return body, fields, true
}

func ownerEndpointUpdateManifests(raw json.RawMessage) (update.RingManifests, bool) {
	fields, err := decodeStrictObject(raw, ownerEndpointUpdateManifestsSchema)
	if err != nil {
		return update.RingManifests{}, false
	}
	return update.RingManifests{
		Canary: append(update.SignedManifest(nil), fields["canary"]...),
		Early:  append(update.SignedManifest(nil), fields["early"]...),
		Broad:  append(update.SignedManifest(nil), fields["broad"]...),
	}, true
}

func ownerEndpointUpdateRing(ring update.Ring) bool {
	switch ring {
	case update.RingCanary, update.RingEarly, update.RingBroad:
		return true
	default:
		return false
	}
}

func (routes ownerEndpointUpdateRoutes) writeRelease(writer http.ResponseWriter, status int, release update.Release) {
	if !validOwnerEndpointUpdateRelease(release) {
		writeFailure(writer, FailureSet{Dependency: update.ErrUnavailable})
		return
	}
	writeNoStoreJSON(writer, status, ownerEndpointUpdateReleaseEnvelope{Release: ownerEndpointUpdateReleaseResponse{
		ID: release.ID, Version: release.Version, Variant: release.Variant,
		Rings: ownerEndpointUpdateRingsResponse{Canary: release.Rollout.Rings.Canary, Early: release.Rollout.Rings.Early, Broad: release.Rollout.Rings.Broad},
	}})
}

type ownerEndpointUpdateReleaseEnvelope struct {
	Release ownerEndpointUpdateReleaseResponse `json:"release"`
}

type ownerEndpointUpdateReleaseResponse struct {
	ID      string                           `json:"id"`
	Version string                           `json:"version"`
	Variant update.Variant                   `json:"endpointUpdateVariant"`
	Rings   ownerEndpointUpdateRingsResponse `json:"rings"`
}

type ownerEndpointUpdateRingsResponse struct {
	Canary update.State `json:"canary"`
	Early  update.State `json:"early"`
	Broad  update.State `json:"broad"`
}

func validOwnerEndpointUpdateRelease(release update.Release) bool {
	return canonicalid.Valid(release.ID) && release.Version != "" && release.Variant.Valid() &&
		ownerEndpointUpdateState(release.Rollout.Rings.Canary) && ownerEndpointUpdateState(release.Rollout.Rings.Early) && ownerEndpointUpdateState(release.Rollout.Rings.Broad)
}

func ownerEndpointUpdateState(state update.State) bool {
	switch state {
	case update.StatePending, update.StateActive, update.StateHalted, update.StateComplete:
		return true
	default:
		return false
	}
}

func validOwnerEndpointUpdateReleasePage(page update.ReleasePage) bool {
	if page.Items == nil || uint64(len(page.Items)) > endpointupdate.EndpointUpdateRolloutV1MaximumReleasesRetained || page.NextCursor != nil && (*page.NextCursor == "" || !utf8.ValidString(*page.NextCursor)) {
		return false
	}
	for _, item := range page.Items {
		if !validOwnerEndpointUpdateReleaseSummary(item) {
			return false
		}
	}
	return true
}

func validOwnerEndpointUpdateReleaseDetail(detail update.ReleaseDetail) bool {
	if !validOwnerEndpointUpdateReleaseSummary(detail.ReleaseSummary) || detail.TransitionHistory == nil || uint64(len(detail.TransitionHistory)) > endpointupdate.EndpointUpdateRolloutV1PromotionHistoryEntriesMaximum {
		return false
	}
	for _, entry := range detail.TransitionHistory {
		if !ownerEndpointUpdateRing(entry.Ring) || !ownerEndpointUpdateState(entry.FromState) || !ownerEndpointUpdateState(entry.ToState) || entry.FromState == entry.ToState || entry.OccurredAt.IsZero() || entry.OccurredAt.Location() != time.UTC ||
			entry.ActorUserID != nil && !canonicalid.Valid(*entry.ActorUserID) {
			return false
		}
		switch entry.Reason {
		case endpointupdate.RolloutPromotionReasonV1ManualPromotion, endpointupdate.RolloutPromotionReasonV1ManualHalt:
			if entry.ActorUserID == nil {
				return false
			}
		case endpointupdate.RolloutPromotionReasonV1AutomaticFailureThreshold:
			if entry.ActorUserID != nil {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func validOwnerEndpointUpdateReleaseSummary(item update.ReleaseSummary) bool {
	if !canonicalid.Valid(item.ID) || item.Version == "" || !item.Variant.Valid() || !utf8.ValidString(item.Version) || uint64(len([]byte(item.Version))) > endpointupdate.EndpointUpdateV1ReleaseVersionUTF8Bytes || item.CreatedAt.IsZero() || item.CreatedAt.Location() != time.UTC ||
		(item.State != update.ReleaseStateActive && item.State != update.ReleaseStateHalted && item.State != update.ReleaseStateComplete) {
		return false
	}
	for _, ring := range []update.ReleaseRingSummary{item.Rings.Canary, item.Rings.Early, item.Rings.Broad} {
		if !ownerEndpointUpdateState(ring.State) || !validOwnerEndpointUpdateCounts(ring.Counts) ||
			ring.FailureRatio.Denominator != endpointupdate.EndpointUpdateRolloutV1FailureRatioBasisPointsDenominator ||
			ring.FailureRatio.LimitBasisPoints != endpointupdate.EndpointUpdateRolloutV1AutomaticHaltFailureRatioBasisPoints ||
			ring.FailureRatio.BasisPoints > ring.FailureRatio.Denominator || ring.FailureRatio.BasisPoints != ownerEndpointUpdateFailureRatio(ring) {
			return false
		}
		if ring.StuckCount > ring.Counts.Assigned || !validOwnerEndpointUpdateCauseCounts(ring.TerminalFailureCauses, ring.Counts.Failed) || !validOwnerEndpointUpdateCauseCounts(ring.LastRefusalCauses, ring.StuckCount) {
			return false
		}
	}
	return item.State == ownerEndpointUpdateReleaseState(item)
}

func validOwnerEndpointUpdateCauseCounts(values []update.FailureCauseCount, maximum uint64) bool {
	if values == nil {
		return false
	}
	var total uint64
	for _, value := range values {
		if !endpointupdate.ValidFailureCauseV1(value.Cause) || value.Count == 0 || total > maximum || value.Count > maximum-total {
			return false
		}
		total += value.Count
	}
	return total == maximum
}

func validOwnerEndpointUpdateDeviceAssignment(value update.DeviceUpdateAssignment) bool {
	if !canonicalid.Valid(value.ReleaseID) || value.Version == "" || !ownerEndpointUpdateRing(value.Ring) ||
		(value.State != "assigned" && value.State != "staged" && value.State != "applied" && value.State != "failed") || value.RefusalCount > endpointupdate.EndpointUpdateV1MaximumSafeInteger {
		return false
	}
	failureAttributed := value.FailureStage != nil && value.FailureCause != nil && endpointupdate.ValidFailureStageV1(*value.FailureStage) && endpointupdate.ValidFailureCauseV1(*value.FailureCause)
	return (value.State == "failed" && failureAttributed || value.State != "failed" && value.FailureStage == nil && value.FailureCause == nil) &&
		(value.LastRefusalStage == nil && value.LastRefusalCause == nil || value.LastRefusalStage != nil && value.LastRefusalCause != nil && endpointupdate.ValidFailureStageV1(*value.LastRefusalStage) && endpointupdate.ValidFailureCauseV1(*value.LastRefusalCause))
}

func validOwnerEndpointUpdateCounts(counts update.AssignmentCounts) bool {
	maximum := endpointupdate.EndpointUpdateV1MaximumSafeInteger
	return counts.Assigned <= maximum && counts.Staged <= maximum && counts.Applied <= maximum && counts.Failed <= maximum
}

func ownerEndpointUpdateFailureRatio(ring update.ReleaseRingSummary) uint64 {
	terminal := ring.Counts.Applied + ring.Counts.Failed
	if terminal < ring.Counts.Applied || terminal == 0 {
		return 0
	}
	high, low := bits.Mul64(ring.Counts.Failed, endpointupdate.EndpointUpdateRolloutV1FailureRatioBasisPointsDenominator)
	ratio, _ := bits.Div64(high, low, terminal)
	return ratio
}

func ownerEndpointUpdateReleaseState(item update.ReleaseSummary) update.ReleaseState {
	states := []update.State{item.Rings.Canary.State, item.Rings.Early.State, item.Rings.Broad.State}
	for _, state := range states {
		if state == update.StatePending || state == update.StateActive {
			return update.ReleaseStateActive
		}
	}
	for _, state := range states {
		if state == update.StateHalted {
			return update.ReleaseStateHalted
		}
	}
	return update.ReleaseStateComplete
}

func (routes ownerEndpointUpdateRoutes) writeBoundedRead(writer http.ResponseWriter, value any) {
	encoded, err := json.Marshal(value)
	if err != nil || uint64(len(encoded)+1) > routes.config.ResponseBytes {
		writeFailure(writer, FailureSet{Dependency: update.ErrUnavailable})
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(append(encoded, '\n'))
}

func writeOwnerEndpointUpdateFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, update.ErrInvalidInput):
		writeFailure(writer, FailureSet{Schema: err})
	case errors.Is(err, update.ErrForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, update.ErrConflict):
		writeFailure(writer, FailureSet{State: err})
	case errors.Is(err, update.ErrNotFound):
		writeFailure(writer, FailureSet{Resource: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}
