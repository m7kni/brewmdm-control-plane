package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strconv"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/catalogue"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

// CatalogueBrowserService establishes the role capability inside its storage
// transaction. The handler only proves browser session/CSRF/same-origin.
type CatalogueBrowserService interface {
	SetPresentation(ctx context.Context, session auth.Session, kind, identity, description, category, icon string) (catalogue.Presentation, error)
	Catalogue(context.Context, auth.Session, catalogue.BrowserCatalogueListQuery) (catalogue.BrowserCataloguePage, error)
	ListRequests(context.Context, auth.Session, catalogue.BrowserRequestListQuery) (catalogue.BrowserRequestPage, error)
	ReadPolicyProposal(context.Context, auth.Session, string) (catalogue.BrowserPolicyProposal, error)
	CreateRequest(context.Context, auth.Session, CatalogueRequestMutation) (catalogue.Request, error)
	ApproveRequest(context.Context, auth.Session, CatalogueRequestMutation) (catalogue.Request, error)
	RebaseRequest(context.Context, auth.Session, CatalogueRequestMutation) (catalogue.Request, error)
	RejectRequest(context.Context, auth.Session, CatalogueRequestMutation) (catalogue.Request, error)
	WithdrawRequest(context.Context, auth.Session, CatalogueRequestMutation) (catalogue.Request, error)
}

type CatalogueAvailabilityReadService interface {
	CurrentBaseline(context.Context, auth.Session) (catalogue.BaselineSnapshot, error)
	ListDisagreements(context.Context, auth.Session, int32) ([]catalogue.Disagreement, error)
	PackageAvailability(ctx context.Context, session auth.Session, packageKind, packageIdentity string) ([]catalogue.AvailabilityValue, error)
}

type CatalogueRequestMutation = catalogue.BrowserRequestMutation

type CatalogueBrowserRoutesConfig struct {
	Sessions                 OwnerEnrollmentSessions
	Service                  CatalogueBrowserService
	Availability             CatalogueAvailabilityReadService
	ExpectedOrigin           string
	JustificationUTF8Bytes   uint64
	RejectionReasonUTF8Bytes uint64
	CursorUTF8Bytes          uint64
	AvailabilityPageItems    uint64
}

func MountCatalogueBrowserRoutes(router chi.Router, config CatalogueBrowserRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) || !validCatalogueRouteBound(config.JustificationUTF8Bytes) || !validCatalogueRouteBound(config.RejectionReasonUTF8Bytes) || !validCatalogueRouteBound(config.CursorUTF8Bytes) {
		return errors.New("complete catalogue browser route dependencies and generated limits are required")
	}
	routes := catalogueBrowserRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/catalogue", agentOperation{authz.CatalogueRequestsRead, routes.catalogue})
	router.Method(http.MethodGet, "/api/v1/catalogue/requests", agentOperation{authz.CatalogueRequestsRead, routes.listRequests})
	router.Method(http.MethodGet, "/api/v1/catalogue/requests/proposals/{proposalId}", agentOperation{authz.CatalogueRequestsRead, routes.readPolicyProposal})
	router.Method(http.MethodPost, "/api/v1/catalogue/presentation", agentOperation{authz.CatalogueRequestsManage, routes.setPresentation})
	router.Method(http.MethodPost, "/api/v1/catalogue/requests", agentOperation{authz.CatalogueRequestsManage, routes.create})
	router.Method(http.MethodPost, "/api/v1/catalogue/requests/{requestId}/approve", agentOperation{authz.CatalogueRequestsManage, routes.approve})
	router.Method(http.MethodPost, "/api/v1/catalogue/requests/{requestId}/rebase", agentOperation{authz.CatalogueRequestsManage, routes.rebase})
	router.Method(http.MethodPost, "/api/v1/catalogue/requests/{requestId}/reject", agentOperation{authz.CatalogueRequestsManage, routes.reject})
	router.Method(http.MethodPost, "/api/v1/catalogue/requests/{requestId}/withdraw", agentOperation{authz.CatalogueRequestsManage, routes.withdraw})
	if config.Availability != nil {
		if config.AvailabilityPageItems == 0 || config.AvailabilityPageItems > 500 {
			return errors.New("catalogue availability page bound is invalid")
		}
		router.Method(http.MethodGet, "/api/v1/catalogue/availability/baseline", agentOperation{authz.CatalogueRequestsRead, routes.availabilityBaseline})
		router.Method(http.MethodGet, "/api/v1/catalogue/availability/disagreements", agentOperation{authz.CatalogueRequestsRead, routes.availabilityDisagreements})
		router.Method(http.MethodGet, "/api/v1/catalogue/availability/package", agentOperation{authz.CatalogueRequestsRead, routes.packageAvailability})
	}
	return nil
}

func validCatalogueRouteBound(value uint64) bool { return value != 0 && value < uint64(math.MaxInt64) }

type catalogueBrowserRoutes struct {
	config  CatalogueBrowserRoutesConfig
	browser ownerEnrollmentRoutes
}

var (
	catalogueRequestCreateSchema = strictObject{fields: map[string]strictRule{
		"kind": {kind: strictString}, "identity": {kind: strictString}, "justification": {kind: strictString},
	}, required: required("kind", "identity", "justification")}
	catalogueRequestApproveSchema = strictObject{fields: map[string]strictRule{"activateAgainstRevision": {kind: strictNumber}}}
	catalogueRequestRejectSchema  = strictObject{fields: map[string]strictRule{"rejectionReason": {kind: strictString}}, required: required("rejectionReason")}
)

func (routes catalogueBrowserRoutes) catalogue(w http.ResponseWriter, r *http.Request) {
	query, ok := routes.catalogueQuery(w, r)
	if !ok {
		return
	}
	session, ok := routes.readSession(w, r)
	if !ok {
		return
	}
	page, err := routes.config.Service.Catalogue(r.Context(), session, query)
	if err != nil {
		routes.writeFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, page)
}

func (routes catalogueBrowserRoutes) availabilityBaseline(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.readSession(w, r)
	if !ok {
		return
	}
	baseline, err := routes.config.Availability.CurrentBaseline(r.Context(), session)
	if err != nil {
		routes.writeFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, baseline)
}

func (routes catalogueBrowserRoutes) packageAvailability(w http.ResponseWriter, r *http.Request) {
	values, ok := routes.listQueryValues(w, r, map[string]struct{}{"kind": {}, "identity": {}})
	if !ok {
		return
	}
	session, ok := routes.readSession(w, r)
	if !ok {
		return
	}
	items, err := routes.config.Availability.PackageAvailability(r.Context(), session, values["kind"], values["identity"])
	if err != nil {
		routes.writeFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (routes catalogueBrowserRoutes) availabilityDisagreements(w http.ResponseWriter, r *http.Request) {
	values, ok := routes.listQueryValues(w, r, map[string]struct{}{"limit": {}})
	if !ok {
		return
	}
	limit := int32(routes.config.AvailabilityPageItems) // #nosec G115 -- mount validation bounds this value to 1...500.
	if raw := values["limit"]; raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 32)
		if err != nil || parsed < 1 || parsed > int64(limit) || strconv.FormatInt(parsed, 10) != raw {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
		limit = int32(parsed)
	}
	session, ok := routes.readSession(w, r)
	if !ok {
		return
	}
	disagreements, err := routes.config.Availability.ListDisagreements(r.Context(), session, limit)
	if err != nil {
		routes.writeFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{"items": disagreements, "limit": limit})
}
func (routes catalogueBrowserRoutes) listRequests(w http.ResponseWriter, r *http.Request) {
	query, ok := routes.requestQuery(w, r)
	if !ok {
		return
	}
	session, ok := routes.readSession(w, r)
	if !ok {
		return
	}
	page, err := routes.config.Service.ListRequests(r.Context(), session, query)
	if err != nil {
		routes.writeFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{
		"items":      catalogueRequestProjections(page.Items),
		"nextCursor": page.NextCursor,
		"limits": map[string]uint64{
			"justificationUtf8BytesMaximum":   routes.config.JustificationUTF8Bytes,
			"rejectionReasonUtf8BytesMaximum": routes.config.RejectionReasonUTF8Bytes,
		},
	})
}

func (routes catalogueBrowserRoutes) readPolicyProposal(w http.ResponseWriter, r *http.Request) {
	proposalID := chi.URLParam(r, "proposalId")
	if !canonicalid.Valid(proposalID) || !validOwnerOrAgentGET(r, routes.config.ExpectedOrigin) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	proposal, err := routes.config.Service.ReadPolicyProposal(r.Context(), session, proposalID)
	if err != nil {
		routes.writeFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, proposal)
}

func catalogueRequestProjections(requests []catalogue.Request) []map[string]any {
	items := make([]map[string]any, 0, len(requests))
	for _, request := range requests {
		items = append(items, catalogueRequestProjection(request))
	}
	return items
}

func (routes catalogueBrowserRoutes) create(w http.ResponseWriter, r *http.Request) {
	fields, session, key, ok := routes.mutationSession(w, r, catalogueRequestCreateSchema)
	if !ok {
		return
	}
	kind, kindOK := decodeJSONString(fields["kind"])
	identity, identityOK := decodeJSONString(fields["identity"])
	justification, justificationOK := decodeJSONString(fields["justification"])
	if !kindOK || !identityOK || !justificationOK || !validCatalogueKind(kind) || !validCatalogueText(identity, false, 0) || !validCatalogueText(justification, false, routes.config.JustificationUTF8Bytes) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	request, err := routes.config.Service.CreateRequest(r.Context(), session, catalogueMutation("create", "", key, kind, identity, justification, ""))
	if err != nil {
		routes.writeFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusCreated, catalogueRequestProjection(request))
}
func (routes catalogueBrowserRoutes) approve(w http.ResponseWriter, r *http.Request) {
	routes.decide(w, r, "approve", catalogueRequestApproveSchema)
}
func (routes catalogueBrowserRoutes) rebase(w http.ResponseWriter, r *http.Request) {
	routes.decide(w, r, "rebase", emptyObject)
}
func (routes catalogueBrowserRoutes) withdraw(w http.ResponseWriter, r *http.Request) {
	routes.decide(w, r, "withdraw", emptyObject)
}
func (routes catalogueBrowserRoutes) reject(w http.ResponseWriter, r *http.Request) {
	routes.decide(w, r, "reject", catalogueRequestRejectSchema)
}
func (routes catalogueBrowserRoutes) decide(w http.ResponseWriter, r *http.Request, action string, schema strictObject) {
	fields, session, key, ok := routes.mutationSession(w, r, schema)
	if !ok {
		return
	}
	requestID := chi.URLParam(r, "requestId")
	if !canonicalid.Valid(requestID) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	reason := ""
	if action == "reject" {
		var decoded bool
		reason, decoded = decodeJSONString(fields["rejectionReason"])
		if !decoded || !validCatalogueText(reason, false, routes.config.RejectionReasonUTF8Bytes) {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
	}
	mutation := catalogueMutation(action, requestID, key, "", "", "", reason)
	var request catalogue.Request
	var err error
	switch action {
	case "approve":
		if raw, present := fields["activateAgainstRevision"]; present {
			revision, parseErr := strconv.ParseUint(string(raw), 10, 63)
			if parseErr != nil || revision == 0 {
				writeFailure(w, FailureSet{Schema: errInvalidRequest})
				return
			}
			mutation = catalogueMutation("approve-and-activate:"+strconv.FormatUint(revision, 10), requestID, key, "", "", "", "")
			mutation.ActivateAgainstRevision = revision
		}
		request, err = routes.config.Service.ApproveRequest(r.Context(), session, mutation)
	case "rebase":
		request, err = routes.config.Service.RebaseRequest(r.Context(), session, mutation)
	case "reject":
		request, err = routes.config.Service.RejectRequest(r.Context(), session, mutation)
	default:
		request, err = routes.config.Service.WithdrawRequest(r.Context(), session, mutation)
	}
	if err != nil {
		routes.writeFailure(w, err)
		return
	}
	if action == "withdraw" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, catalogueRequestProjection(request))
}

func catalogueRequestProjection(request catalogue.Request) map[string]any {
	creator := map[string]any{"kind": request.Creator.Kind}
	if request.Creator.Kind == "console-user" && request.Creator.UserID != nil {
		creator["userId"] = *request.Creator.UserID
	}
	if request.Creator.Kind == "device-self-service" && request.Creator.DeviceID != nil && request.Creator.LocalUID != nil && request.Creator.AuditSessionID != nil {
		creator["deviceId"] = *request.Creator.DeviceID
		creator["localUser"] = map[string]any{
			"kind": "local-macos-user", "uid": *request.Creator.LocalUID, "auditSessionId": *request.Creator.AuditSessionID,
		}
	}
	return map[string]any{
		"requestId": request.ID, "kind": request.Kind, "identity": request.Identity,
		"globalPopularity": request.GlobalPopularity,
		"creator":          creator, "justification": request.Justification, "state": request.State,
		"createdAt": request.CreatedAt.Unix(), "stateChangedAt": request.StateChangedAt.Unix(),
		"stateChangedByUserId": request.StateChangedByUserID, "rejectionReason": request.RejectionReason,
		"proposedPolicyRevisionId": request.ProposedPolicyRevisionID,
		"activatedPolicyRevision":  request.ActivatedPolicyRevision,
	}
}
func (routes catalogueBrowserRoutes) readSession(w http.ResponseWriter, r *http.Request) (auth.Session, bool) {
	if !ownerTransportHeader(r, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(r, "Sec-Fetch-Mode", "cors") || headerPresent(r, "Content-Type") || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, false
	}
	origins := r.Header.Values("Origin")
	if len(origins) > 1 || (len(origins) == 1 && origins[0] != routes.config.ExpectedOrigin) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, false
	}
	return routes.browser.authorizeRequest(w, r)
}

func (routes catalogueBrowserRoutes) catalogueQuery(w http.ResponseWriter, r *http.Request) (catalogue.BrowserCatalogueListQuery, bool) {
	values, ok := routes.listQueryValues(w, r, map[string]struct{}{"search": {}, "kind": {}, "required": {}, "selfInstallable": {}, "sort": {}, "direction": {}, "cursor": {}})
	if !ok {
		return catalogue.BrowserCatalogueListQuery{}, false
	}
	required, requiredOK := catalogueBool(values["required"])
	selfInstallable, selfInstallableOK := catalogueBool(values["selfInstallable"])
	if !requiredOK || !selfInstallableOK {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return catalogue.BrowserCatalogueListQuery{}, false
	}
	query, err := catalogue.NormalizeBrowserCatalogueListQuery(catalogue.BrowserCatalogueListQuery{Search: values["search"], Kind: values["kind"], Required: required, SelfInstallable: selfInstallable, Sort: catalogue.BrowserCatalogueSort(values["sort"]), Direction: catalogue.BrowserSortDirection(values["direction"]), Cursor: values["cursor"]})
	if err != nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return catalogue.BrowserCatalogueListQuery{}, false
	}
	return query, true
}

func (routes catalogueBrowserRoutes) requestQuery(w http.ResponseWriter, r *http.Request) (catalogue.BrowserRequestListQuery, bool) {
	values, ok := routes.listQueryValues(w, r, map[string]struct{}{"search": {}, "state": {}, "kind": {}, "creatorKind": {}, "sort": {}, "direction": {}, "cursor": {}})
	if !ok {
		return catalogue.BrowserRequestListQuery{}, false
	}
	query, err := catalogue.NormalizeBrowserRequestListQuery(catalogue.BrowserRequestListQuery{Search: values["search"], State: catalogue.RequestState(values["state"]), Kind: values["kind"], CreatorKind: values["creatorKind"], Sort: catalogue.BrowserRequestSort(values["sort"]), Direction: catalogue.BrowserSortDirection(values["direction"]), Cursor: values["cursor"]})
	if err != nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return catalogue.BrowserRequestListQuery{}, false
	}
	return query, true
}

func (routes catalogueBrowserRoutes) listQueryValues(w http.ResponseWriter, r *http.Request, allowed map[string]struct{}) (map[string]string, bool) {
	query := r.URL.Query()
	values := make(map[string]string, len(query))
	for key, raw := range query {
		if _, permitted := allowed[key]; !permitted || len(raw) != 1 || raw[0] == "" || !utf8.ValidString(raw[0]) || uint64(len(raw[0])) > routes.config.CursorUTF8Bytes {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return nil, false
		}
		values[key] = raw[0]
	}
	return values, true
}

func catalogueBool(value string) (*bool, bool) {
	if value == "" {
		return nil, true
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil || (value != "true" && value != "false") {
		return nil, false
	}
	return &parsed, true
}
func (routes catalogueBrowserRoutes) mutationSession(w http.ResponseWriter, r *http.Request, schema strictObject) (map[string]json.RawMessage, auth.Session, string, bool) {
	if !routes.browser.validSchemaRequest(r) || headerPresent(r, "Content-Encoding") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return nil, auth.Session{}, "", false
	}
	fields, ok := catalogueStrictBody(w, r, schema)
	if !ok {
		return nil, auth.Session{}, "", false
	}
	key, keyOK := exactNonEmptyVisibleHeader(r, "Idempotency-Key")
	if !keyOK {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return nil, auth.Session{}, "", false
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	return fields, session, key, ok
}
func catalogueStrictBody(w http.ResponseWriter, r *http.Request, schema strictObject) (map[string]json.RawMessage, bool) {
	if r.Body == nil || browserauth.BrowserAuthOuterIngressBytes >= uint64(math.MaxInt64) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, int64(browserauth.BrowserAuthOuterIngressBytes)+1))
	if err != nil || uint64(len(raw)) > browserauth.BrowserAuthOuterIngressBytes {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return nil, false
	}
	fields, err := decodeStrictObject(raw, schema)
	if err != nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return nil, false
	}
	return fields, true
}
func catalogueMutation(action, requestID, key, kind, identity, justification, reason string) CatalogueRequestMutation {
	fingerprintInput := action + "\x00" + requestID + "\x00" + kind + "\x00" + identity + "\x00" + justification + "\x00" + reason
	idempotency := sha256.Sum256([]byte("brewmdm.catalogue.request.idempotency/v1\x00" + key))
	fingerprint := sha256.Sum256([]byte("brewmdm.catalogue.request.mutation/v1\x00" + fingerprintInput))
	return CatalogueRequestMutation{RequestID: requestID, Kind: kind, Identity: identity, Justification: justification, RejectionReason: reason, IdempotencyDigest: idempotency[:], RequestFingerprint: fingerprint[:]}
}
func validCatalogueKind(value string) bool { return value == "formula" || value == "cask" }
func validCatalogueText(value string, empty bool, maximum uint64) bool {
	return utf8.ValidString(value) && (empty || value != "") && (maximum == 0 || uint64(len(value)) <= maximum)
}
func (routes catalogueBrowserRoutes) writeFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, catalogue.ErrInvalidRequest), errors.Is(err, catalogue.ErrAvailabilityInvalid):
		writeFailure(w, FailureSet{Schema: err})
	case errors.Is(err, catalogue.ErrForbidden):
		writeFailure(w, FailureSet{Authorization: err})
	case errors.Is(err, catalogue.ErrAvailabilityMissing):
		writeFailure(w, FailureSet{Resource: err})
	case errors.Is(err, catalogue.ErrNotFound):
		writeFailure(w, FailureSet{Resource: err})
	case errors.Is(err, catalogue.ErrTerminalRequest), errors.Is(err, catalogue.ErrConflict):
		writeFailure(w, FailureSet{State: err})
	default:
		writeFailure(w, FailureSet{Dependency: err})
	}
}

func (routes catalogueBrowserRoutes) setPresentation(w http.ResponseWriter, r *http.Request) {
	if !routes.browser.validSchemaRequest(r) || r.URL.RawQuery != "" || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	schema := strictObject{fields: map[string]strictRule{
		"kind": {kind: strictString}, "identity": {kind: strictString},
		"description": {kind: strictString}, "category": {kind: strictString}, "iconPNG": {kind: strictString},
	}, required: required("kind", "identity")}
	fields, ok := readStrictBody(w, r, schema, adminapi.CataloguePresentationLimitsV1().BodyBytes)
	if !ok {
		return
	}
	values := map[string]string{}
	for name, raw := range fields {
		value, valid := decodeJSONString(raw)
		if !valid {
			writeFailure(w, FailureSet{Schema: errInvalidRequest, Parameter: name})
			return
		}
		values[name] = value
	}
	saved, err := routes.config.Service.SetPresentation(r.Context(), session, values["kind"], values["identity"], values["description"], values["category"], values["iconPNG"])
	if err != nil {
		routes.writeFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, saved)
}
