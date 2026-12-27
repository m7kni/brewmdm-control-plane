package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"

	"github.com/go-chi/chi/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

type BrewfileService interface {
	Create(context.Context, auth.Session, brewfile.CreateInput) (brewfile.Set, error)
	Revise(context.Context, auth.Session, brewfile.ReviseInput) (brewfile.Set, error)
	List(context.Context, auth.Session) ([]brewfile.Set, error)
	SearchNames(context.Context, auth.Session, string, adminapi.Limits) (brewfile.SearchPage, error)
	Activate(context.Context, auth.Session, brewfile.ActivateInput) (brewfile.ActivationReceipt, error)
	History(context.Context, auth.Session, string) ([]brewfile.History, error)
}
type BrewfileRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        BrewfileService
	ExpectedOrigin string
}

func MountBrewfileRoutes(router chi.Router, config *BrewfileRoutesConfig) error {
	if config == nil {
		return nil
	}
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("complete brewfile route dependencies are required")
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		return err
	}
	routes := brewfileRoutes{browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}, service: config.Service, limits: limits}
	router.Method(http.MethodGet, "/api/v1/brewfiles", agentOperation{authz.BrewfilesManage, routes.list})
	router.Method(http.MethodGet, "/api/v1/brewfiles/search", agentOperation{authz.BrewfilesManage, routes.search})
	router.Method(http.MethodPost, "/api/v1/brewfiles", agentOperation{authz.BrewfilesManage, routes.create})
	router.Method(http.MethodPut, "/api/v1/brewfiles/{brewfileId}", agentOperation{authz.BrewfilesManage, routes.revise})
	router.Method(http.MethodPost, "/api/v1/brewfiles/{brewfileId}/activate", agentOperation{authz.BrewfilesManage, routes.activate})
	router.Method(http.MethodGet, "/api/v1/brewfiles/{brewfileId}/history", agentOperation{authz.BrewfilesManage, routes.history})
	mountBrewfileLegacyPublicationRoutes(router, routes)
	return nil
}

type brewfileRoutes struct {
	browser ownerEnrollmentRoutes
	service BrewfileService
	limits  adminapi.Limits
}

func (x brewfileRoutes) search(w http.ResponseWriter, r *http.Request) {
	if uint64(len(r.URL.RawQuery)) > 3*x.limits.CursorUTF8Bytes+uint64(len("search=")) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	params, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(params) != 1 || len(params["search"]) != 1 {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	copyRequest := r.Clone(r.Context())
	copyRequest.URL.RawQuery = ""
	if !(mdmDeviceRoutes{config: MDMDeviceRoutesConfig{ExpectedOrigin: x.browser.expectedOrigin}}).validGET(copyRequest) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	page, err := x.service.SearchNames(r.Context(), session, params.Get("search"), x.limits)
	if err != nil {
		x.failure(w, err)
		return
	}
	body, err := json.Marshal(page)
	if err != nil || uint64(len(body)) > x.limits.ResponseBytes {
		x.failure(w, brewfile.ErrUnavailable)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (x brewfileRoutes) validRead(r *http.Request) bool {
	return r != nil && len(r.URL.Query()) == 0 && !headerPresent(r, "Content-Type") && !headerPresent(r, "Content-Encoding") && !headerPresent(r, "Idempotency-Key") && ownerTransportHeader(r, "Sec-Fetch-Site", "same-origin") && ownerTransportHeader(r, "Sec-Fetch-Mode", "cors")
}
func (x brewfileRoutes) list(w http.ResponseWriter, r *http.Request) {
	if !x.validRead(r) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	s, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	sets, e := x.service.List(r.Context(), s)
	if e != nil {
		x.failure(w, e)
		return
	}
	if sets == nil {
		sets = []brewfile.Set{}
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{"items": sets})
}

var brewfileTargetSchema = strictObject{fields: map[string]strictRule{"groupId": {kind: strictString}, "revision": {kind: strictNumber}, "priority": {kind: strictNumber}}, required: required("groupId", "revision", "priority")}
var brewfileCreateSchema = strictObject{fields: map[string]strictRule{"name": {kind: strictString}, "source": {kind: strictString}, "authoritative": {kind: strictBoolean}, "targetGroup": {kind: strictObjectKind, object: brewfileTargetSchema}, "targetDeviceId": {kind: strictString}}, required: required("name", "source", "authoritative")}

func (x brewfileRoutes) create(w http.ResponseWriter, r *http.Request) { x.save(w, r, false) }
func (x brewfileRoutes) revise(w http.ResponseWriter, r *http.Request) { x.save(w, r, true) }
func (x brewfileRoutes) save(w http.ResponseWriter, r *http.Request, revise bool) {
	if !x.browser.validSchemaRequest(r) || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") || r.Body == nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, e := io.ReadAll(io.LimitReader(r.Body, int64(browserauth.BrowserAuthOuterIngressBytes)+1))
	if e != nil || uint64(len(raw)) > browserauth.BrowserAuthOuterIngressBytes {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	schema := brewfileCreateSchema
	if revise {
		if !canonicalid.Valid(chi.URLParam(r, "brewfileId")) {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
		schema = strictObject{fields: map[string]strictRule{}, required: required("name", "source", "authoritative", "expectedConfigurationRevision")}
		for key, rule := range brewfileCreateSchema.fields {
			schema.fields[key] = rule
		}
		schema.fields["expectedConfigurationRevision"] = strictRule{kind: strictNumber}
	}
	fields, e := decodeStrictObject(raw, schema)
	if e != nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	var name, source string
	var authoritative bool
	if json.Unmarshal(fields["name"], &name) != nil || json.Unmarshal(fields["source"], &source) != nil || json.Unmarshal(fields["authoritative"], &authoritative) != nil || name == "" || source == "" {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	var target *brewfile.TargetGroup
	if value, ok := fields["targetGroup"]; ok {
		var v brewfile.TargetGroup
		if json.Unmarshal(value, &v) != nil {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
		target = &v
	}
	var targetDeviceID *string
	if value, ok := fields["targetDeviceId"]; ok {
		var v string
		if json.Unmarshal(value, &v) != nil || !canonicalid.Valid(v) || target != nil {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
		targetDeviceID = &v
	}
	s, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	input := brewfile.CreateInput{Name: name, Source: source, Authoritative: authoritative, TargetGroup: target, TargetDeviceID: targetDeviceID}
	var result brewfile.Set
	status := http.StatusCreated
	if revise {
		var expected uint64
		if json.Unmarshal(fields["expectedConfigurationRevision"], &expected) != nil || expected == 0 || expected >= 1<<53-1 {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
		result, e = x.service.Revise(r.Context(), s, brewfile.ReviseInput{ID: chi.URLParam(r, "brewfileId"), ExpectedConfigurationRevision: expected, CreateInput: input})
		status = http.StatusOK
	} else {
		result, e = x.service.Create(r.Context(), s, input)
	}
	if e != nil {
		x.failure(w, e)
		return
	}
	writeNoStoreJSON(w, status, result)
}
func (x brewfileRoutes) activate(w http.ResponseWriter, r *http.Request) {
	if !x.browser.validSchemaRequest(r) || headerPresent(r, "Content-Encoding") || r.Body == nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	key, ok := exactNonEmptyVisibleHeader(r, "Idempotency-Key")
	if !ok || !validAgentIdempotencyKey(key) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	id := chi.URLParam(r, "brewfileId")
	if !canonicalid.Valid(id) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, e := io.ReadAll(io.LimitReader(r.Body, int64(browserauth.BrowserAuthOuterIngressBytes)+1))
	if e != nil || uint64(len(raw)) > browserauth.BrowserAuthOuterIngressBytes {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	var body struct {
		ExpectedRevision uint64 `json:"expectedRevision"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&body) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	s, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	idempotency := sha256.Sum256([]byte("brewmdm.brewfile.activate.idempotency/v1\x00" + key))
	fingerprintMaterial := append([]byte("brewmdm.brewfile.activate.request/v1\x00"+id+"\x00"), raw...)
	fingerprint := sha256.Sum256(fingerprintMaterial)
	result, e := x.service.Activate(r.Context(), s, brewfile.ActivateInput{ID: id, ExpectedRevision: body.ExpectedRevision, IdempotencyDigest: endpoint.IdempotencyDigest(idempotency[:]), RequestFingerprint: endpoint.RequestFingerprint(fingerprint[:])})
	if e != nil {
		x.failure(w, e)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, result)
}
func (x brewfileRoutes) history(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "brewfileId")
	if !x.validRead(r) || !canonicalid.Valid(id) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	s, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	history, e := x.service.History(r.Context(), s, id)
	if e != nil {
		x.failure(w, e)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{"items": history})
}
func (x brewfileRoutes) failure(w http.ResponseWriter, e error) {
	if codeownership.WriteConflict(w, e) {
		return
	}
	var conflict *brewfile.SelectorConflictError
	if errors.As(e, &conflict) {
		writeNoStoreJSON(w, http.StatusConflict, map[string]any{"error": "selector-conflict", "deviceId": conflict.DeviceID, "groups": []any{map[string]any{"id": conflict.FirstGroupID, "name": conflict.FirstGroupName}, map[string]any{"id": conflict.SecondGroupID, "name": conflict.SecondGroupName}}})
		return
	}
	switch {
	case errors.Is(e, brewfile.ErrInvalidInput):
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
	case errors.Is(e, brewfile.ErrForbidden):
		writeFailure(w, FailureSet{Authorization: e})
	case errors.Is(e, brewfile.ErrRevisionConflict):
		writeNoStoreJSON(w, http.StatusConflict, map[string]any{"error": "resource-conflict", "cause": "The saved configuration changed. Refresh Brewfiles before saving again.", "retryable": false})
	case errors.Is(e, policy.ErrActivationConflict):
		writeNoStoreJSON(w, http.StatusConflict, map[string]any{"error": "resource-conflict", "cause": "The activation head changed. Refresh Brewfiles before activating again.", "retryable": false})
	case errors.Is(e, brewfile.ErrUnqualifiedContribution):
		writeNoStoreJSON(w, http.StatusConflict, map[string]any{"error": "resource-conflict", "retryable": false})
	case errors.Is(e, brewfile.ErrNotFound):
		writeFailure(w, FailureSet{State: e})
	default:
		writeFailure(w, FailureSet{Dependency: e})
	}
}
