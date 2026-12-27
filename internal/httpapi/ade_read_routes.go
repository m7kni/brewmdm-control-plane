package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/url"
	"strconv"

	"github.com/go-chi/chi/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/aderead"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/betaprogramme"
)

type ADEReadService interface {
	SetBetaChoice(context.Context, auth.Session, aderead.BetaChoiceRequest) error
	TokenStatus(context.Context, auth.Session) (aderead.TokenStatus, error)
	Search(context.Context, auth.Session, string, string) (aderead.Page, error)
	FilteredList(context.Context, auth.Session, string, aderead.Filters) (aderead.FilteredPage, error)
	Get(context.Context, auth.Session, string) (aderead.Detail, error)
	ForEnrolment(context.Context, auth.Session, string) (aderead.Page, error)
	ForDevice(context.Context, auth.Session, string) (aderead.Page, error)
}
type ADEReadRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        ADEReadService
	ManualSync     func(context.Context, auth.Session) error
	ExpectedOrigin string
	Limits         adminapi.Limits
}

const (
	betaChoicePath     = "/api/v1/mdm/beta-choice"
	adeManualSyncPath  = "/api/v1/mdm/ade-device-sync"
	adeTokenStatusPath = "/api/v1/mdm/ade/token-status" // #nosec G101 -- a public route, not a credential.
)

func MountADEReadRoutes(router chi.Router, config ADEReadRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) || config.Limits.PageItems == 0 || config.Limits.CursorUTF8Bytes == 0 || config.Limits.ResponseBytes == 0 || config.Limits.ResponseBytes >= math.MaxInt64 {
		return errors.New("complete ADE read dependencies are required")
	}
	routes := adeReadRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}, get: mdmDeviceRoutes{config: MDMDeviceRoutesConfig{ExpectedOrigin: config.ExpectedOrigin}}}
	if config.ManualSync != nil {
		router.Method(http.MethodPost, adeManualSyncPath, agentOperation{"", routes.manualSync})
	}
	router.Method(http.MethodPost, betaChoicePath, agentOperation{"", routes.betaChoice})
	router.Method(http.MethodGet, adeTokenStatusPath, agentOperation{authz.FleetRead, routes.tokenStatus})
	router.Method(http.MethodGet, "/api/v1/mdm/ade-devices", agentOperation{authz.FleetRead, routes.list})
	router.Method(http.MethodGet, "/api/v1/mdm/ade-devices/{recordId}", agentOperation{authz.FleetRead, routes.detail})
	router.Method(http.MethodGet, "/api/v1/mdm/enrolments/{enrolmentId}/ade", agentOperation{authz.FleetRead, routes.enrolment})
	router.Method(http.MethodGet, "/api/v1/devices/{deviceId}/ade", agentOperation{authz.FleetRead, routes.device})
	return nil
}

type adeReadRoutes struct {
	config  ADEReadRoutesConfig
	browser ownerEnrollmentRoutes
	get     mdmDeviceRoutes
}

func (r adeReadRoutes) manualSync(w http.ResponseWriter, req *http.Request) {
	if req.URL.RawQuery != "" || req.URL.ForceQuery || headerPresent(req, "Content-Encoding") || headerPresent(req, "Idempotency-Key") || !r.browser.validSchemaRequest(req) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, req)
	if !ok {
		return
	}
	if _, ok := readStrictBody(w, req, strictObject{}, int64(len("{}"))); !ok {
		return
	}
	var limited *adesync.ManualCooldownError
	switch err := r.config.ManualSync(req.Context(), session); {
	case err == nil:
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, auth.ErrOwnerSessionForbidden):
		writeFailure(w, FailureSet{Authorization: err})
	case errors.Is(err, auth.ErrOwnerSessionUnavailable):
		writeFailure(w, FailureSet{Authentication: auth.ErrSessionUnavailable})
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.FormatInt(limited.RetryAfterSeconds, 10))
		writeFailure(w, FailureSet{Budget: err})
	default:
		writeFailure(w, FailureSet{Dependency: aderead.ErrUnavailable})
	}
}

func (r adeReadRoutes) betaChoice(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if req.URL.RawQuery != "" || req.URL.ForceQuery || headerPresent(req, "Content-Encoding") || headerPresent(req, "Idempotency-Key") || !r.browser.validSchemaRequest(req) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, req)
	if !ok {
		return
	}
	schema := strictObject{required: required("serialNumber", "operatingSystem", "policyMode", "programme"), fields: map[string]strictRule{"serialNumber": {kind: strictString}, "operatingSystem": {kind: strictString}, "policyMode": {kind: strictString}, "programme": {kind: strictString}, "minimumOSVersion": {kind: strictString}, "minimumBuildVersion": {kind: strictString}}}
	fields, ok := readStrictBody(w, req, schema, int64(r.config.Limits.ResponseBytes)) // #nosec G115 -- bounded at mount.
	if !ok {
		return
	}
	serial, _ := decodeJSONString(fields["serialNumber"])
	os, _ := decodeJSONString(fields["operatingSystem"])
	mode, _ := decodeJSONString(fields["policyMode"])
	programme, _ := decodeJSONString(fields["programme"])
	// The minimum pair is optional; an absent field decodes as empty.
	minimumVersion, _ := decodeJSONString(fields["minimumOSVersion"])
	minimumBuild, _ := decodeJSONString(fields["minimumBuildVersion"])
	choice := aderead.BetaChoiceRequest{Serial: serial, OS: os, Mode: mode, Programme: programme, MinimumOSVersion: minimumVersion, MinimumBuildVersion: minimumBuild}
	switch err := r.config.Service.SetBetaChoice(req.Context(), session, choice); {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, auth.ErrOwnerSessionForbidden):
		writeFailure(w, FailureSet{Authorization: err})
	case errors.Is(err, auth.ErrOwnerSessionUnavailable):
		writeFailure(w, FailureSet{Authentication: auth.ErrSessionUnavailable})
	case errors.Is(err, betaprogramme.ErrPolicyIneligible):
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
	default:
		writeFailure(w, FailureSet{Dependency: aderead.ErrUnavailable})
	}
}

func (r adeReadRoutes) tokenStatus(w http.ResponseWriter, req *http.Request) {
	if !r.get.validGET(req) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, req)
	if !ok {
		return
	}
	out, err := r.config.Service.TokenStatus(req.Context(), session)
	r.respond(w, out, err)
}

func (r adeReadRoutes) list(w http.ResponseWriter, req *http.Request) {
	query, ok := r.listQuery(req)
	if !ok {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, req)
	if !ok {
		return
	}
	if query.filters != nil {
		out, err := r.config.Service.FilteredList(req.Context(), session, query.cursor, *query.filters)
		r.respond(w, out, err)
		return
	}
	out, err := r.config.Service.Search(req.Context(), session, query.cursor, query.search)
	r.respond(w, out, err)
}
func (r adeReadRoutes) detail(w http.ResponseWriter, req *http.Request) {
	id := chi.URLParam(req, "recordId")
	_, err := aderead.Serial(id)
	if !r.get.validGET(req) || err != nil || uint64(len(id)) > r.config.Limits.CursorUTF8Bytes {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, req)
	if !ok {
		return
	}
	out, err := r.config.Service.Get(req.Context(), session, id)
	r.respond(w, out, err)
}
func (r adeReadRoutes) enrolment(w http.ResponseWriter, req *http.Request) { r.reverse(w, req, true) }
func (r adeReadRoutes) device(w http.ResponseWriter, req *http.Request)    { r.reverse(w, req, false) }
func (r adeReadRoutes) reverse(w http.ResponseWriter, req *http.Request, enrolment bool) {
	key := "deviceId"
	if enrolment {
		key = "enrolmentId"
	}
	id := chi.URLParam(req, key)
	if !r.get.validGET(req) || !canonicalid.Valid(id) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, req)
	if !ok {
		return
	}
	var out aderead.Page
	var err error
	if enrolment {
		out, err = r.config.Service.ForEnrolment(req.Context(), session, id)
	} else {
		out, err = r.config.Service.ForDevice(req.Context(), session, id)
	}
	r.respond(w, out, err)
}

// cursor is also used by the ADE profile assignment page. That endpoint
// accepts only a cursor; device search does not change its query contract.
func (r adeReadRoutes) cursor(req *http.Request) (string, bool) {
	if req == nil {
		return "", false
	}
	copyRequest := req.Clone(req.Context())
	copyURL := *req.URL
	copyURL.RawQuery = ""
	copyURL.ForceQuery = false
	copyRequest.URL = &copyURL
	if !r.get.validGET(copyRequest) || req.URL.ForceQuery {
		return "", false
	}
	if req.URL.RawQuery == "" {
		return "", true
	}
	if uint64(len(req.URL.RawQuery)) > 3*r.config.Limits.CursorUTF8Bytes+uint64(len("cursor=")) {
		return "", false
	}
	values, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || len(values) != 1 || len(values["cursor"]) != 1 {
		return "", false
	}
	cursor := values["cursor"][0]
	_, err = aderead.Serial(cursor)
	return cursor, err == nil && uint64(len(cursor)) <= r.config.Limits.CursorUTF8Bytes
}

type adeListQuery struct {
	cursor, search string
	filters        *aderead.Filters
}

func (r adeReadRoutes) listQuery(req *http.Request) (adeListQuery, bool) {
	var query adeListQuery
	if req == nil {
		return query, false
	}
	copyRequest := req.Clone(req.Context())
	copyURL := *req.URL
	copyURL.RawQuery = ""
	copyURL.ForceQuery = false
	copyRequest.URL = &copyURL
	bound := r.config.Limits.CursorUTF8Bytes
	if !r.get.validGET(copyRequest) || req.URL.ForceQuery ||
		uint64(len(req.URL.RawQuery)) > 12*bound+uint64(len("view=filtered&cursor=&serial=&assignment=no-longer-assigned&profile=&enrolment=awaiting&model=")) {
		return query, false
	}
	values, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || (req.URL.RawQuery != "" && len(values) == 0) {
		return query, false
	}
	filtered := values.Has("view")
	if filtered && values.Get("view") != "filtered" || !filtered && uint64(len(req.URL.RawQuery)) > 6*bound+uint64(len("cursor=&search=")) {
		return query, false
	}
	for name, list := range values {
		if len(list) != 1 {
			return query, false
		}
		switch name {
		case "cursor":
		case "search":
			if filtered {
				return query, false
			}
		case "view", "serial", "assignment", "profile", "enrolment", "model":
			if !filtered || list[0] == "" {
				return query, false
			}
		default:
			return query, false
		}
	}
	query.cursor = values.Get("cursor")
	if values.Has("cursor") {
		if _, err := aderead.Serial(query.cursor); err != nil || uint64(len(query.cursor)) > bound {
			return query, false
		}
	}
	if filtered {
		query.filters = &aderead.Filters{
			Serial: values.Get("serial"), Assignment: values.Get("assignment"), Profile: values.Get("profile"),
			Enrolment: values.Get("enrolment"), Model: values.Get("model"),
		}
	} else {
		query.search = values.Get("search")
	}
	return query, true
}
func (r adeReadRoutes) respond(w http.ResponseWriter, out any, err error) {
	if err != nil {
		switch {
		case errors.Is(err, aderead.ErrInvalid):
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
		case errors.Is(err, aderead.ErrForbidden):
			writeFailure(w, FailureSet{Authorization: err})
		case errors.Is(err, aderead.ErrNotFound):
			writeFailure(w, FailureSet{Resource: err})
		default:
			writeFailure(w, FailureSet{Dependency: aderead.ErrUnavailable})
		}
		return
	}
	body, err := json.Marshal(out)
	if err != nil || uint64(len(body)) > r.config.Limits.ResponseBytes {
		writeFailure(w, FailureSet{Dependency: aderead.ErrUnavailable})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}
