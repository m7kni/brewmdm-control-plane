package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
)

// ManagedScriptService is the console's script library. Every method rechecks
// its script capability in its own transaction.
type ManagedScriptService interface {
	List(context.Context, auth.Session) ([]managedscript.Summary, error)
	Get(context.Context, auth.Session, string) (managedscript.Script, error)
	Create(context.Context, auth.Session, managedscript.CreateInput) (managedscript.Script, error)
	Revise(context.Context, auth.Session, string, managedscript.Draft) (managedscript.Script, error)
	Archive(context.Context, auth.Session, string) error
	SetAssignments(context.Context, auth.Session, string, []managedscript.AssignmentInput) ([]managedscript.Assignment, error)
	RunNow(context.Context, auth.Session, string, []string, int64) ([]managedscript.RunRequest, error)
	ScheduleRun(context.Context, auth.Session, string, []string, int64, time.Time) ([]managedscript.RunRequest, error)
	ScheduledRuns(context.Context, auth.Session, managedscript.ScheduledRunFilter) ([]managedscript.ScheduledRun, error)
	CancelScheduledRun(context.Context, auth.Session, string, string) error
	Runs(context.Context, auth.Session, managedscript.RunFilter) ([]managedscript.RunView, error)
	ClosedRequests(context.Context, auth.Session, managedscript.RunFilter) ([]managedscript.ClosedRequest, error)
	WaitingForUser(context.Context, auth.Session, managedscript.RunFilter) ([]managedscript.WaitingRun, error)
}

type ManagedScriptRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        ManagedScriptService
	ExpectedOrigin string
	RequestBytes   uint64
}

const (
	managedScriptsPath              = "/api/v1/scripts"
	managedScriptPath               = "/api/v1/scripts/{scriptId}"
	managedScriptRevisions          = "/api/v1/scripts/{scriptId}/revisions"
	managedScriptArchive            = "/api/v1/scripts/{scriptId}/archive"
	managedScriptAssignments        = "/api/v1/scripts/{scriptId}/assignments"
	managedScriptRunNow             = "/api/v1/scripts/{scriptId}/runs"
	managedScriptScheduledRuns      = "/api/v1/scripts/{scriptId}/scheduled-runs"
	managedScriptCancelScheduledRun = "/api/v1/scripts/{scriptId}/scheduled-runs/{requestId}/cancel"
	managedScriptDeviceRuns         = "/api/v1/devices/{deviceId}/script-runs"
)

// MountManagedScriptRoutes mounts the script library, assignment, run now,
// scheduled run and results routes. Writes need scripts.manage; reads, Run now
// and scheduled run cancellation need scripts.run. An Owner's agent credential
// holds both.
func MountManagedScriptRoutes(r chi.Router, c *ManagedScriptRoutesConfig) error {
	if c == nil {
		return nil
	}
	if r == nil || c.Sessions == nil || c.Service == nil || !validHTTPSOrigin(c.ExpectedOrigin) || c.RequestBytes == 0 || c.RequestBytes > math.MaxInt64 {
		return errors.New("managed script route dependencies are required")
	}
	x := managedScriptRoutes{browser: ownerEnrollmentRoutes{sessions: c.Sessions, expectedOrigin: c.ExpectedOrigin}, service: c.Service, requestBytes: c.RequestBytes}
	r.Method(http.MethodGet, managedScriptsPath, agentOperation{authz.ScriptsRun, x.list})
	r.Method(http.MethodPost, managedScriptsPath, agentOperation{authz.ScriptsManage, x.create})
	r.Method(http.MethodGet, managedScriptPath, agentOperation{authz.ScriptsRun, x.get})
	r.Method(http.MethodPost, managedScriptRevisions, agentOperation{authz.ScriptsManage, x.revise})
	r.Method(http.MethodPost, managedScriptArchive, agentOperation{authz.ScriptsManage, x.archive})
	r.Method(http.MethodPut, managedScriptAssignments, agentOperation{authz.ScriptsManage, x.assign})
	r.Method(http.MethodPost, managedScriptRunNow, agentOperation{authz.ScriptsRun, x.runNow})
	r.Method(http.MethodGet, managedScriptRunNow, agentOperation{authz.ScriptsRun, x.scriptRuns})
	r.Method(http.MethodGet, managedScriptScheduledRuns, agentOperation{authz.ScriptsRun, x.scheduledRuns})
	r.Method(http.MethodPost, managedScriptCancelScheduledRun, agentOperation{authz.ScriptsRun, x.cancelScheduledRun})
	r.Method(http.MethodGet, managedScriptDeviceRuns, agentOperation{authz.ScriptsRun, x.deviceRuns})
	return nil
}

type managedScriptRoutes struct {
	browser      ownerEnrollmentRoutes
	service      ManagedScriptService
	requestBytes uint64
}

func (x managedScriptRoutes) failure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, managedscript.ErrBodyMark):
		writeFailure(w, FailureSet{Schema: errScriptBodyMark, Parameter: "body"})
	case errors.Is(err, targetplatform.ErrLinux):
		writeFailure(w, FailureSet{State: err})
	case errors.Is(err, managedscript.ErrInvalid):
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
	case errors.Is(err, managedscript.ErrForbidden):
		writeFailure(w, FailureSet{Authorization: err})
	case errors.Is(err, managedscript.ErrNotFound):
		writeFailure(w, FailureSet{Resource: err})
	case errors.Is(err, managedscript.ErrConflict):
		writeFailure(w, FailureSet{State: err})
	default:
		writeFailure(w, FailureSet{Dependency: err})
	}
}

func (x managedScriptRoutes) validRead(r *http.Request) bool {
	return r != nil && !headerPresent(r, "Content-Type") && !headerPresent(r, "Content-Encoding") && !headerPresent(r, "Idempotency-Key") &&
		ownerTransportHeader(r, "Sec-Fetch-Site", "same-origin") && ownerTransportHeader(r, "Sec-Fetch-Mode", "cors")
}

// readRequest admits a GET with no body and no query.
func (x managedScriptRoutes) readRequest(w http.ResponseWriter, r *http.Request, allowQuery bool) (auth.Session, bool) {
	if !x.validRead(r) || (!allowQuery && (r.URL.RawQuery != "" || r.URL.ForceQuery)) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, false
	}
	return x.browser.authorizeRequest(w, r)
}

// writeRequest reads one closed JSON body within the manifest's request budget.
func (x managedScriptRoutes) writeRequest(w http.ResponseWriter, r *http.Request) (auth.Session, []byte, bool) {
	if !x.browser.validSchemaRequest(r) || r.URL.RawQuery != "" || r.URL.ForceQuery || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, nil, false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(x.requestBytes))) // #nosec G115 -- route construction bounds RequestBytes to MaxInt64.
	if err != nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, nil, false
	}
	session, ok := x.browser.authorizeRequest(w, r)
	return session, body, ok
}

func decodeClosed(body []byte, target any) bool {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil {
		return false
	}
	_, err := decoder.Token()
	return errors.Is(err, io.EOF)
}

func (x managedScriptRoutes) list(w http.ResponseWriter, r *http.Request) {
	session, ok := x.readRequest(w, r, false)
	if !ok {
		return
	}
	items, err := x.service.List(r.Context(), session)
	if err != nil {
		x.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (x managedScriptRoutes) get(w http.ResponseWriter, r *http.Request) {
	session, ok := x.readRequest(w, r, false)
	if !ok {
		return
	}
	script, err := x.service.Get(r.Context(), session, chi.URLParam(r, "scriptId"))
	if err != nil {
		x.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, script)
}

func (x managedScriptRoutes) create(w http.ResponseWriter, r *http.Request) {
	session, body, ok := x.writeRequest(w, r)
	if !ok {
		return
	}
	var input managedscript.CreateInput
	if !decodeClosed(body, &input) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	script, err := x.service.Create(r.Context(), session, input)
	if err != nil {
		x.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusCreated, script)
}

func (x managedScriptRoutes) revise(w http.ResponseWriter, r *http.Request) {
	session, body, ok := x.writeRequest(w, r)
	if !ok {
		return
	}
	var draft managedscript.Draft
	if !decodeClosed(body, &draft) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	script, err := x.service.Revise(r.Context(), session, chi.URLParam(r, "scriptId"), draft)
	if err != nil {
		x.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusCreated, script)
}

func (x managedScriptRoutes) archive(w http.ResponseWriter, r *http.Request) {
	session, body, ok := x.writeRequest(w, r)
	if !ok {
		return
	}
	var exact map[string]json.RawMessage
	if !decodeClosed(body, &exact) || exact == nil || len(exact) != 0 {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	if err := x.service.Archive(r.Context(), session, chi.URLParam(r, "scriptId")); err != nil {
		x.failure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (x managedScriptRoutes) assign(w http.ResponseWriter, r *http.Request) {
	session, body, ok := x.writeRequest(w, r)
	if !ok {
		return
	}
	var input struct {
		Assignments *[]managedscript.AssignmentInput `json:"assignments"`
	}
	if !decodeClosed(body, &input) || input.Assignments == nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	assignments, err := x.service.SetAssignments(r.Context(), session, chi.URLParam(r, "scriptId"), *input.Assignments)
	if err != nil {
		x.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{"assignments": assignments})
}

func (x managedScriptRoutes) runNow(w http.ResponseWriter, r *http.Request) {
	session, body, ok := x.writeRequest(w, r)
	if !ok {
		return
	}
	var input struct {
		DeviceIDs        *[]string `json:"deviceIds"`
		ApprovedRevision int64     `json:"approvedRevision"`
		StartsAt         *string   `json:"startsAt"`
	}
	if !decodeClosed(body, &input) || input.DeviceIDs == nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	var requests []managedscript.RunRequest
	var err error
	if input.StartsAt != nil {
		startsAt, parseErr := time.Parse(time.RFC3339Nano, *input.StartsAt)
		if parseErr != nil {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
		requests, err = x.service.ScheduleRun(r.Context(), session, chi.URLParam(r, "scriptId"), *input.DeviceIDs, input.ApprovedRevision, startsAt)
	} else {
		requests, err = x.service.RunNow(r.Context(), session, chi.URLParam(r, "scriptId"), *input.DeviceIDs, input.ApprovedRevision)
	}
	if err != nil {
		x.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusCreated, map[string]any{"requests": requests})
}

func scheduledRunFilter(values url.Values) (managedscript.ScheduledRunFilter, bool) {
	var filter managedscript.ScheduledRunFilter
	for name, list := range values {
		if len(list) != 1 {
			return filter, false
		}
		value := list[0]
		switch name {
		case "limit":
			limit, err := strconv.Atoi(value)
			if err != nil || limit < 1 {
				return filter, false
			}
			filter.Limit = limit
		case "after":
			after, err := time.Parse(time.RFC3339Nano, value)
			if err != nil {
				return filter, false
			}
			filter.After = &after
		case "afterId":
			if !canonicalid.Valid(value) {
				return filter, false
			}
			filter.AfterID = value
		default:
			return filter, false
		}
	}
	if (filter.After != nil) != (filter.AfterID != "") {
		return filter, false
	}
	return filter, true
}

func (x managedScriptRoutes) scheduledRuns(w http.ResponseWriter, r *http.Request) {
	session, ok := x.readRequest(w, r, true)
	if !ok {
		return
	}
	filter, valid := scheduledRunFilter(r.URL.Query())
	if !valid {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	filter.ScriptID = chi.URLParam(r, "scriptId")
	items, err := x.service.ScheduledRuns(r.Context(), session, filter)
	if err != nil {
		x.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (x managedScriptRoutes) cancelScheduledRun(w http.ResponseWriter, r *http.Request) {
	session, body, ok := x.writeRequest(w, r)
	if !ok {
		return
	}
	var exact map[string]json.RawMessage
	if !decodeClosed(body, &exact) || exact == nil || len(exact) != 0 {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	if err := x.service.CancelScheduledRun(r.Context(), session, chi.URLParam(r, "scriptId"), chi.URLParam(r, "requestId")); err != nil {
		x.failure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// runFilter reads the closed query vocabulary for run history.
func runFilter(values url.Values) (managedscript.RunFilter, bool) {
	var filter managedscript.RunFilter
	for name, list := range values {
		if len(list) != 1 {
			return filter, false
		}
		value := list[0]
		switch name {
		case "failed":
			if value != "true" && value != "false" {
				return filter, false
			}
			filter.FailedOnly = value == "true"
		case "limit":
			limit, err := strconv.Atoi(value)
			if err != nil || limit < 1 {
				return filter, false
			}
			filter.Limit = limit
		case "before":
			before, err := time.Parse(time.RFC3339Nano, value)
			if err != nil {
				return filter, false
			}
			filter.Before = &before
		case "beforeRunId":
			if !canonicalid.Valid(value) {
				return filter, false
			}
			filter.BeforeRunID = value
		case "beforeDeviceId":
			if !canonicalid.Valid(value) {
				return filter, false
			}
			filter.BeforeDeviceID = value
		default:
			return filter, false
		}
	}
	if (filter.BeforeRunID != "" || filter.BeforeDeviceID != "") &&
		(filter.Before == nil || filter.BeforeRunID == "" || filter.BeforeDeviceID == "") {
		return filter, false
	}
	return filter, true
}

func (x managedScriptRoutes) runs(w http.ResponseWriter, r *http.Request, scriptID, deviceID string) {
	session, ok := x.readRequest(w, r, true)
	if !ok {
		return
	}
	filter, valid := runFilter(r.URL.Query())
	if !valid {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	filter.ScriptID, filter.DeviceID = scriptID, deviceID
	runs, err := x.service.Runs(r.Context(), session, filter)
	if err != nil {
		x.failure(w, err)
		return
	}
	// A waiting script has not run, so it belongs to no older page and no failure.
	waiting := []managedscript.WaitingRun{}
	closed := []managedscript.ClosedRequest{}
	// Selected reads cover results, not outstanding work or other requesters' withdrawals.
	if session.SelectedGrant == nil && !filter.FailedOnly && filter.Before == nil {
		if closed, err = x.service.ClosedRequests(r.Context(), session, filter); err != nil {
			x.failure(w, err)
			return
		}
		if waiting, err = x.service.WaitingForUser(r.Context(), session, filter); err != nil {
			x.failure(w, err)
			return
		}
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{"items": runs, "waitingForUser": waiting, "closedRequests": closed})
}

func (x managedScriptRoutes) scriptRuns(w http.ResponseWriter, r *http.Request) {
	x.runs(w, r, chi.URLParam(r, "scriptId"), "")
}

func (x managedScriptRoutes) deviceRuns(w http.ResponseWriter, r *http.Request) {
	x.runs(w, r, "", chi.URLParam(r, "deviceId"))
}

// AgentManagedScriptService accepts a device's bounded run record.
type AgentManagedScriptService interface {
	Accept(context.Context, endpoint.SessionTokenDigest, []byte) (managedscript.Result, error)
}

type AgentManagedScriptRoutesConfig struct {
	Authority AgentSessionAuthorizer
	Service   AgentManagedScriptService

	// The serving process pairs Readiness with the startup-bound AgentOrigin.
	// A result-only mount leaves both unset.
	Readiness   AgentManagedScriptReadinessRepository
	AgentOrigin string
}

const agentManagedScriptResultsPath = "/agent/v1/scripts/results"

// MountAgentManagedScriptRoutes mounts the device channel for script results.
// A result is evidence matched to the entry the device was issued; the route
// never extends what the device may run.
func MountAgentManagedScriptRoutes(router chi.Router, config *AgentManagedScriptRoutesConfig) error {
	if config == nil {
		return nil
	}
	if router == nil || config.Authority == nil || config.Service == nil {
		return errors.New("managed script agent route dependencies are required")
	}
	readiness, err := newManagedScriptReadiness(config.Readiness, config.AgentOrigin)
	if err != nil {
		return err
	}
	routes := managedScriptAgentRoutes{
		authority: agentWaveTwoRoutes{authority: config.Authority}, service: config.Service, readiness: readiness,
	}
	router.Post(agentManagedScriptResultsPath, routes.accept)
	return nil
}

type managedScriptAgentRoutes struct {
	authority agentWaveTwoRoutes
	service   AgentManagedScriptService
	readiness managedScriptReadiness
}

func (routes managedScriptAgentRoutes) accept(writer http.ResponseWriter, request *http.Request) {
	if !exactSingletonHeader(request, "Content-Type", "application/json") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		agentSchemaFailure(writer)
		return
	}
	digest, _, ok := agentBearerDigests(request)
	if !ok {
		agentAuthenticationFailure(writer)
		return
	}
	if !routes.authority.authorize(writer, request, endpoint.SessionTokenDigest(digest)) {
		return
	}
	maximum := int64(managedscript.Limits().Protocol.ResultIngressBytes)
	if request.Body == nil {
		agentSchemaFailure(writer)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, maximum+1))
	if err != nil {
		writeFailure(writer, FailureSet{Dependency: err})
		return
	}
	if int64(len(raw)) > maximum {
		writeNoStoreJSON(writer, http.StatusRequestEntityTooLarge, map[string]string{"error": "request-too-large"})
		return
	}
	if routes.readiness.repository != nil && selectsScriptReadiness(raw) {
		routes.readiness.reconcile(writer, request, endpoint.SessionTokenDigest(digest), raw)
		return
	}
	result, err := routes.service.Accept(request.Context(), endpoint.SessionTokenDigest(digest), raw)
	switch {
	case err == nil:
	case errors.Is(err, managedscript.ErrInvalid):
		agentSchemaFailure(writer)
		return
	case errors.Is(err, managedscript.ErrUnauthorized):
		agentAuthenticationFailure(writer)
		return
	case errors.Is(err, managedscript.ErrConflict):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]string{"error": "managed-script-result-conflict"})
		return
	default:
		writeFailure(writer, FailureSet{Dependency: managedscript.ErrUnavailable})
		return
	}
	if (result.Status != "committed" && result.Status != "replayed") || !canonicalid.Valid(result.RunID) || result.ReceivedAt.IsZero() {
		writeFailure(writer, FailureSet{Dependency: managedscript.ErrUnavailable})
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]any{
		"status":  result.Status,
		"receipt": map[string]any{"runId": result.RunID, "acceptedAt": result.ReceivedAt.UTC()},
	})
}
