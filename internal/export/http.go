package export

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

type HTTPSessions interface {
	AuthorizeReportRequest(*http.Request, authz.Capability) (auth.Session, error)
}

type HTTPConfig struct {
	WrapOperation  func(http.HandlerFunc) http.Handler
	Sessions       HTTPSessions
	Service        HTTPService
	ExpectedOrigin string
}

type HTTPService interface {
	Create(context.Context, string, string, Model) (Job, error)
	Describe(context.Context, string) (Job, error)
	List(context.Context) ([]HistoryItem, error)
	Open(context.Context, string, string, string) (Artifact, error)
}

func MountHTTPRoutes(router chi.Router, config HTTPConfig) error {
	origin, err := url.Parse(config.ExpectedOrigin)
	if router == nil || config.Sessions == nil || config.Service == nil || err != nil || origin.Scheme != "https" || origin.Host == "" || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" {
		return ErrInvalidInput
	}
	routes := httpRoutes{config: config}
	wrap := config.WrapOperation
	if wrap == nil {
		wrap = func(h http.HandlerFunc) http.Handler { return h }
	}
	router.Method(http.MethodPost, "/api/v1/exports", wrap(routes.create))
	router.Method(http.MethodGet, "/api/v1/exports", wrap(routes.list))
	router.Method(http.MethodGet, "/api/v1/exports/{exportID}/{format}", wrap(routes.download))
	return nil
}

const tooLargeMessage = "This export is larger than the largest file an export can be."

type httpRoutes struct{ config HTTPConfig }

func (routes httpRoutes) list(w http.ResponseWriter, r *http.Request) {
	if r == nil || r.URL.RawQuery != "" || r.URL.ForceQuery || r.Body == nil || r.ContentLength > 0 || r.Header.Get("Content-Type") != "" || r.Header.Get("Content-Encoding") != "" || r.Header.Get("Idempotency-Key") != "" {
		writeHTTPError(w, http.StatusBadRequest)
		return
	}
	session, sessionErr := routes.session(r, authz.FleetRead)
	if sessionErr != nil {
		writeSessionError(w, sessionErr, http.StatusUnauthorized)
		return
	}
	items, err := routes.config.Service.List(exportRequestContext(r.Context(), session))
	if errors.Is(err, auth.ErrSessionUnavailable) {
		writeHTTPError(w, http.StatusForbidden)
		return
	}
	if err != nil {
		writeHTTPError(w, http.StatusServiceUnavailable)
		return
	}
	visible := make([]HistoryItem, 0, len(items))
	allowed := map[Model]bool{
		Devices: true, InstalledPackages: true, PackageRollups: true, Licences: true,
	}
	for _, item := range items {
		permitted, checked := allowed[item.Model]
		if !checked {
			_, sessionErr := routes.session(r, modelCapability(item.Model))
			if auth.SessionOutage(sessionErr) {
				writeSessionError(w, sessionErr, http.StatusUnauthorized)
				return
			}
			permitted = sessionErr == nil
			allowed[item.Model] = permitted
		}
		if permitted {
			visible = append(visible, item)
		}
	}
	writeJSON(w, http.StatusOK, struct {
		Items []HistoryItem `json:"items"`
	}{Items: visible})
}

func (routes httpRoutes) create(w http.ResponseWriter, r *http.Request) {
	if r == nil {
		writeHTTPError(w, http.StatusBadRequest)
		return
	}
	keyValues := r.Header.Values("Idempotency-Key")
	contentTypes := r.Header.Values("Content-Type")
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.Body == nil || len(contentTypes) != 1 || contentTypes[0] != "application/json" || r.Header.Get("Content-Encoding") != "" || len(keyValues) != 1 || len(keyValues[0]) < 16 || len(keyValues[0]) > 128 || !sameOrigin(r, routes.config.ExpectedOrigin) {
		writeHTTPError(w, http.StatusBadRequest)
		return
	}
	if _, sessionErr := routes.session(r, authz.FleetRead); sessionErr != nil {
		writeSessionError(w, sessionErr, http.StatusUnauthorized)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1025))
	if err != nil || len(raw) > 1024 {
		writeHTTPError(w, http.StatusBadRequest)
		return
	}
	var input struct {
		Model Model `json:"model"`
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || !validModel(input.Model) {
		writeHTTPError(w, http.StatusBadRequest)
		return
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		writeHTTPError(w, http.StatusBadRequest)
		return
	}
	session, sessionErr := routes.session(r, modelCapability(input.Model))
	if sessionErr != nil {
		writeSessionError(w, sessionErr, http.StatusUnauthorized)
		return
	}
	job, err := routes.config.Service.Create(exportRequestContext(r.Context(), session), session.UserID, keyValues[0], input.Model)
	if errors.Is(err, ErrTooLarge) {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": tooLargeMessage})
		return
	}
	if errors.Is(err, ErrInvalidInput) {
		writeHTTPError(w, http.StatusBadRequest)
		return
	}
	if errors.Is(err, auth.ErrSessionUnavailable) {
		writeHTTPError(w, http.StatusForbidden)
		return
	}
	if err != nil {
		writeHTTPError(w, http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusCreated, job)
}

// scopedDownloadKey carries only the ID of a job that Describe classified
// as scoped. It is not an authority grant; Open still checks both rights.
type scopedDownloadKey struct{}

func (routes httpRoutes) download(w http.ResponseWriter, r *http.Request) {
	format := chi.URLParam(r, "format")
	if r == nil || r.URL.RawQuery != "" || r.URL.ForceQuery || r.Body == nil || r.ContentLength > 0 || r.Header.Get("Content-Type") != "" || r.Header.Get("Content-Encoding") != "" || (format != "json" && format != "csv") {
		writeHTTPError(w, http.StatusBadRequest)
		return
	}
	fleetSession, sessionErr := routes.session(r, authz.FleetRead)
	if sessionErr != nil {
		writeSessionError(w, sessionErr, http.StatusUnauthorized)
		return
	}
	job, err := routes.config.Service.Describe(exportRequestContext(r.Context(), fleetSession), chi.URLParam(r, "exportID"))
	if errors.Is(err, ErrInvalidInput) {
		writeHTTPError(w, http.StatusBadRequest)
		return
	}
	if errors.Is(err, ErrNotFound) {
		writeHTTPError(w, http.StatusNotFound)
		return
	}
	if errors.Is(err, auth.ErrSessionUnavailable) {
		writeHTTPError(w, http.StatusForbidden)
		return
	}
	if err != nil {
		writeHTTPError(w, http.StatusServiceUnavailable)
		return
	}
	session, sessionErr := routes.session(r, modelCapability(job.Model))
	if sessionErr != nil {
		refused := http.StatusUnauthorized
		if job.Model == CompliancePostureDevices {
			refused = http.StatusNotFound
		}
		writeSessionError(w, sessionErr, refused)
		return
	}
	ctx := r.Context()
	if job.Model == CompliancePostureDevices {
		ctx = context.WithValue(exportRequestContext(ctx, session), scopedDownloadKey{}, job.ID)
	}
	artifact, err := routes.config.Service.Open(ctx, session.UserID, job.ID, format)
	if errors.Is(err, ErrNotFound) {
		writeHTTPError(w, http.StatusNotFound)
		return
	}
	if errors.Is(err, auth.ErrSessionUnavailable) {
		writeHTTPError(w, http.StatusForbidden)
		return
	}
	if err != nil {
		writeHTTPError(w, http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", artifact.ContentType)
	w.Header().Set("Content-Disposition", "attachment; filename="+string(artifact.Job.Model)+"-export-"+artifact.Job.ID+"."+format)
	w.Header().Set("Content-Length", strconv.FormatInt(artifact.Size, 10))
	w.WriteHeader(http.StatusOK)
	// A short response closes the connection, so a client cannot take a part
	// of the file for the whole.
	_ = artifact.WriteTo(r.Context(), w)
}

func (routes httpRoutes) session(request *http.Request, capability authz.Capability) (auth.Session, error) {
	if actor, ok := auth.AdmittedAgent(request.Context()); ok {
		verifier, ok := routes.config.Sessions.(interface {
			AuthorizeAgentRead(*http.Request, auth.Session, authz.Capability, ...authz.Capability) (auth.Session, error)
		})
		if !ok {
			return auth.Session{}, auth.ErrSessionUnavailable
		}
		return verifier.AuthorizeAgentRead(request, actor, authz.FleetRead, capability)
	}
	session, err := routes.config.Sessions.AuthorizeReportRequest(request, capability)
	if err == nil && session.Scope != authz.GeneralSession {
		err = auth.ErrSessionUnavailable
	}
	return session, err
}

// writeSessionError answers a failed session check: 503 when the server could
// not decide, otherwise the route's own refusal.
func writeSessionError(w http.ResponseWriter, err error, refused int) {
	if auth.SessionOutage(err) {
		refused = http.StatusServiceUnavailable
	}
	writeHTTPError(w, refused)
}

func modelCapability(model Model) authz.Capability {
	switch model {
	case OperationsOutcomes:
		return authz.OperationsRead
	case PolicyRevisions:
		return authz.PolicyRead
	case VulnerabilityFindings:
		return authz.VulnerabilitiesRead
	case CompliancePostureDevices:
		return authz.ReportsRead
	default:
		return authz.FleetRead
	}
}

func sameOrigin(r *http.Request, expected string) bool {
	if _, ok := auth.AdmittedAgent(r.Context()); ok {
		return !strings.Contains(r.Header.Get("Idempotency-Key"), ",")
	}
	return r.Header.Values("Origin") != nil && len(r.Header.Values("Origin")) == 1 && r.Header.Get("Origin") == expected &&
		len(r.Header.Values("Sec-Fetch-Site")) == 1 && r.Header.Get("Sec-Fetch-Site") == "same-origin" &&
		len(r.Header.Values("Sec-Fetch-Mode")) == 1 && r.Header.Get("Sec-Fetch-Mode") == "cors" &&
		!strings.Contains(r.Header.Get("Idempotency-Key"), ",")
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeHTTPError(w http.ResponseWriter, status int) {
	writeJSON(w, status, map[string]string{"error": http.StatusText(status)})
}
