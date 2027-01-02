package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

type AuditExportSessions interface {
	AuthorizeReportRequest(*http.Request, authz.Capability) (auth.Session, error)
}

type AuditExportService interface {
	Export(context.Context, string, auditexport.Scope, auditexport.Format) (auditexport.Artifact, error)
	List(context.Context) ([]auditexport.HistoryItem, error)
	Open(context.Context, string, string) (auditexport.Artifact, error)
	EventTypes() []string
	People(context.Context, string) ([]auditexport.PersonOption, error)
	Timeline(context.Context, auditexport.TimelineQuery) (auditexport.TimelinePage, error)
	OpenEmergencyAccess(context.Context, auth.Session) (auditexport.EmergencyAccessPage, error)
	AcknowledgeEmergencyAccess(context.Context, auth.Session, string) error
}

type AuditExportRoutesConfig struct {
	Sessions AuditExportSessions
	Service  AuditExportService
	// Stream is the continuous audit log destination; nil leaves its routes unmounted.
	Stream         AuditStreamService
	ExpectedOrigin string
}

func MountAuditExportRoutes(router chi.Router, config *AuditExportRoutesConfig) error {
	if config == nil {
		return nil
	}
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("audit export routes require browser sessions, service, and canonical HTTPS origin")
	}
	routes := auditExportRoutes{config: *config}
	router.Method(http.MethodPost, "/api/v1/audit-events/export", agentOperation{authz.AuditExport, routes.export})
	router.Method(http.MethodGet, "/api/v1/audit-events/exports", agentOperation{authz.AuditExport, routes.list})
	router.Method(http.MethodGet, "/api/v1/audit-events/exports/{artifactID}", agentOperation{authz.AuditExport, routes.download})
	router.Method(http.MethodGet, "/api/v1/audit-events/export-event-types", agentOperation{authz.AuditRead, routes.eventTypes})
	router.Method(http.MethodGet, "/api/v1/audit-events/people", agentOperation{authz.AuditRead, routes.people})
	router.Method(http.MethodGet, "/api/v1/audit-events/timeline", agentOperation{authz.AuditRead, routes.timeline})
	router.Get("/api/v1/audit-events/emergency", routes.openEmergencyAccess)
	router.Post("/api/v1/audit-events/emergency/{eventID}/acknowledge", routes.acknowledgeEmergencyAccess)
	if config.Stream != nil {
		mountAuditStreamRoutes(router, routes)
	}
	return nil
}

type auditExportRoutes struct{ config AuditExportRoutesConfig }

func (routes auditExportRoutes) timeline(writer http.ResponseWriter, request *http.Request) {
	if _, ok := routes.authorizeRead(writer, request, true, authz.AuditRead); !ok {
		return
	}
	values, parseErr := url.ParseQuery(request.URL.RawQuery)
	if parseErr != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	query := auditexport.TimelineQuery{Category: values.Get("category"), ActorUserID: values.Get("actor"), DeviceID: values.Get("device"), Search: values.Get("q"), Cursor: values.Get("cursor"), EventID: values.Get("eventId")}
	for key, entries := range values {
		if len(entries) != 1 || (values.Has("eventId") && key != "eventId" && key != "from" && key != "until") {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		switch key {
		case "category", "actor", "device", "q", "cursor", "eventNames", "eventId":
		case "from", "until":
			boundary, err := time.Parse(time.RFC3339Nano, entries[0])
			if err != nil {
				writeFailure(writer, FailureSet{Schema: errInvalidRequest})
				return
			}
			if key == "from" {
				query.From = &boundary
			} else {
				query.Until = &boundary
			}
		default:
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
	}
	if values.Has("eventId") && query.EventID == "" {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if raw := values.Get("eventNames"); raw != "" {
		query.EventNames = strings.Split(raw, ",")
	}
	if !query.Valid() {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	result, err := routes.config.Service.Timeline(request.Context(), query)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		writeFailure(writer, FailureSet{Authorization: err})
		return
	}
	if errors.Is(err, auditexport.ErrInvalidRequest) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if err != nil {
		writeFailure(writer, FailureSet{Dependency: auditexport.ErrUnavailable})
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writeJSON(writer, http.StatusOK, result)
}

func (routes auditExportRoutes) people(writer http.ResponseWriter, request *http.Request) {
	if _, ok := routes.authorizeRead(writer, request, true, authz.AuditRead); !ok {
		return
	}
	values, err := url.ParseQuery(request.URL.RawQuery)
	search := values.Get("q")
	if err != nil || (len(values) != 0 && (len(values) != 1 || len(values["q"]) != 1)) || !auditexport.ValidPeopleSearch(search) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	items, err := routes.config.Service.People(request.Context(), search)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		writeFailure(writer, FailureSet{Authorization: err})
		return
	}
	if err != nil {
		writeFailure(writer, FailureSet{Dependency: auditexport.ErrUnavailable})
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writeJSON(writer, http.StatusOK, map[string]any{"items": items})
}

func (routes auditExportRoutes) list(writer http.ResponseWriter, request *http.Request) {
	if _, ok := routes.readSession(writer, request); !ok {
		return
	}
	items, err := routes.config.Service.List(request.Context())
	if errors.Is(err, auth.ErrSessionUnavailable) {
		writeFailure(writer, FailureSet{Authorization: err})
		return
	}
	if err != nil {
		writeFailure(writer, FailureSet{Dependency: auditexport.ErrUnavailable})
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, struct {
		Items []auditexport.HistoryItem `json:"items"`
	}{Items: items})
}

func (routes auditExportRoutes) eventTypes(writer http.ResponseWriter, request *http.Request) {
	if _, ok := routes.authorizeRead(writer, request, false, authz.AuditRead); !ok {
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, struct {
		Items []string `json:"items"`
	}{Items: routes.config.Service.EventTypes()})
}

func (routes auditExportRoutes) download(writer http.ResponseWriter, request *http.Request) {
	session, ok := routes.readSession(writer, request)
	if !ok {
		return
	}
	artifact, err := routes.config.Service.Open(request.Context(), session.UserID, chi.URLParam(request, "artifactID"))
	if errors.Is(err, auth.ErrSessionUnavailable) {
		writeFailure(writer, FailureSet{Authorization: err})
		return
	}
	if errors.Is(err, auditexport.ErrInvalidRequest) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if errors.Is(err, auditexport.ErrNotFound) {
		writeFailure(writer, FailureSet{Resource: auditexport.ErrNotFound})
		return
	}
	if err != nil {
		writeFailure(writer, FailureSet{Dependency: auditexport.ErrUnavailable})
		return
	}
	writeAuditArtifact(writer, http.StatusOK, artifact)
}

func (routes auditExportRoutes) readSession(writer http.ResponseWriter, request *http.Request) (auth.Session, bool) {
	return routes.authorizeRead(writer, request, false, authz.AuditExport)
}

func (routes auditExportRoutes) authorizeRead(writer http.ResponseWriter, request *http.Request, allowQuery bool, capability authz.Capability) (auth.Session, bool) {
	if request == nil || (!allowQuery && request.URL.RawQuery != "") || request.URL.ForceQuery || request.Body == nil || request.ContentLength > 0 || headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, false
	}
	if actor, ok := auth.AdmittedAgent(request.Context()); ok {
		if actor.AgentGrant.Capability != capability {
			writeFailure(writer, FailureSet{Authorization: auth.ErrSessionUnavailable})
			return auth.Session{}, false
		}
		return actor, true
	}
	session, err := routes.config.Sessions.AuthorizeReportRequest(request, capability)
	if err != nil {
		writeSessionFailure(writer, err)
		return auth.Session{}, false
	}
	return session, true
}

func (routes auditExportRoutes) export(writer http.ResponseWriter, request *http.Request) {
	if !exactSingletonHeader(request, "Content-Type", "application/json") ||
		!ownerTransportHeader(request, "Origin", routes.config.ExpectedOrigin) ||
		!ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") ||
		!ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, 64<<10+1))
	if err != nil || len(raw) > 64<<10 {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	var input struct {
		Format auditexport.Format `json:"format"`
		Scope  auditexport.Scope  `json:"scope"`
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || decoder.Decode(&struct{}{}) != io.EOF {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, err := routes.config.Sessions.AuthorizeReportRequest(request, authz.AuditExport)
	if err != nil {
		writeSessionFailure(writer, err)
		return
	}
	artifact, err := routes.config.Service.Export(request.Context(), session.UserID, input.Scope, input.Format)
	if err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			writeFailure(writer, FailureSet{Authorization: err})
		} else if errors.Is(err, auditexport.ErrInvalidRequest) {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		} else {
			writeFailure(writer, FailureSet{Dependency: auditexport.ErrUnavailable})
		}
		return
	}
	writeAuditArtifact(writer, http.StatusCreated, artifact)
}

func writeAuditArtifact(writer http.ResponseWriter, status int, artifact auditexport.Artifact) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", artifact.ContentType)
	writer.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, auditexport.Filename(artifact)))
	writer.Header().Set("X-BrewMDM-Audit-Artifact-ID", artifact.ID)
	writer.Header().Set("X-BrewMDM-Audit-Evidence-Digest", artifact.EvidenceDigest)
	writer.Header().Set("X-BrewMDM-Audit-Row-Count", fmt.Sprint(artifact.RowCount))
	writer.Header().Set("X-BrewMDM-Audit-Maximum-Rows", fmt.Sprint(artifact.MaximumRows))
	writer.Header().Set("X-BrewMDM-Audit-Truncated", fmt.Sprint(artifact.Truncated))
	writer.Header().Set("X-BrewMDM-Audit-Expires-At", artifact.ExpiresAt.Format(http.TimeFormat))
	writer.WriteHeader(status)
	_, _ = writer.Write(artifact.Content)
}
