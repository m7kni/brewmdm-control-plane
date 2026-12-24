package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/commandanalyticsexport"
)

type CommandAnalyticsExportService interface {
	Export(context.Context, string, commandanalyticsexport.Scope, commandanalyticsexport.Format) (commandanalyticsexport.Artifact, error)
}

type CommandAnalyticsExportRoutesConfig struct {
	Sessions       AuditExportSessions
	Service        CommandAnalyticsExportService
	ExpectedOrigin string
}

func registerCommandAnalyticsExportRoutes(router chi.Router, config *CommandAnalyticsExportRoutesConfig) error {
	if config == nil {
		return nil
	}
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("command analytics export routes require browser sessions, service, and canonical HTTPS origin")
	}
	routes := commandAnalyticsExportRoutes{config: *config}
	router.Method(http.MethodPost, "/api/v1/command-analytics/exports", agentOperation{authz.CommandsRead, routes.export})
	return nil
}

type commandAnalyticsExportRoutes struct {
	config CommandAnalyticsExportRoutesConfig
}

func (routes commandAnalyticsExportRoutes) export(writer http.ResponseWriter, request *http.Request) {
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
		Format commandanalyticsexport.Format `json:"format"`
		Scope  commandanalyticsexport.Scope  `json:"scope"`
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || decoder.Decode(&struct{}{}) != io.EOF || !input.Scope.Valid() || (input.Format != commandanalyticsexport.JSON && input.Format != commandanalyticsexport.CSV) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, err := routes.config.Sessions.AuthorizeReportRequest(request, authz.CommandsRead)
	if err != nil {
		writeSessionFailure(writer, err)
		return
	}
	artifact, err := routes.config.Service.Export(request.Context(), session.UserID, input.Scope, input.Format)
	if err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			writeFailure(writer, FailureSet{Authorization: err})
		} else if errors.Is(err, commandanalyticsexport.ErrInvalidRequest) {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		} else {
			writeFailure(writer, FailureSet{Dependency: commandanalyticsexport.ErrUnavailable})
		}
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", artifact.ContentType)
	writer.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, commandanalyticsexport.Filename(artifact)))
	writer.Header().Set("X-BrewMDM-Command-Analytics-Artifact-ID", artifact.ID)
	writer.Header().Set("X-BrewMDM-Command-Analytics-Evidence-Digest", artifact.EvidenceDigest)
	writer.Header().Set("X-BrewMDM-Command-Analytics-Row-Count", fmt.Sprint(artifact.RowCount))
	writer.Header().Set("X-BrewMDM-Command-Analytics-Maximum-Rows", fmt.Sprint(artifact.MaximumRows))
	writer.Header().Set("X-BrewMDM-Command-Analytics-Truncated", fmt.Sprint(artifact.Truncated))
	writer.Header().Set("X-BrewMDM-Command-Analytics-Expires-At", artifact.ExpiresAt.Format(http.TimeFormat))
	writer.WriteHeader(http.StatusCreated)
	_, _ = writer.Write(artifact.Content)
}

func addCommandAnalyticsExportOpenAPI(document map[string]any, config *CommandAnalyticsExportRoutesConfig) {
	if config == nil {
		return
	}
	paths := make(map[string]any)
	paths["/api/v1/command-analytics/exports"] = map[string]any{"post": map[string]any{
		"summary":  "Download bounded command-analytics aggregates",
		"security": []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters": []map[string]any{
			{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
		},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{
			"type": "object", "additionalProperties": false, "required": []string{"format", "scope"},
			"properties": map[string]any{
				"format": map[string]any{"type": "string", "enum": []string{"json", "csv"}},
				"scope": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"deviceIds"}, "properties": map[string]any{
					"deviceIds": map[string]any{"type": "array", "minItems": 1, "maxItems": commandanalyticsexport.MaximumDeviceIDs, "items": map[string]any{"type": "string", "format": "uuid"}},
					"from":      map[string]any{"type": "string", "format": "date-time"},
					"until":     map[string]any{"type": "string", "format": "date-time"},
				}},
			},
		}}}},
		"responses": map[string]any{
			"201": map[string]any{"description": "Downloadable aggregate artifact; scope, bound, truncation, retention and digest are disclosed in content and headers"},
			"400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "503": map[string]any{"description": "Unavailable"},
		},
	}}
	addBrowserSessionPaths(document, paths)
}
