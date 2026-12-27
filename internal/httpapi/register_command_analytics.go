package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/commandanalytics"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-protocol/go/brewcommandtelemetry"
)

type CommandAnalyticsReporter interface {
	Record(context.Context, string, brewcommandtelemetry.TelemetryV1) error
}
type CommandAnalyticsUserOriginReporter interface {
	RecordUserOrigin(context.Context, string, brewcommandtelemetry.TelemetryV1) error
	RecordUserOriginStatus(context.Context, string, commandanalytics.UserOriginStatus) error
}

type CommandAnalyticsRoutesConfig struct {
	Authority          AgentSessionAuthorizer
	Reporter           CommandAnalyticsReporter
	UserOriginReporter CommandAnalyticsUserOriginReporter
}

func registerCommandAnalyticsRoutes(router chi.Router, config *CommandAnalyticsRoutesConfig) error {
	if config == nil {
		return nil
	}
	if router == nil || config.Authority == nil || config.Reporter == nil {
		return errors.New("command analytics dependencies are required")
	}
	routes := commandAnalyticsRoutes{authority: config.Authority, reporter: config.Reporter}
	router.Post("/agent/v1/command-analytics", routes.report)
	if config.UserOriginReporter != nil {
		userOrigin := commandAnalyticsUserOriginRoutes{authority: config.Authority, reporter: config.UserOriginReporter}
		router.Post("/agent/v1/command-analytics/user-origin", userOrigin.report)
		router.Put("/agent/v1/command-analytics/user-origin/status", userOrigin.status)
	}
	return nil
}

type commandAnalyticsUserOriginRoutes struct {
	authority AgentSessionAuthorizer
	reporter  CommandAnalyticsUserOriginReporter
}

func (x commandAnalyticsUserOriginRoutes) authorize(writer http.ResponseWriter, request *http.Request) (string, bool) {
	digest, _, ok := agentBearerDigests(request)
	if !ok {
		agentAuthenticationFailure(writer)
		return "", false
	}
	device, err := x.authority.Authorize(request.Context(), endpoint.SessionTokenDigest(digest))
	if errors.Is(err, ErrAgentSessionUnauthorized) {
		agentAuthenticationFailure(writer)
		return "", false
	}
	if err != nil {
		writeFailure(writer, FailureSet{Dependency: err})
		return "", false
	}
	if !canonicalid.Valid(device) {
		agentSchemaFailure(writer)
		return "", false
	}
	return device, true
}
func (x commandAnalyticsUserOriginRoutes) report(w http.ResponseWriter, r *http.Request) {
	if r == nil || r.Body == nil || !exactSingletonHeader(r, "Content-Type", "application/json") || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") || r.URL.ForceQuery || r.URL.RawQuery != "" {
		agentSchemaFailure(w)
		return
	}
	device, ok := x.authorize(w, r)
	if !ok {
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(brewcommandtelemetry.BrewCommandTelemetryV1OuterIngressBytes)))
	if err != nil {
		agentSchemaFailure(w)
		return
	}
	telemetry, err := brewcommandtelemetry.DecodeV1(raw)
	if err != nil {
		agentSchemaFailure(w)
		return
	}
	if err := x.reporter.RecordUserOrigin(r.Context(), device, telemetry); err != nil {
		if errors.Is(err, commandanalytics.ErrDeviceInactive) {
			agentAuthenticationFailure(w)
		} else if errors.Is(err, commandanalytics.ErrUserOriginDisabled) {
			w.WriteHeader(http.StatusConflict)
		} else if errors.Is(err, commandanalytics.ErrInvalidInput) {
			agentSchemaFailure(w)
		} else {
			writeFailure(w, FailureSet{Dependency: err})
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
func (x commandAnalyticsUserOriginRoutes) status(w http.ResponseWriter, r *http.Request) {
	if r == nil || r.Body == nil || !exactSingletonHeader(r, "Content-Type", "application/json") || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") || r.URL.ForceQuery || r.URL.RawQuery != "" {
		agentSchemaFailure(w)
		return
	}
	device, ok := x.authorize(w, r)
	if !ok {
		return
	}
	var body struct {
		Status commandanalytics.UserOriginStatus `json:"status"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil {
		agentSchemaFailure(w)
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		agentSchemaFailure(w)
		return
	}
	if err := x.reporter.RecordUserOriginStatus(r.Context(), device, body.Status); err != nil {
		if errors.Is(err, commandanalytics.ErrDeviceInactive) {
			agentAuthenticationFailure(w)
		} else if errors.Is(err, commandanalytics.ErrUserOriginDisabled) {
			w.WriteHeader(http.StatusConflict)
		} else if errors.Is(err, commandanalytics.ErrInvalidInput) {
			agentSchemaFailure(w)
		} else {
			writeFailure(w, FailureSet{Dependency: err})
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type commandAnalyticsRoutes struct {
	authority AgentSessionAuthorizer
	reporter  CommandAnalyticsReporter
}

func (x commandAnalyticsRoutes) report(writer http.ResponseWriter, request *http.Request) {
	if request == nil || request.Body == nil || !exactSingletonHeader(request, "Content-Type", "application/json") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || request.URL.ForceQuery || request.URL.RawQuery != "" {
		agentSchemaFailure(writer)
		return
	}
	digest, _, ok := agentBearerDigests(request)
	if !ok {
		agentAuthenticationFailure(writer)
		return
	}
	device, err := x.authority.Authorize(request.Context(), endpoint.SessionTokenDigest(digest))
	if errors.Is(err, ErrAgentSessionUnauthorized) {
		agentAuthenticationFailure(writer)
		return
	}
	if err != nil {
		writeFailure(writer, FailureSet{Dependency: err})
		return
	}
	if !canonicalid.Valid(device) {
		agentSchemaFailure(writer)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, int64(brewcommandtelemetry.BrewCommandTelemetryV1OuterIngressBytes)))
	if err != nil {
		agentSchemaFailure(writer)
		return
	}
	telemetry, err := brewcommandtelemetry.DecodeV1(raw)
	if err != nil {
		agentSchemaFailure(writer)
		return
	}
	if err := x.reporter.Record(request.Context(), device, telemetry); err != nil {
		if errors.Is(err, commandanalytics.ErrDeviceInactive) {
			agentAuthenticationFailure(writer)
		} else if errors.Is(err, commandanalytics.ErrInvalidInput) {
			agentSchemaFailure(writer)
		} else {
			writeFailure(writer, FailureSet{Dependency: err})
		}
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

func addCommandAnalyticsOpenAPI(document map[string]any, config *CommandAnalyticsRoutesConfig) {
	if config == nil {
		return
	}
	paths := document["paths"].(map[string]any)
	security, schemas := openAPIComponents(document)
	security["DeviceSessionBearer"] = map[string]any{"type": "http", "scheme": "bearer"}
	counter := closedOpenAPIObject(
		[]string{"subcommand", "argumentShape", "invocationCount", "lastRunAt"},
		map[string]any{
			"subcommand": map[string]any{"type": "string", "enum": []string{
				"analytics", "autoremove", "cleanup", "commands", "config", "deps", "desc", "doctor", "fetch", "gist-logs", "home", "info", "install", "leaves", "link", "list", "log", "migrate", "missing", "outdated", "pin", "postinstall", "reinstall", "search", "services", "tap", "tap-info", "uninstall", "unlink", "unpin", "untap", "update", "upgrade", "uses", "other",
			}},
			"argumentShape":   map[string]any{"type": "string", "enum": []string{"none", "single-package", "multiple-packages", "flags-only", "mixed"}},
			"invocationCount": map[string]any{"type": "integer", "minimum": 1},
			"lastRunAt":       map[string]any{"type": "string", "format": "date-time"},
		},
	)
	schemas["BrewCommandTelemetryV1"] = closedOpenAPIObject(
		[]string{"hashRevision", "windowStartedAt", "windowEndedAt", "truncated", "counters"},
		map[string]any{
			"hashRevision":    map[string]any{"const": brewcommandtelemetry.HashRevisionV1},
			"windowStartedAt": map[string]any{"type": "string", "format": "date-time"},
			"windowEndedAt":   map[string]any{"type": "string", "format": "date-time"},
			"truncated":       map[string]any{"type": "boolean"},
			"counters": map[string]any{
				"type": "array", "maxItems": brewcommandtelemetry.BrewCommandTelemetryV1MaximumCounterRecords, "items": counter,
			},
		},
	)
	schemas["CommandAnalyticsUserOriginStatus"] = closedOpenAPIObject([]string{"status"}, map[string]any{"status": map[string]any{"type": "string", "enum": []string{"external-manager-present", "collision-check-unavailable", "shim-absent", "shim-invalid", "handoff-unavailable", "available"}}})
	paths["/agent/v1/command-analytics"] = map[string]any{"post": map[string]any{
		"summary":  "Accept authenticated bounded command aggregates",
		"security": []map[string]any{{"DeviceSessionBearer": []string{}}},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{
			"schema": map[string]any{"$ref": "#/components/schemas/BrewCommandTelemetryV1"},
		}}},
		"responses": map[string]any{
			"204": map[string]any{"description": "Recorded"},
			"400": map[string]any{"description": "Bad Request"},
			"401": map[string]any{"description": "Unauthorized"},
			"413": map[string]any{"description": "Payload Too Large"},
			"503": map[string]any{"description": "Service Unavailable"},
		},
	}}
	if config.UserOriginReporter != nil {
		paths["/agent/v1/command-analytics/user-origin"] = map[string]any{"post": map[string]any{"summary": "Accept authenticated user-origin bounded command aggregates", "security": []map[string]any{{"DeviceSessionBearer": []string{}}}, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/BrewCommandTelemetryV1"}}}}, "responses": map[string]any{"204": map[string]any{"description": "Recorded"}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "409": map[string]any{"description": "Administrator disabled user-origin collection"}, "503": map[string]any{"description": "Service Unavailable"}}}}
		paths["/agent/v1/command-analytics/user-origin/status"] = map[string]any{"put": map[string]any{"summary": "Report user-origin collector availability", "security": []map[string]any{{"DeviceSessionBearer": []string{}}}, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/CommandAnalyticsUserOriginStatus"}}}}, "responses": map[string]any{"204": map[string]any{"description": "Recorded"}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "409": map[string]any{"description": "Administrator disabled user-origin collection"}, "503": map[string]any{"description": "Service Unavailable"}}}}
	}
}
