package httpapi

import (
	"context"
	"errors"
	"math"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemeta"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/applebusiness"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// AppleBusinessActivityRoutesConfig exposes Apple Business device assignment
// and migration actions to sessions and agents holding the ADE capability.
// Authorize is required even when no connection is configured.
type AppleBusinessActivityRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	ExpectedOrigin string
	ResponseBytes  uint64
	Authorize      func(context.Context, auth.Session) error
	Connected      func(context.Context) bool
	Lookup         func(context.Context, auth.Session, string) (applebusiness.OrgDeviceCandidate, error)
	Submit         func(context.Context, auth.Session, applebusiness.ActivityInput) (applebusiness.ActivityRecord, error)
}

func mountAppleBusinessActivityRoutes(router chi.Router, config AppleBusinessActivityRoutesConfig) error {
	if config.Sessions == nil || config.Authorize == nil || (config.Lookup == nil) != (config.Connected == nil) || !validHTTPSOrigin(config.ExpectedOrigin) || config.ResponseBytes == 0 || config.ResponseBytes >= uint64(math.MaxInt64) || (config.Lookup == nil) != (config.Submit == nil) {
		return errors.New("complete Apple Business activity route dependencies are required")
	}
	routes := appleBusinessActivityRoutes{config: config, deviceMetadataRoutes: deviceMetadataRoutes{
		config:  DeviceMetadataRoutesConfig{ExpectedOrigin: config.ExpectedOrigin, Limits: devicemeta.Limits{ResponseBytes: config.ResponseBytes}},
		browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin},
	}}
	router.Method(http.MethodPost, string(obs.RouteAppleBusinessDeviceActivities), agentOperation{applebusiness.ActivityCapability, routes.handle})
	return nil
}

type appleBusinessActivityRoutes struct {
	deviceMetadataRoutes
	config AppleBusinessActivityRoutesConfig
}

type appleBusinessActivityRequest struct {
	Action      string     `json:"action"`
	Serial      string     `json:"serialNumber"`
	OrgDeviceID string     `json:"orgDeviceId"`
	Destination string     `json:"destinationServerId"`
	Confirmed   bool       `json:"confirmed"`
	Deadline    *time.Time `json:"deadline"`
}

func (routes appleBusinessActivityRoutes) handle(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	var input appleBusinessActivityRequest
	if !routes.validSearchRequest(request) || !routes.decode(request, &input) {
		routes.failure(writer, http.StatusBadRequest)
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	if session.ReadGrant != nil {
		routes.failure(writer, http.StatusForbidden)
		return
	}
	ctx := request.Context()
	if err := routes.config.Authorize(ctx, session); err != nil {
		routes.activityFailure(writer, err)
		return
	}
	if input.Action == "status" {
		if input.Serial != "" || input.OrgDeviceID != "" || input.Destination != "" || input.Confirmed || input.Deadline != nil {
			routes.failure(writer, http.StatusBadRequest)
			return
		}
		routes.json(writer, http.StatusOK, map[string]bool{"connected": routes.config.Connected != nil && routes.config.Connected(ctx)})
		return
	}
	if routes.config.Lookup == nil {
		routes.failure(writer, http.StatusServiceUnavailable)
		return
	}
	if input.Action == "lookup" {
		if input.Serial == "" || input.OrgDeviceID != "" || input.Destination != "" || input.Confirmed || input.Deadline != nil {
			routes.failure(writer, http.StatusBadRequest)
			return
		}
		candidate, err := routes.config.Lookup(ctx, session, input.Serial)
		if err != nil {
			routes.activityFailure(writer, err)
			return
		}
		routes.json(writer, http.StatusOK, candidate)
		return
	}
	if !input.Confirmed || input.OrgDeviceID == "" || input.Destination == "" || input.Serial != "" {
		routes.failure(writer, http.StatusBadRequest)
		return
	}
	activity := applebusiness.ActivityInput{
		Devices:         []applebusiness.OrgDeviceID{applebusiness.OrgDeviceID(input.OrgDeviceID)},
		ConfirmedServer: applebusiness.MDMServerID(input.Destination),
	}
	switch {
	case input.Action == "schedule" && input.Deadline != nil && !input.Deadline.IsZero():
		activity.Type, activity.Deadline = applebusiness.ActivityAssignWithMigrationDeadline, *input.Deadline
	case input.Action == "update" && input.Deadline != nil && !input.Deadline.IsZero():
		activity.Type, activity.Deadline = applebusiness.ActivityUpdateMigrationDeadline, *input.Deadline
	case input.Action == "cancel" && input.Deadline == nil:
		activity.Type = applebusiness.ActivityCancelMigration
	case input.Action == "assign" && input.Deadline == nil:
		activity.Type = applebusiness.ActivityAssignDevices
	case input.Action == "unassign" && input.Deadline == nil:
		activity.Type = applebusiness.ActivityUnassignDevices
	default:
		routes.failure(writer, http.StatusBadRequest)
		return
	}
	record, err := routes.config.Submit(ctx, session, activity)
	// A resolution write failure can follow acceptance by Apple, so return
	// the unknown outcome even if that write reported an error.
	if err != nil && record.Outcome != applebusiness.ActivityUnknown {
		routes.activityFailure(writer, err)
		return
	}
	status := http.StatusOK
	if record.Outcome == applebusiness.ActivitySubmitted {
		status = http.StatusAccepted
	}
	routes.json(writer, status, struct {
		Outcome applebusiness.ActivityOutcome `json:"outcome"`
	}{record.Outcome})
}

func (routes appleBusinessActivityRoutes) activityFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, applebusiness.ErrActivityInvalid), errors.Is(err, applebusiness.ErrDeadlineOutOfBounds):
		routes.failure(writer, http.StatusBadRequest)
	case errors.Is(err, applebusiness.ErrActivityForbidden):
		routes.failure(writer, http.StatusForbidden)
	case errors.Is(err, applebusiness.ErrActivityUnknownDevice), errors.Is(err, applebusiness.ErrActivityDestinationChanged):
		routes.failure(writer, http.StatusConflict)
	default:
		routes.failure(writer, http.StatusServiceUnavailable)
	}
}

func addAppleBusinessActivityOpenAPI(document map[string]any) {
	security, _ := openAPIComponents(document)
	security["AgentCredentialBearer"] = map[string]any{"type": "http", "scheme": "bearer"}
	text := map[string]any{"type": "string"}
	date := map[string]any{"type": "string", "format": "date-time"}
	status := closedOpenAPIObject([]string{"action"}, map[string]any{"action": map[string]any{"const": "status"}})
	lookup := closedOpenAPIObject([]string{"action", "serialNumber"}, map[string]any{
		"action": map[string]any{"const": "lookup"}, "serialNumber": text,
	})
	deadline := closedOpenAPIObject([]string{"action", "orgDeviceId", "destinationServerId", "confirmed", "deadline"}, map[string]any{
		"action": map[string]any{"enum": []string{"schedule", "update"}}, "orgDeviceId": text, "destinationServerId": text,
		"confirmed": map[string]any{"const": true}, "deadline": date,
	})
	plain := closedOpenAPIObject([]string{"action", "orgDeviceId", "destinationServerId", "confirmed"}, map[string]any{
		"action": map[string]any{"enum": []string{"assign", "unassign", "cancel"}}, "orgDeviceId": text, "destinationServerId": text,
		"confirmed": map[string]any{"const": true},
	})
	flag := map[string]any{"type": "boolean"}
	candidate := closedOpenAPIObject([]string{"orgDeviceId", "destinationServerId", "canAssign", "canUnassign", "canSchedule", "canManage", "deadline"}, map[string]any{
		"orgDeviceId": text, "destinationServerId": text, "canAssign": flag, "canUnassign": flag, "canSchedule": flag, "canManage": flag,
		"deadline": map[string]any{"type": []string{"string", "null"}, "format": "date-time"},
	})
	outcome := func(values ...string) map[string]any {
		return closedOpenAPIObject([]string{"outcome"}, map[string]any{"outcome": map[string]any{"enum": values}})
	}
	connection := closedOpenAPIObject([]string{"connected"}, map[string]any{"connected": flag})
	operation := waveSixBrowserOperation("Check the connection, look up an Apple Business organisation device, assign it to or unassign it from this service, or schedule, update or cancel its migration. A 202 is acceptance by Apple, not completion. Requires mdm.ade.manage", map[string]any{"oneOf": []any{status, lookup, deadline, plain}}, outcome("submitted"), "202")
	operation["security"] = []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}, {"AgentCredentialBearer": []string{}}}
	responses := operation["responses"].(map[string]any)
	responses["200"] = map[string]any{"description": "Connection status, a lookup result, or an activity refused by Apple or with an unknown outcome", "headers": noStoreOpenAPIHeader(), "content": map[string]any{
		"application/json": map[string]any{"schema": map[string]any{"oneOf": []any{connection, candidate, outcome("refused", "unknown")}}},
	}}
	document["paths"].(map[string]any)[string(obs.RouteAppleBusinessDeviceActivities)] = map[string]any{"post": operation}
}
