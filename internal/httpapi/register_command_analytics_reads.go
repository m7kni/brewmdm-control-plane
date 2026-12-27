package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/commandanalytics"
)

type CommandAnalyticsReads interface {
	DeviceExists(context.Context, string) (bool, error)
	Windows(context.Context, string) ([]commandanalytics.Window, error)
	UserOrigin(context.Context, string) (commandanalytics.UserOriginAvailability, error)
	Fleet(context.Context, string, uint64) ([]commandanalytics.FleetDevice, error)
}

type CommandAnalyticsReadRoutesConfig struct {
	Sessions   AuditExportSessions
	Reads      CommandAnalyticsReads
	FleetLimit uint64
}

func registerCommandAnalyticsReadRoutes(router chi.Router, config *CommandAnalyticsReadRoutesConfig) error {
	if config == nil {
		return nil
	}
	if router == nil || config.Sessions == nil || config.Reads == nil || config.FleetLimit <= 0 {
		return errors.New("command analytics read routes require browser sessions, reads, and a positive fleet limit")
	}
	routes := commandAnalyticsReadRoutes{config: *config}
	router.Method(http.MethodGet, "/api/v1/command-analytics/devices/{deviceID}", agentOperation{authz.CommandsRead, routes.device})
	router.Method(http.MethodGet, "/api/v1/command-analytics/fleet", agentOperation{authz.CommandsRead, routes.fleet})
	return nil
}

type commandAnalyticsReadRoutes struct {
	config CommandAnalyticsReadRoutesConfig
}

func (routes commandAnalyticsReadRoutes) device(writer http.ResponseWriter, request *http.Request) {
	deviceID := chi.URLParam(request, "deviceID")
	if !routes.validRead(request, false) || !canonicalid.Valid(deviceID) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if !routes.authorize(writer, request) {
		return
	}
	exists, err := routes.config.Reads.DeviceExists(request.Context(), deviceID)
	if err != nil {
		writeFailure(writer, FailureSet{Dependency: err})
		return
	}
	if !exists {
		writeFailure(writer, FailureSet{Resource: errors.New("device not found")})
		return
	}
	windows, err := routes.config.Reads.Windows(request.Context(), deviceID)
	if err != nil {
		writeFailure(writer, FailureSet{Dependency: err})
		return
	}
	userOrigin, err := routes.config.Reads.UserOrigin(request.Context(), deviceID)
	if err != nil {
		writeFailure(writer, FailureSet{Dependency: err})
		return
	}
	writeCommandAnalyticsJSON(writer, http.StatusOK, commandAnalyticsDeviceResponse{DeviceID: deviceID, Windows: commandAnalyticsWindows(windows), UserOrigin: commandAnalyticsUserOrigin(userOrigin)})
}

func (routes commandAnalyticsReadRoutes) fleet(writer http.ResponseWriter, request *http.Request) {
	if !routes.validRead(request, true) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	deviceID := request.URL.Query().Get("deviceId")
	if deviceID != "" && !canonicalid.Valid(deviceID) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if !routes.authorize(writer, request) {
		return
	}
	devices, err := routes.config.Reads.Fleet(request.Context(), deviceID, routes.config.FleetLimit)
	if err != nil {
		writeFailure(writer, FailureSet{Dependency: err})
		return
	}
	writeCommandAnalyticsJSON(writer, http.StatusOK, commandAnalyticsFleetResponse{Devices: commandAnalyticsFleet(devices)})
}

func (routes commandAnalyticsReadRoutes) authorize(writer http.ResponseWriter, request *http.Request) bool {
	if _, err := routes.config.Sessions.AuthorizeReportRequest(request, authz.CommandsRead); err != nil {
		writeSessionFailure(writer, err)
		return false
	}
	return true
}

func (routes commandAnalyticsReadRoutes) validRead(request *http.Request, allowDeviceID bool) bool {
	if request == nil || headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") {
		return false
	}
	query := request.URL.Query()
	if !allowDeviceID {
		return len(query) == 0
	}
	return len(query) == 0 || (len(query) == 1 && len(query["deviceId"]) == 1)
}

type commandAnalyticsDeviceResponse struct {
	DeviceID   string                             `json:"deviceId"`
	Windows    []commandAnalyticsWindow           `json:"windows"`
	UserOrigin commandAnalyticsUserOriginResponse `json:"userOrigin"`
}
type commandAnalyticsUserOriginResponse struct {
	Status           string                  `json:"status"`
	StatusAcceptedAt *time.Time              `json:"statusAcceptedAt"`
	WindowAcceptedAt *time.Time              `json:"windowAcceptedAt"`
	Window           *commandAnalyticsWindow `json:"window"`
}
type commandAnalyticsFleetResponse struct {
	Devices []commandAnalyticsFleetDevice `json:"devices"`
}
type commandAnalyticsWindow struct {
	StartedAt time.Time                 `json:"startedAt"`
	EndedAt   time.Time                 `json:"endedAt"`
	Truncated bool                      `json:"truncated"`
	Counters  []commandAnalyticsCounter `json:"counters"`
}
type commandAnalyticsFleetDevice struct {
	DeviceID  string                    `json:"deviceId"`
	Truncated bool                      `json:"truncated"`
	Counters  []commandAnalyticsCounter `json:"counters"`
}
type commandAnalyticsCounter struct {
	Subcommand      string    `json:"subcommand"`
	ArgumentShape   string    `json:"argumentShape"`
	InvocationCount uint64    `json:"invocationCount"`
	LastRunAt       time.Time `json:"lastRunAt"`
}

func commandAnalyticsWindows(windows []commandanalytics.Window) []commandAnalyticsWindow {
	result := make([]commandAnalyticsWindow, len(windows))
	for index, window := range windows {
		result[index] = commandAnalyticsWindow{StartedAt: window.StartedAt, EndedAt: window.EndedAt, Truncated: window.Truncated, Counters: commandAnalyticsCounters(window.Counters)}
	}
	return result
}
func commandAnalyticsUserOrigin(value commandanalytics.UserOriginAvailability) commandAnalyticsUserOriginResponse {
	result := commandAnalyticsUserOriginResponse{Status: string(value.Status), StatusAcceptedAt: value.StatusAcceptedAt, WindowAcceptedAt: value.WindowAcceptedAt}
	if value.Window != nil {
		window := commandAnalyticsWindows([]commandanalytics.Window{*value.Window})[0]
		result.Window = &window
	}
	return result
}

func commandAnalyticsFleet(devices []commandanalytics.FleetDevice) []commandAnalyticsFleetDevice {
	result := make([]commandAnalyticsFleetDevice, len(devices))
	for index, device := range devices {
		result[index] = commandAnalyticsFleetDevice{DeviceID: device.DeviceID, Truncated: device.Truncated, Counters: commandAnalyticsCounters(device.Counters)}
	}
	return result
}

func commandAnalyticsCounters(counters []commandanalytics.Counter) []commandAnalyticsCounter {
	result := make([]commandAnalyticsCounter, len(counters))
	for index, counter := range counters {
		result[index] = commandAnalyticsCounter{Subcommand: counter.Subcommand, ArgumentShape: counter.ArgumentShape, InvocationCount: counter.InvocationCount, LastRunAt: counter.LastRunAt}
	}
	return result
}

func writeCommandAnalyticsJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}
