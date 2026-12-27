package httpapi

import (
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

type MDMSecurityBaselineRead struct {
	DeviceID string                       `json:"deviceId"`
	Status   string                       `json:"status"`
	Channels []MDMSecurityBaselineChannel `json:"channels"`
}
type MDMSecurityBaselineChannel struct {
	EnrolmentID string                       `json:"enrolmentId"`
	Channel     string                       `json:"channel"`
	Baseline    statusfacts.SecurityBaseline `json:"baseline"`
}

func MountMDMSecurityBaselineRoutes(router chi.Router, config MDMDeviceRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) || config.ResponseBytes == 0 || config.ResponseBytes >= 1<<63-1 {
		return errors.New("complete MDM security baseline read dependencies are required")
	}
	routes := mdmDeviceRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/devices/{deviceId}/mdm/security-baseline", agentOperation{authz.FleetRead, func(writer http.ResponseWriter, request *http.Request) {
		if !routes.validGET(request) || !canonicalid.Valid(chi.URLParam(request, "deviceId")) {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		session, ok := routes.browser.authorizeRequest(writer, request)
		if !ok {
			return
		}
		// The real device read owns fresh session/FleetRead authority, correlation,
		// snapshot consistency, retained report custody and the source byte budget.
		device, err := config.Service.Device(request.Context(), session, chi.URLParam(request, "deviceId"))
		if err != nil {
			routes.failure(writer, err)
			return
		}
		response := MDMSecurityBaselineRead{DeviceID: device.DeviceID, Status: device.MDM.Declarative.Status, Channels: []MDMSecurityBaselineChannel{}}
		for _, channel := range device.MDM.Declarative.Channels {
			inventory := make([]statusfacts.InventoryWitness, 0, len(channel.InventoryFacts))
			for _, fact := range channel.InventoryFacts {
				inventory = append(inventory, statusfacts.InventoryWitness{Path: fact.Path, Source: fact.Source, Value: fact.Value, ObservedAt: fact.ObservedAt})
			}
			baseline, err := statusfacts.BuildSecurityBaseline(channel.DeviceFacts, inventory)
			if err != nil {
				routes.failure(writer, deviceread.ErrUnavailable)
				return
			}
			response.Channels = append(response.Channels, MDMSecurityBaselineChannel{EnrolmentID: channel.EnrolmentID, Channel: channel.Channel, Baseline: baseline})
		}
		routes.writeJSON(writer, response)
	}})
	return nil
}
