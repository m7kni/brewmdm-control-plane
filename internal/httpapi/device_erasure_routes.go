package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
)

const deviceErasurePath = "/api/v1/devices/{deviceId}/erase"

// DeviceErasureService is the narrow device data erasure authority boundary.
// Its implementation checks current erasure authority, typed confirmation
// and pre-authorised recovery, deletes all device-scoped data and appends
// device.erased inside one transaction.
type DeviceErasureService interface {
	Erase(context.Context, device.ErasureRequest) (device.ErasureReceipt, error)
}

type DeviceErasureRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        DeviceErasureService
	ExpectedOrigin string
}

// MountDeviceErasureRoutes registers browser and delegated Owner access to
// collected-data erasure (#255). The service rechecks the actor in its transaction.
func MountDeviceErasureRoutes(router chi.Router, config DeviceErasureRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("device erasure routes require browser sessions, erasure authority, and canonical HTTPS origin")
	}
	routes := deviceErasureRoutes{
		browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin},
		service: config.Service,
	}
	router.Method(http.MethodPost, deviceErasurePath, agentOperation{handler: routes.erase})
	return nil
}

type deviceErasureRoutes struct {
	browser ownerEnrollmentRoutes
	service DeviceErasureService
}

var deviceErasureSchema = strictObject{
	fields:   map[string]strictRule{"confirmDeviceName": {kind: strictString}},
	required: required("confirmDeviceName"),
}

func (routes deviceErasureRoutes) erase(writer http.ResponseWriter, request *http.Request) {
	if request.URL == nil || request.URL.RawQuery != "" || request.URL.ForceQuery ||
		!routes.browser.validSchemaRequest(request) ||
		headerPresent(request, "Content-Encoding") ||
		headerPresent(request, "Authorization") ||
		headerPresent(request, "Idempotency-Key") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	deviceID := chi.URLParam(request, "deviceId")
	if !canonicalid.Valid(deviceID) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: "deviceId"})
		return
	}
	fields, ok := routes.browser.strictBody(writer, request, deviceErasureSchema)
	if !ok {
		return
	}
	confirmDeviceName, ok := decodeJSONString(fields["confirmDeviceName"])
	if !ok || confirmDeviceName == "" || !utf8.ValidString(confirmDeviceName) || strings.ContainsRune(confirmDeviceName, '\x00') {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: "confirmDeviceName"})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	receipt, err := routes.service.Erase(request.Context(), device.ErasureRequest{
		UserID:            session.UserID,
		SessionID:         session.ID,
		DeviceID:          deviceID,
		ConfirmDeviceName: confirmDeviceName,
	})
	if err != nil {
		writeDeviceErasureFailure(writer, err)
		return
	}
	if receipt.DeviceID != deviceID || receipt.ErasedByUserID != session.UserID ||
		receipt.ErasedAt.IsZero() || receipt.ErasedAt.Location() != time.UTC {
		writeFailure(writer, FailureSet{Dependency: errInvalidRequest})
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, deviceErasureResponse{
		DeviceID:       receipt.DeviceID,
		ErasedByUserID: receipt.ErasedByUserID,
		ErasedAt:       receipt.ErasedAt.UTC().Format(time.RFC3339Nano),
	})
}

type deviceErasureResponse struct {
	DeviceID       string `json:"deviceId"`
	ErasedByUserID string `json:"erasedByUserId"`
	ErasedAt       string `json:"erasedAt"`
}

func writeDeviceErasureFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, device.ErrDeviceErasureForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, device.ErrDeviceErasureNotFound):
		writeFailure(writer, FailureSet{Resource: err})
	case errors.Is(err, device.ErrDeviceErasureRecoveryOpen), errors.Is(err, device.ErrDeviceErasureConflict):
		writeFailure(writer, FailureSet{State: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}
