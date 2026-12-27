package httpapi

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
)

type OwnerRevocationService interface {
	Revoke(context.Context, device.OwnerRevocationRequest) (device.OwnerRevocationReceipt, error)
}

type OwnerRevocationRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        OwnerRevocationService
	ExpectedOrigin string
}

func MountOwnerRevocationRoutes(router chi.Router, config OwnerRevocationRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("owner revocation routes require browser sessions, revocation authority, and canonical HTTPS origin")
	}
	routes := ownerRevocationRoutes{
		browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin},
		service: config.Service,
	}
	router.Method(http.MethodPost, "/api/v1/devices/{deviceId}/revoke", agentOperation{"", routes.revoke})
	return nil
}

type ownerRevocationRoutes struct {
	browser ownerEnrollmentRoutes
	service OwnerRevocationService
}

func (routes ownerRevocationRoutes) revoke(writer http.ResponseWriter, request *http.Request) {
	if !routes.browser.validSchemaRequest(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if _, ok := routes.browser.strictBody(writer, request, emptyObject); !ok {
		return
	}
	deviceID := chi.URLParam(request, "deviceId")
	idempotencyKey, idempotencyOK := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if !canonicalid.Valid(deviceID) || !idempotencyOK {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	idempotencyDigest := auth.OperationDigest(session, "brewmdm.owner-revocation.idempotency/v1\x00"+idempotencyKey)
	requestFingerprint := sha256.Sum256([]byte("brewmdm.owner-revocation.request/v1\x00" + deviceID))
	receipt, err := routes.service.Revoke(request.Context(), device.OwnerRevocationRequest{
		OwnerUserID:        session.UserID,
		SessionID:          session.ID,
		DeviceID:           deviceID,
		IdempotencyDigest:  endpoint.IdempotencyDigest(idempotencyDigest[:]),
		RequestFingerprint: endpoint.RequestFingerprint(requestFingerprint[:]),
	})
	if err != nil {
		writeOwnerRevocationFailure(writer, err)
		return
	}
	if receipt.DeviceID != deviceID || !canonicalid.Valid(receipt.InstanceID) || !canonicalid.Valid(receipt.KeyID) ||
		receipt.Generation <= 0 || receipt.AuthorityVersion <= 0 || receipt.State != "revoked" || receipt.RevokedAt.IsZero() {
		writeFailure(writer, FailureSet{Dependency: errInvalidRequest})
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, ownerRevocationResponse{
		MessageType:     "device-revocation-result",
		ProtocolVersion: 1,
		Receipt: ownerRevocationReceiptResponse{
			SchemaVersion:    1,
			DeviceID:         receipt.DeviceID,
			OldKeyID:         receipt.KeyID,
			Generation:       receipt.Generation,
			AuthorityVersion: receipt.AuthorityVersion,
			CommittedAt:      receipt.RevokedAt.Unix(),
			PublicState:      receipt.State,
		},
	})
}

type ownerRevocationResponse struct {
	MessageType     string                         `json:"messageType"`
	ProtocolVersion int                            `json:"protocolVersion"`
	Receipt         ownerRevocationReceiptResponse `json:"receipt"`
}

type ownerRevocationReceiptResponse struct {
	SchemaVersion    int    `json:"schemaVersion"`
	DeviceID         string `json:"deviceId"`
	OldKeyID         string `json:"oldKeyId"`
	Generation       int32  `json:"generation"`
	AuthorityVersion int64  `json:"authorityVersion"`
	CommittedAt      int64  `json:"committedAt"`
	PublicState      string `json:"publicState"`
}

func writeOwnerRevocationFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, device.ErrDeviceRevocationForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, device.ErrDeviceRevocationNotFound):
		writeFailure(writer, FailureSet{Resource: err})
	case errors.Is(err, device.ErrDeviceRevocationConflict):
		writeFailure(writer, FailureSet{State: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}
