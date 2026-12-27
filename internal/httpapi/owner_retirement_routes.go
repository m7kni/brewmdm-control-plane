package httpapi

import (
	"context"
	"crypto/sha256"
	"errors"
	"math"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
)

// OwnerRetirementService is the narrow Owner retirement authority boundary.
// Its implementation establishes fresh DeviceRevoke authority in its
// transaction; this browser adapter supplies only the authenticated session.
type OwnerRetirementService interface {
	Retire(context.Context, device.OwnerRetirementRequest) (device.OwnerRetirementReceipt, error)
}

type OwnerRetirementRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        OwnerRetirementService
	ExpectedOrigin string
	MaximumDevices uint64
}

func MountOwnerRetirementRoutes(router chi.Router, config OwnerRetirementRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) ||
		config.MaximumDevices == 0 || config.MaximumDevices >= uint64(math.MaxInt64) {
		return errors.New("owner retirement routes require browser sessions, retirement authority, canonical HTTPS origin, and a device limit")
	}
	routes := ownerRetirementRoutes{
		browser:        ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin},
		service:        config.Service,
		maximumDevices: config.MaximumDevices,
	}
	router.Method(http.MethodPost, "/api/v1/device-retirements", agentOperation{authz.DeviceRevoke, routes.retire})
	return nil
}

type ownerRetirementRoutes struct {
	browser        ownerEnrollmentRoutes
	service        OwnerRetirementService
	maximumDevices uint64
}

var ownerRetirementSchema = strictObject{
	fields:   map[string]strictRule{"deviceIds": {kind: strictStringArray}},
	required: required("deviceIds"),
}

func (routes ownerRetirementRoutes) retire(writer http.ResponseWriter, request *http.Request) {
	if !routes.browser.validSchemaRequest(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.browser.strictBody(writer, request, ownerRetirementSchema)
	if !ok {
		return
	}
	deviceIDs, ok := ownerRetirementDeviceIDs(fields["deviceIds"], routes.maximumDevices)
	idempotencyKey, idempotencyOK := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if !ok || !idempotencyOK {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	idempotencyDigest, requestFingerprint := ownerRetirementDigests(idempotencyKey, deviceIDs)
	if session.AgentGrant != nil {
		idempotencyDigest = auth.OperationDigest(session, string(idempotencyDigest[:]))
	}
	receipt, err := routes.service.Retire(request.Context(), device.OwnerRetirementRequest{
		OwnerUserID:        session.UserID,
		SessionID:          session.ID,
		DeviceIDs:          deviceIDs,
		IdempotencyDigest:  endpoint.IdempotencyDigest(idempotencyDigest[:]),
		RequestFingerprint: endpoint.RequestFingerprint(requestFingerprint[:]),
	})
	if err != nil {
		writeOwnerRetirementFailure(writer, err)
		return
	}
	if !validOwnerRetirementReceipt(receipt, session.UserID, deviceIDs) {
		writeFailure(writer, FailureSet{Dependency: errInvalidRequest})
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, OwnerRetirementResponse(receipt))
}

// OwnerRetirementResponse is the server-owned public response projection for
// a successful Owner retirement. Fixture generation uses this same projection.
func OwnerRetirementResponse(receipt device.OwnerRetirementReceipt) any {
	return ownerRetirementResponse{
		MessageType: "device-retirement-result", ProtocolVersion: 1,
		Receipt: ownerRetirementReceiptResponse{
			SchemaVersion: 1, RetirementID: receipt.ReceiptID,
			RetiredByOwnerUserID: receipt.RetiredByOwnerUserID,
			CommittedAt:          receipt.RetiredAt.Unix(), PublicState: "retired",
			Members: ownerRetirementMembersResponse(receipt.Members),
		},
	}
}

func ownerRetirementDeviceIDs(raw []byte, maximum uint64) ([]string, bool) {
	deviceIDs, ok := decodeJSONStringArray(raw)
	if !ok || len(deviceIDs) == 0 || uint64(len(deviceIDs)) > maximum {
		return nil, false
	}
	seen := make(map[string]struct{}, len(deviceIDs))
	for _, deviceID := range deviceIDs {
		if !canonicalid.Valid(deviceID) {
			return nil, false
		}
		if _, duplicate := seen[deviceID]; duplicate {
			return nil, false
		}
		seen[deviceID] = struct{}{}
	}
	sort.Strings(deviceIDs)
	return deviceIDs, true
}

func ownerRetirementDigests(idempotencyKey string, deviceIDs []string) ([sha256.Size]byte, [sha256.Size]byte) {
	idempotencyDigest := sha256.Sum256([]byte("brewmdm.device-retirement.idempotency/v1\x00" + idempotencyKey))
	requestFingerprint := sha256.Sum256([]byte("brewmdm.device-retirement.request/v1\x00" + strings.Join(deviceIDs, "\x00")))
	return idempotencyDigest, requestFingerprint
}

func validOwnerRetirementReceipt(receipt device.OwnerRetirementReceipt, ownerUserID string, deviceIDs []string) bool {
	if !canonicalid.Valid(receipt.ReceiptID) || receipt.RetiredByOwnerUserID != ownerUserID || receipt.RetiredAt.IsZero() || receipt.RetiredAt.Location() != time.UTC || receipt.RetiredAt.Unix() < 0 || len(receipt.Members) != len(deviceIDs) {
		return false
	}
	for index, member := range receipt.Members {
		if member.DeviceID != deviceIDs[index] || member.AuthorityVersion <= 0 {
			return false
		}
	}
	return true
}

type ownerRetirementResponse struct {
	MessageType     string                         `json:"messageType"`
	ProtocolVersion int                            `json:"protocolVersion"`
	Receipt         ownerRetirementReceiptResponse `json:"receipt"`
}

type ownerRetirementReceiptResponse struct {
	SchemaVersion        int                             `json:"schemaVersion"`
	RetirementID         string                          `json:"retirementId"`
	RetiredByOwnerUserID string                          `json:"retiredByOwnerUserId"`
	CommittedAt          int64                           `json:"committedAt"`
	PublicState          string                          `json:"publicState"`
	Members              []ownerRetirementMemberResponse `json:"members"`
}

type ownerRetirementMemberResponse struct {
	DeviceID         string `json:"deviceId"`
	AuthorityVersion int64  `json:"authorityVersion"`
}

func ownerRetirementMembersResponse(members []device.OwnerRetirementMember) []ownerRetirementMemberResponse {
	result := make([]ownerRetirementMemberResponse, len(members))
	for index, member := range members {
		result[index] = ownerRetirementMemberResponse{DeviceID: member.DeviceID, AuthorityVersion: member.AuthorityVersion}
	}
	return result
}

func writeOwnerRetirementFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, device.ErrDeviceRetirementForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, device.ErrDeviceRetirementNotFound):
		writeFailure(writer, FailureSet{Resource: err})
	case errors.Is(err, device.ErrDeviceRetirementConflict):
		writeFailure(writer, FailureSet{State: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}
