package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mirrorassignment"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// OwnerMirrorAssignmentService must repeat fresh browser authority within its
// mutation transaction; the route's cookie check is not commit authority.
type OwnerMirrorAssignmentService interface {
	PublishMirrorAssignment(context.Context, auth.Session, []byte, []string, []byte, []byte) error
	WithdrawMirrorAssignment(context.Context, auth.Session, mirrorassignment.WithdrawalRequest) (mirrorassignment.Withdrawal, error)
	ReadMirrorAssignmentTarget(context.Context, auth.Session, string) (mirrorassignment.TargetStatus, error)
}

const (
	mirrorAssignmentTargetPath     = "/api/v1/homebrew-mirror-assignments/endpoints/{deviceId}"
	mirrorAssignmentWithdrawalPath = mirrorAssignmentTargetPath + "/{assignmentId}/{assignmentRevision}"
)

type OwnerMirrorAssignmentRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        OwnerMirrorAssignmentService
	ExpectedOrigin string
}

func MountOwnerMirrorAssignmentRoutes(router chi.Router, config OwnerMirrorAssignmentRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("mirror assignment owner dependencies are required")
	}
	routes := ownerMirrorAssignmentRoutes{browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}, service: config.Service}
	router.Method(http.MethodPost, "/api/v1/homebrew-mirror-assignments", agentOperation{authz.PolicyActivate, routes.publish})
	router.Method(http.MethodGet, mirrorAssignmentTargetPath, agentOperation{authz.PolicyActivate, routes.readTarget})
	router.Method(http.MethodDelete, mirrorAssignmentWithdrawalPath, agentOperation{authz.PolicyActivate, routes.withdraw})
	return nil
}

type ownerMirrorAssignmentRoutes struct {
	browser ownerEnrollmentRoutes
	service OwnerMirrorAssignmentService
}

func (routes ownerMirrorAssignmentRoutes) publish(writer http.ResponseWriter, request *http.Request) {
	if request == nil || request.Body == nil || !routes.browser.validSchemaRequest(request) || headerPresent(request, "Content-Encoding") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	idempotencyKey, ok := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if !ok || !validAgentIdempotencyKey(idempotencyKey) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, int64(protocol.HomebrewMirrorAssignmentV1AssignmentIngressBytes)+4096))
	if err != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	var body struct {
		Assignment  json.RawMessage `json:"assignment"`
		EndpointIDs []string        `json:"endpointIds"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&body) != nil || decoder.More() || len(body.Assignment) == 0 || len(body.EndpointIDs) == 0 {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	var exact map[string]json.RawMessage
	if json.Unmarshal(raw, &exact) != nil || len(exact) != 2 || exact["assignment"] == nil || exact["endpointIds"] == nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if _, err := protocol.DecodeHomebrewMirrorAssignmentV1(body.Assignment); err != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	seen := make(map[string]struct{}, len(body.EndpointIDs))
	for _, endpointID := range body.EndpointIDs {
		if !canonicalid.Valid(endpointID) {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		if _, exists := seen[endpointID]; exists {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		seen[endpointID] = struct{}{}
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	idempotencyDigest := sha256.Sum256([]byte("brewmdm.mirror-assignment.publish.idempotency/v1\x00" + session.UserID + "\x00" + idempotencyKey))
	requestFingerprint := sha256.Sum256(append([]byte("brewmdm.mirror-assignment.publish.request/v1\x00"), raw...))
	if err := routes.service.PublishMirrorAssignment(request.Context(), session, append([]byte(nil), body.Assignment...), append([]string(nil), body.EndpointIDs...), idempotencyDigest[:], requestFingerprint[:]); err != nil {
		if errors.Is(err, mirrorassignment.ErrInvalidInput) {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		} else if errors.Is(err, mirrorassignment.ErrUnauthorized) {
			writeFailure(writer, FailureSet{Authentication: err})
		} else if errors.Is(err, mirrorassignment.ErrConflict) {
			writeNoStoreJSON(writer, http.StatusConflict, map[string]string{"error": "mirror-assignment-conflict"})
		} else {
			writeFailure(writer, FailureSet{Dependency: mirrorassignment.ErrUnavailable})
		}
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusCreated)
}
