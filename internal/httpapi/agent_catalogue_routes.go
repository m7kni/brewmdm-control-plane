package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/catalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	catalogueprotocol "github.com/m7kni/brewmdm-protocol/go/catalogue"
)

type AgentCatalogueHTTPService interface {
	Catalogue(context.Context, endpoint.SessionTokenDigest, catalogue.AgentLocalUser) (catalogue.AgentCatalogue, error)
	SelfInstall(context.Context, endpoint.SessionTokenDigest, catalogue.AgentSelfInstallInput) (catalogue.DeviceSelfInstallCreateResult, error)
	CreateRequest(context.Context, endpoint.SessionTokenDigest, catalogue.AgentRequestInput) (catalogue.Request, error)
}

type AgentCatalogueRoutesConfig struct {
	Authority    AgentSessionAuthorizer
	Service      AgentCatalogueHTTPService
	IngressBytes uint64
}

func MountAgentCatalogueRoutes(router chi.Router, config AgentCatalogueRoutesConfig) error {
	if router == nil || config.Authority == nil || config.Service == nil || config.IngressBytes == 0 || config.IngressBytes >= uint64(math.MaxInt64) {
		return errors.New("complete agent catalogue dependencies and ingress limit are required")
	}
	routes := agentCatalogueRoutes{config: config}
	router.Post("/agent/v1/catalogue/query", routes.query)
	router.Post("/agent/v1/catalogue/self-installs", routes.selfInstall)
	router.Post("/agent/v1/catalogue/requests", routes.createRequest)
	return nil
}

type agentCatalogueRoutes struct{ config AgentCatalogueRoutesConfig }

var (
	agentCatalogueLocalUserSchema = strictObject{fields: map[string]strictRule{
		"kind": {kind: strictString}, "uid": {kind: strictNumber}, "auditSessionId": {kind: strictNumber},
	}, required: required("kind", "uid", "auditSessionId")}
	agentCataloguePackageSchema = strictObject{fields: map[string]strictRule{
		"kind": {kind: strictString}, "identity": {kind: strictString},
	}, required: required("kind", "identity")}
	agentCatalogueQuerySchema = strictObject{fields: map[string]strictRule{
		"includePresentation": {kind: strictBoolean},
		"schemaVersion":       {kind: strictNumber}, "localUser": {kind: strictObjectKind, object: agentCatalogueLocalUserSchema},
	}, required: required("schemaVersion", "localUser")}
	agentCatalogueSelfInstallSchema = strictObject{fields: map[string]strictRule{
		"schemaVersion": {kind: strictNumber}, "package": {kind: strictObjectKind, object: agentCataloguePackageSchema},
		"localUser": {kind: strictObjectKind, object: agentCatalogueLocalUserSchema},
	}, required: required("schemaVersion", "package", "localUser")}
	agentCatalogueRequestSchema = strictObject{fields: map[string]strictRule{
		"schemaVersion": {kind: strictNumber}, "package": {kind: strictObjectKind, object: agentCataloguePackageSchema},
		"localUser": {kind: strictObjectKind, object: agentCatalogueLocalUserSchema}, "justification": {kind: strictString},
	}, required: required("schemaVersion", "package", "localUser", "justification")}
)

func (routes agentCatalogueRoutes) query(writer http.ResponseWriter, request *http.Request) {
	digest, fields, ok := routes.authorizedBody(writer, request, agentCatalogueQuerySchema, false)
	if !ok {
		return
	}
	localUser, userOK := decodeAgentCatalogueLocalUser(fields["localUser"])
	if !agentCatalogueSchemaVersion(fields["schemaVersion"]) || !userOK {
		agentSchemaFailure(writer)
		return
	}
	result, err := routes.config.Service.Catalogue(request.Context(), digest, localUser)
	if err != nil {
		recordAgentCatalogueFailure(request.Context(), err)
		writeAgentCatalogueFailure(writer, err)
		return
	}
	entries, ok := agentCatalogueEntries(result.Entries, string(fields["includePresentation"]) == "true")
	if !ok {
		writeFailure(writer, FailureSet{Dependency: catalogue.ErrUnavailable})
		return
	}
	requests, ok := agentCatalogueRequests(result.Requests)
	if !ok {
		writeFailure(writer, FailureSet{Dependency: catalogue.ErrUnavailable})
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]any{
		"schemaVersion": catalogueprotocol.CatalogueV1FormatVersion,
		"entries":       entries,
		"requests":      requests,
		"limits": map[string]uint64{
			"justificationUtf8BytesMaximum": catalogueprotocol.CatalogueV1JustificationUTF8BytesMaximum,
		},
	})
}

func (routes agentCatalogueRoutes) selfInstall(writer http.ResponseWriter, request *http.Request) {
	digest, fields, ok := routes.authorizedBody(writer, request, agentCatalogueSelfInstallSchema, true)
	if !ok {
		return
	}
	localUser, userOK := decodeAgentCatalogueLocalUser(fields["localUser"])
	target, packageOK := decodeAgentCataloguePackage(fields["package"])
	key, keyOK := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if !agentCatalogueSchemaVersion(fields["schemaVersion"]) || !userOK || !packageOK || target.Kind != string(catalogueprotocol.CataloguePackageKindV1Formula) || !keyOK || !validAgentIdempotencyKey(key) {
		agentSchemaFailure(writer)
		return
	}
	idempotency, fingerprint := agentCatalogueMutationDigests("self-install", key, target, localUser, "")
	result, err := routes.config.Service.SelfInstall(request.Context(), digest, catalogue.AgentSelfInstallInput{
		Package: target, LocalUser: localUser, IdempotencyDigest: idempotency, RequestFingerprint: fingerprint,
	})
	if err != nil {
		recordAgentCatalogueFailure(request.Context(), err)
		writeAgentCatalogueFailure(writer, err)
		return
	}
	if !canonicalid.Valid(result.OperationID) {
		writeFailure(writer, FailureSet{Dependency: catalogue.ErrUnavailable})
		return
	}
	writeNoStoreJSON(writer, http.StatusCreated, map[string]any{
		"schemaVersion": catalogueprotocol.CatalogueV1FormatVersion, "status": "accepted", "operationId": result.OperationID,
	})
}

func (routes agentCatalogueRoutes) createRequest(writer http.ResponseWriter, request *http.Request) {
	digest, fields, ok := routes.authorizedBody(writer, request, agentCatalogueRequestSchema, true)
	if !ok {
		return
	}
	localUser, userOK := decodeAgentCatalogueLocalUser(fields["localUser"])
	target, packageOK := decodeAgentCataloguePackage(fields["package"])
	justification, justificationOK := decodeJSONString(fields["justification"])
	key, keyOK := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if !agentCatalogueSchemaVersion(fields["schemaVersion"]) || !userOK || !packageOK || !justificationOK || justification == "" ||
		!utf8.ValidString(justification) || uint64(len(justification)) > catalogueprotocol.CatalogueV1JustificationUTF8BytesMaximum || !keyOK || !validAgentIdempotencyKey(key) {
		agentSchemaFailure(writer)
		return
	}
	idempotency, fingerprint := agentCatalogueMutationDigests("request", key, target, localUser, justification)
	result, err := routes.config.Service.CreateRequest(request.Context(), digest, catalogue.AgentRequestInput{
		Package: target, LocalUser: localUser, Justification: justification,
		IdempotencyDigest: idempotency, RequestFingerprint: fingerprint,
	})
	if err != nil {
		recordAgentCatalogueFailure(request.Context(), err)
		writeAgentCatalogueFailure(writer, err)
		return
	}
	mapped, ok := agentCatalogueProtocolRequest(result)
	if !ok {
		writeFailure(writer, FailureSet{Dependency: catalogue.ErrUnavailable})
		return
	}
	writeNoStoreJSON(writer, http.StatusCreated, map[string]any{
		"schemaVersion": catalogueprotocol.CatalogueV1FormatVersion, "request": mapped,
	})
}

func (routes agentCatalogueRoutes) authorizedBody(writer http.ResponseWriter, request *http.Request, schema strictObject, idempotent bool) (endpoint.SessionTokenDigest, map[string]json.RawMessage, bool) {
	if request == nil || !exactSingletonHeader(request, "Content-Type", "application/json") || headerPresent(request, "Content-Encoding") || len(request.URL.Query()) != 0 || (!idempotent && headerPresent(request, "Idempotency-Key")) {
		agentSchemaFailure(writer)
		return nil, nil, false
	}
	digest, _, ok := agentBearerDigests(request)
	if !ok {
		agentAuthenticationFailure(writer)
		return nil, nil, false
	}
	deviceID, err := routes.config.Authority.Authorize(request.Context(), endpoint.SessionTokenDigest(digest))
	if err != nil || !canonicalid.Valid(deviceID) {
		if errors.Is(err, ErrAgentSessionUnauthorized) {
			agentAuthenticationFailure(writer)
		} else if err == nil {
			writeFailure(writer, FailureSet{Dependency: catalogue.ErrUnavailable})
		} else {
			writeFailure(writer, FailureSet{Dependency: err})
		}
		return nil, nil, false
	}
	SetTrustedRequestDevice(request.Context(), deviceID)
	if routes.config.IngressBytes >= uint64(math.MaxInt64) || request.Body == nil {
		agentSchemaFailure(writer)
		return nil, nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, int64(routes.config.IngressBytes)+1))
	if err != nil || uint64(len(raw)) > routes.config.IngressBytes {
		agentSchemaFailure(writer)
		return nil, nil, false
	}
	fields, err := decodeStrictObject(raw, schema)
	if err != nil {
		agentSchemaFailure(writer)
		return nil, nil, false
	}
	return endpoint.SessionTokenDigest(digest), fields, true
}

func decodeAgentCatalogueLocalUser(raw json.RawMessage) (catalogue.AgentLocalUser, bool) {
	fields, err := decodeStrictObject(raw, agentCatalogueLocalUserSchema)
	if err != nil {
		return catalogue.AgentLocalUser{}, false
	}
	kind, kindOK := decodeJSONString(fields["kind"])
	uid, uidOK := decodeAgentCatalogueInteger(fields["uid"])
	auditSessionID, auditOK := decodeAgentCatalogueInteger(fields["auditSessionId"])
	if !kindOK || kind != "local-macos-user" || !uidOK || !auditOK || uid < 0 ||
		uint64(uid) < catalogueprotocol.CatalogueV1LocalUserUIDMinimum || uint64(uid) > catalogueprotocol.CatalogueV1LocalUserUIDMaximum ||
		auditSessionID < int64(catalogueprotocol.CatalogueV1LocalUserAuditSessionIDMinimum) || auditSessionID > int64(catalogueprotocol.CatalogueV1LocalUserAuditSessionIDMaximum) {
		return catalogue.AgentLocalUser{}, false
	}
	return catalogue.AgentLocalUser{UID: uint64(uid), AuditSessionID: auditSessionID}, true
}

func decodeAgentCataloguePackage(raw json.RawMessage) (catalogue.AgentPackage, bool) {
	fields, err := decodeStrictObject(raw, agentCataloguePackageSchema)
	if err != nil {
		return catalogue.AgentPackage{}, false
	}
	kind, kindOK := decodeJSONString(fields["kind"])
	identity, identityOK := decodeJSONString(fields["identity"])
	value := catalogue.AgentPackage{Kind: kind, Identity: identity}
	return value, kindOK && identityOK && agentCatalogueProtocolPackage(value)
}

func agentCatalogueProtocolPackage(value catalogue.AgentPackage) bool {
	reason := catalogue.CaskSelfInstallUnavailableReason
	entry := catalogueprotocol.CatalogueEntryV1{
		SchemaID: catalogueprotocol.CatalogueEntryV1SchemaID, ProtocolVersion: uint8(catalogueprotocol.CatalogueV1FormatVersion),
		Kind: catalogueprotocol.CataloguePackageKindV1(value.Kind), Identity: value.Identity, DisplayName: "package",
		SelfInstallable: value.Kind == string(catalogueprotocol.CataloguePackageKindV1Formula),
	}
	if !entry.SelfInstallable {
		entry.SelfInstallUnavailableReason = &reason
	}
	return catalogueprotocol.ValidCatalogueEntryV1(entry)
}

func decodeAgentCatalogueInteger(raw json.RawMessage) (int64, bool) {
	var value json.Number
	if len(raw) == 0 || json.Unmarshal(raw, &value) != nil {
		return 0, false
	}
	integer, err := value.Int64()
	return integer, err == nil
}

func agentCatalogueSchemaVersion(raw json.RawMessage) bool {
	value, ok := decodeAgentCatalogueInteger(raw)
	return ok && value == int64(catalogueprotocol.CatalogueV1FormatVersion)
}

func agentCatalogueMutationDigests(action, key string, target catalogue.AgentPackage, localUser catalogue.AgentLocalUser, justification string) (endpoint.IdempotencyDigest, endpoint.RequestFingerprint) {
	idempotency := sha256.Sum256([]byte("brewmdm.agent-catalogue." + action + ".idempotency/v1\x00" + key))
	fingerprint := sha256.Sum256([]byte("brewmdm.agent-catalogue." + action + ".request/v1\x00" + target.Kind + "\x00" + target.Identity + "\x00" + strconv.FormatUint(localUser.UID, 10) + "\x00" + strconv.FormatInt(localUser.AuditSessionID, 10) + "\x00" + justification))
	return idempotency[:], fingerprint[:]
}

type agentCatalogueEntryResponse struct {
	Presentation                 *catalogue.Presentation                  `json:"presentation,omitempty"`
	Identity                     string                                   `json:"identity"`
	Kind                         catalogueprotocol.CataloguePackageKindV1 `json:"kind"`
	DisplayName                  string                                   `json:"displayName"`
	Description                  *string                                  `json:"description"`
	Homepage                     *string                                  `json:"homepage"`
	AvailableVersion             *string                                  `json:"availableVersion"`
	Required                     bool                                     `json:"required"`
	SelfInstallable              bool                                     `json:"selfInstallable"`
	SelfInstallUnavailableReason *string                                  `json:"selfInstallUnavailableReason"`
}

type agentCatalogueRequestResponse struct {
	RequestID                string                                      `json:"requestId"`
	Kind                     catalogueprotocol.CataloguePackageKindV1    `json:"kind"`
	Identity                 string                                      `json:"identity"`
	Creator                  catalogueprotocol.CatalogueRequestCreatorV1 `json:"creator"`
	Justification            string                                      `json:"justification"`
	State                    catalogueprotocol.CatalogueRequestStateV1   `json:"state"`
	CreatedAt                uint64                                      `json:"createdAt"`
	StateChangedAt           uint64                                      `json:"stateChangedAt"`
	StateChangedByUserID     *string                                     `json:"stateChangedByUserId"`
	RejectionReason          *string                                     `json:"rejectionReason"`
	ProposedPolicyRevisionID *string                                     `json:"proposedPolicyRevisionId"`
}

func agentCatalogueEntries(values []catalogue.Entry, includePresentation bool) ([]agentCatalogueEntryResponse, bool) {
	if uint64(len(values)) > catalogueprotocol.CatalogueV1PageSizeMaximum {
		return nil, false
	}
	result := make([]agentCatalogueEntryResponse, 0, len(values))
	for _, value := range values {
		entry := catalogueprotocol.CatalogueEntryV1{
			SchemaID: catalogueprotocol.CatalogueEntryV1SchemaID, ProtocolVersion: uint8(catalogueprotocol.CatalogueV1FormatVersion),
			Kind: catalogueprotocol.CataloguePackageKindV1(value.Kind), Identity: value.Identity, DisplayName: value.DisplayName,
			Description: value.Description, Homepage: value.Homepage, AvailableVersion: value.AvailableVersion, Required: value.Required,
			SelfInstallable: value.SelfInstallable, SelfInstallUnavailableReason: value.SelfInstallUnavailableReason,
		}
		// Existing readers require the exact original keys, including description.
		var presentation *catalogue.Presentation
		if value.Presentation != nil {
			if value.Presentation.Description != "" {
				entry.Description = &value.Presentation.Description
			}
			if includePresentation {
				presentation = value.Presentation
			}
		}
		if !catalogueprotocol.ValidCatalogueEntryV1(entry) {
			return nil, false
		}
		result = append(result, agentCatalogueEntryResponse{
			Presentation: presentation,
			Identity:     entry.Identity, Kind: entry.Kind, DisplayName: entry.DisplayName,
			Description: entry.Description, Homepage: entry.Homepage, AvailableVersion: entry.AvailableVersion,
			Required: entry.Required, SelfInstallable: entry.SelfInstallable,
			SelfInstallUnavailableReason: entry.SelfInstallUnavailableReason,
		})
	}
	return result, true
}

func agentCatalogueRequests(values []catalogue.Request) ([]agentCatalogueRequestResponse, bool) {
	if uint64(len(values)) > catalogueprotocol.CatalogueV1PageSizeMaximum {
		return nil, false
	}
	result := make([]agentCatalogueRequestResponse, 0, len(values))
	for _, value := range values {
		request, ok := agentCatalogueProtocolRequest(value)
		if !ok {
			return nil, false
		}
		result = append(result, request)
	}
	return result, true
}

func agentCatalogueProtocolRequest(value catalogue.Request) (agentCatalogueRequestResponse, bool) {
	createdAt, createdOK := agentCatalogueUnix(value.CreatedAt)
	changedAt, changedOK := agentCatalogueUnix(value.StateChangedAt)
	if !createdOK || !changedOK {
		return agentCatalogueRequestResponse{}, false
	}
	creator := catalogueprotocol.CatalogueRequestCreatorV1{Kind: value.Creator.Kind}
	if value.Creator.UserID != nil {
		creator.UserID = textCopy(value.Creator.UserID)
	}
	if value.Creator.DeviceID != nil {
		creator.DeviceID = textCopy(value.Creator.DeviceID)
	}
	if value.Creator.LocalUID != nil && value.Creator.AuditSessionID != nil {
		creator.LocalUser = &catalogueprotocol.CatalogueLocalMacOSUserV1{Kind: "local-macos-user", UID: *value.Creator.LocalUID, AuditSessionID: *value.Creator.AuditSessionID}
	}
	result := catalogueprotocol.CatalogueRequestV1{
		SchemaID: catalogueprotocol.CatalogueRequestV1SchemaID, ProtocolVersion: uint8(catalogueprotocol.CatalogueV1FormatVersion),
		RequestID: value.ID, Kind: catalogueprotocol.CataloguePackageKindV1(value.Kind), Identity: value.Identity,
		Creator: creator, Justification: value.Justification, State: catalogueprotocol.CatalogueRequestStateV1(value.State),
		CreatedAt: createdAt, StateChangedAt: changedAt, StateChangedByUserID: textCopy(value.StateChangedByUserID),
		RejectionReason: textCopy(value.RejectionReason), ProposedPolicyRevisionID: textCopy(value.ProposedPolicyRevisionID),
	}
	if !catalogueprotocol.ValidCatalogueRequestV1(result) {
		return agentCatalogueRequestResponse{}, false
	}
	return agentCatalogueRequestResponse{
		RequestID: result.RequestID, Kind: result.Kind, Identity: result.Identity,
		Creator: result.Creator, Justification: result.Justification, State: result.State,
		CreatedAt: result.CreatedAt, StateChangedAt: result.StateChangedAt,
		StateChangedByUserID: result.StateChangedByUserID, RejectionReason: result.RejectionReason,
		ProposedPolicyRevisionID: result.ProposedPolicyRevisionID,
	}, true
}

func agentCatalogueUnix(value time.Time) (uint64, bool) {
	seconds := value.UTC().Unix()
	if value.IsZero() || seconds < 0 {
		return 0, false
	}
	return uint64(seconds), true // #nosec G115 -- nonnegative int64 values fit in uint64.
}

func textCopy(value *string) *string {
	if value == nil {
		return nil
	}
	result := *value
	return &result
}

func writeAgentCatalogueFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, catalogue.ErrInvalidRequest):
		agentSchemaFailure(writer)
	case errors.Is(err, catalogue.ErrDeviceUnauthorized):
		agentAuthenticationFailure(writer)
	case errors.Is(err, catalogue.ErrDeviceRetriable):
		writeFailure(writer, FailureSet{Dependency: catalogue.ErrUnavailable})
	case errors.Is(err, catalogue.ErrPolicyDenied):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, catalogue.ErrConflict):
		writeFailure(writer, FailureSet{State: err})
	case errors.Is(err, catalogue.ErrQuotaExceeded):
		writeFailure(writer, FailureSet{Budget: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}

func recordAgentCatalogueFailure(ctx context.Context, err error) {
	if reason, ok := catalogue.AgentFailureReasonOf(err); ok {
		SetTrustedRequestFailureReason(ctx, reason)
	}
}
