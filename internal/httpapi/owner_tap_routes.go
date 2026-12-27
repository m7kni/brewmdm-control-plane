package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"sort"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/tap"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type TapReads interface {
	Taps(context.Context, auth.Session) (ownerread.ObservedTapPage, error)
}

type TapOperationCreator interface {
	Create(context.Context, tap.AuthorInput) (tap.Operation, error)
}

type TapRoutesConfig struct {
	Sessions OwnerEnrollmentSessions
	Reads    TapReads
	// Operations is nil while tap dispatch is off, and the create route
	// then refuses: the server queues nothing it will not deliver.
	Operations     TapOperationCreator
	ExpectedOrigin string
	IngressBytes   uint64
	MaximumTargets uint64
	ResponseBytes  uint64
}

func MountTapRoutes(router chi.Router, config TapRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Reads == nil || !validHTTPSOrigin(config.ExpectedOrigin) || !validTapBound(config.IngressBytes) || !validTapBound(config.MaximumTargets) || !validTapBound(config.ResponseBytes) {
		return errors.New("complete tap route dependencies and limits are required")
	}
	routes := tapRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/taps", agentOperation{authz.FleetRead, routes.list})
	router.Method(http.MethodPost, "/api/v1/tap-operations", agentOperation{authz.SoftwareManage, routes.create})
	return nil
}

func validTapBound(value uint64) bool { return value > 0 && value < uint64(math.MaxInt64) }

type tapRoutes struct {
	config  TapRoutesConfig
	browser ownerEnrollmentRoutes
}

// The agent adds a tap that policy trusts when a formula from it is installed by
// its full name, so that is the way to point at.
const tapOperationsOffReason = "Tap operations are switched off, so this tap has not been queued. " +
	"To add a tap to a Mac, trust it there by allowing it in policy or listing it in a published Brewfile, " +
	"then install one of its formulae by its full name, owner/tap/formula."

var tapOperationCreateSchema = strictObject{fields: map[string]strictRule{
	"schemaVersion": {kind: strictNumber},
	"tap": {kind: strictObjectKind, object: strictObject{
		fields:   map[string]strictRule{"name": {kind: strictString}, "gitRemoteURL": {kind: strictString}},
		required: required("name", "gitRemoteURL"),
	}},
	"targetEndpointIds": {kind: strictStringArray},
	"targetGroup": {kind: strictObjectKind, object: strictObject{
		fields:   map[string]strictRule{"groupId": {kind: strictString}, "revision": {kind: strictNumber}},
		required: required("groupId", "revision"),
	}},
}, required: required("schemaVersion", "tap")}

func (routes tapRoutes) create(writer http.ResponseWriter, request *http.Request) {
	if !routes.browser.validSchemaRequest(request) || headerPresent(request, "Content-Encoding") || request.URL.RawQuery != "" || request.Body == nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	key, keyOK := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if !keyOK || !validAgentIdempotencyKey(key) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, int64(routes.config.IngressBytes)+1)) // #nosec G115 -- mount rejects bounds at or above MaxInt64.
	if err != nil || uint64(len(raw)) > routes.config.IngressBytes {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, err := decodeStrictObject(raw, tapOperationCreateSchema)
	if err != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	input, canonicalRequest, ok := routes.decodeCreate(fields)
	if !ok {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	if routes.config.Operations == nil {
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{
			"error": "tap-operations-off", "reason": tapOperationsOffReason,
			"retryable": false, "requestId": ensureRequestID(writer),
		})
		return
	}
	idempotency := sha256.Sum256([]byte("brewmdm.tap-operation.idempotency/v1\x00" + key))
	fingerprint := sha256.Sum256(append([]byte("brewmdm.tap-operation.request/v1\x00"), canonicalRequest...))
	input.OwnerUserID, input.SessionID = session.UserID, session.ID
	if session.AgentGrant != nil {
		input.Agent = &session
	}
	input.IdempotencyDigest, input.RequestFingerprint = idempotency[:], fingerprint[:]
	operation, err := routes.config.Operations.Create(request.Context(), input)
	if err != nil {
		writeTapOperationFailure(writer, err)
		return
	}
	if !routes.validAuthoredOperation(operation, input) {
		writeFailure(writer, FailureSet{Dependency: tap.ErrUnavailable})
		return
	}
	response := struct {
		SchemaVersion int                    `json:"schemaVersion"`
		OperationID   string                 `json:"operationId"`
		Tap           tapOperationProjection `json:"tap"`
		Targets       any                    `json:"targets"`
		TargetGroup   *tap.GroupProvenance   `json:"targetGroup"`
		CreatedAt     time.Time              `json:"createdAt"`
		Replayed      bool                   `json:"replayed"`
		LeftOut       []policy.LeftOutMac    `json:"leftOut,omitempty"`
	}{
		SchemaVersion: 1, OperationID: operation.ID,
		Tap:     tapOperationProjection{Name: operation.TapName, GitRemoteURL: operation.GitRemoteURL, ConnectionTrust: operation.ConnectionTrust, CredentialHandoff: operation.CredentialHandoff},
		Targets: operation.Targets, TargetGroup: operation.Group, CreatedAt: operation.CreatedAt.UTC(), Replayed: operation.Replayed,
		LeftOut: operation.LeftOut,
	}
	routes.writeBoundedJSON(writer, http.StatusCreated, response)
}

func (routes tapRoutes) validAuthoredOperation(operation tap.Operation, input tap.AuthorInput) bool {
	if !canonicalid.Valid(operation.ID) || operation.TapName != input.TapName || operation.GitRemoteURL != input.GitRemoteURL || operation.ConnectionTrust != tap.ConnectionTrust || operation.CredentialHandoff != tap.CredentialHandoff || operation.CreatedAt.IsZero() || len(operation.Targets) == 0 || uint64(len(operation.Targets)) > routes.config.MaximumTargets {
		return false
	}
	seen := make(map[string]struct{}, len(operation.Targets))
	for _, target := range operation.Targets {
		if !validTapOperationTarget(target) {
			return false
		}
		if _, duplicate := seen[target.TargetBinding.EndpointID]; duplicate {
			return false
		}
		seen[target.TargetBinding.EndpointID] = struct{}{}
	}
	for _, mac := range operation.LeftOut {
		if _, duplicate := seen[mac.EndpointID]; duplicate || !canonicalid.Valid(mac.EndpointID) {
			return false
		}
		seen[mac.EndpointID] = struct{}{}
	}
	if input.TargetGroup == nil {
		// A replay can omit erased targets but cannot introduce a new one.
		if operation.Group != nil || (!operation.Replayed && len(input.TargetEndpointIDs) != len(operation.Targets)+len(operation.LeftOut)) {
			return false
		}
		for _, endpointID := range input.TargetEndpointIDs {
			delete(seen, endpointID)
		}
		return len(seen) == 0
	}
	return operation.Group != nil && operation.Group.GroupID == input.TargetGroup.GroupID && operation.Group.Revision == input.TargetGroup.Revision && operation.Group.Name != "" && canonicalOwnerOperationDigest(operation.Group.MembershipDigest)
}

func validTapOperationTarget(target protocol.OperationTargetSnapshotEntryV1) bool {
	return canonicalid.Valid(target.TargetBinding.EndpointID) && canonicalid.Valid(target.TargetBinding.DeviceKeyID) &&
		canonicalOwnerOperationDigest(target.TargetBinding.DeviceKeyFingerprint) && target.TargetBinding.AuthorityVersion > 0 &&
		target.PolicyIdentity.EffectiveRevision > 0 && canonicalOwnerOperationDigest(target.PolicyIdentity.AuthenticatedEnvelopeDigest)
}

type tapOperationProjection struct {
	Name              string `json:"name"`
	GitRemoteURL      string `json:"gitRemoteURL"`
	ConnectionTrust   string `json:"connectionTrust"`
	CredentialHandoff string `json:"credentialHandoff"`
}

func (routes tapRoutes) decodeCreate(fields map[string]json.RawMessage) (tap.AuthorInput, []byte, bool) {
	version, ok := decodeOwnerOperationInteger(fields["schemaVersion"])
	if !ok || version != 1 {
		return tap.AuthorInput{}, nil, false
	}
	tapFields, err := decodeStrictObject(fields["tap"], tapOperationCreateSchema.fields["tap"].object)
	if err != nil {
		return tap.AuthorInput{}, nil, false
	}
	name, nameOK := decodeJSONString(tapFields["name"])
	remote, remoteOK := decodeJSONString(tapFields["gitRemoteURL"])
	_, endpointsPresent := fields["targetEndpointIds"]
	_, groupPresent := fields["targetGroup"]
	if !nameOK || !remoteOK || name == "" || remote == "" || endpointsPresent == groupPresent {
		return tap.AuthorInput{}, nil, false
	}
	input := tap.AuthorInput{TapName: name, GitRemoteURL: remote}
	if endpointsPresent {
		if json.Unmarshal(fields["targetEndpointIds"], &input.TargetEndpointIDs) != nil || len(input.TargetEndpointIDs) == 0 || uint64(len(input.TargetEndpointIDs)) > routes.config.MaximumTargets {
			return tap.AuthorInput{}, nil, false
		}
		seen := make(map[string]struct{}, len(input.TargetEndpointIDs))
		for _, endpointID := range input.TargetEndpointIDs {
			if !canonicalid.Valid(endpointID) {
				return tap.AuthorInput{}, nil, false
			}
			if _, duplicate := seen[endpointID]; duplicate {
				return tap.AuthorInput{}, nil, false
			}
			seen[endpointID] = struct{}{}
		}
		sort.Strings(input.TargetEndpointIDs)
	} else {
		groupFields, err := decodeStrictObject(fields["targetGroup"], tapOperationCreateSchema.fields["targetGroup"].object)
		if err != nil {
			return tap.AuthorInput{}, nil, false
		}
		groupID, groupOK := decodeJSONString(groupFields["groupId"])
		revision, revisionOK := decodeOwnerOperationInteger(groupFields["revision"])
		if !groupOK || !canonicalid.Valid(groupID) || !revisionOK || revision <= 0 {
			return tap.AuthorInput{}, nil, false
		}
		input.TargetGroup = &tap.GroupTarget{GroupID: groupID, Revision: uint64(revision)}
	}
	canonical, err := json.Marshal(struct {
		SchemaVersion     int                    `json:"schemaVersion"`
		Tap               tapOperationRequestTap `json:"tap"`
		TargetEndpointIDs []string               `json:"targetEndpointIds,omitempty"`
		TargetGroup       *tap.GroupTarget       `json:"targetGroup,omitempty"`
	}{1, tapOperationRequestTap{Name: name, GitRemoteURL: remote}, input.TargetEndpointIDs, input.TargetGroup})
	return input, canonical, err == nil
}

type tapOperationRequestTap struct {
	Name         string `json:"name"`
	GitRemoteURL string `json:"gitRemoteURL"`
}

func writeTapOperationFailure(writer http.ResponseWriter, err error) {
	switch {
	case writePolicyKeyLost(writer, err):
	case errors.Is(err, tap.ErrInvalid):
		writeFailure(writer, FailureSet{Schema: err})
	case errors.Is(err, tap.ErrForbidden), errors.Is(err, tap.ErrUnauthorized):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, tap.ErrNotFound):
		writeFailure(writer, FailureSet{Resource: err})
	case errors.Is(err, tap.ErrConflict):
		writeFailure(writer, FailureSet{State: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}

func (routes tapRoutes) list(writer http.ResponseWriter, request *http.Request) {
	if len(request.URL.Query()) != 0 || !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") || headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	origins := request.Header.Values("Origin")
	if len(origins) > 1 || (len(origins) == 1 && origins[0] != routes.config.ExpectedOrigin) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	page, err := routes.config.Reads.Taps(request.Context(), session)
	if err != nil {
		if errors.Is(err, ownerread.ErrForbidden) {
			writeFailure(writer, FailureSet{Authorization: err})
		} else if errors.Is(err, ownerread.ErrInvalidInput) {
			writeFailure(writer, FailureSet{Schema: err})
		} else {
			writeFailure(writer, FailureSet{Dependency: err})
		}
		return
	}
	if page.Items == nil {
		page.Items = []ownerread.ObservedTap{}
	}
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(page) != nil || uint64(encoded.Len()) > routes.config.ResponseBytes { // #nosec G115 -- bytes.Buffer.Len is non-negative.
		writeFailure(writer, FailureSet{Dependency: ownerread.ErrUnavailable})
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(encoded.Bytes())
}

func (routes tapRoutes) writeBoundedJSON(writer http.ResponseWriter, status int, value any) {
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(value) != nil || uint64(encoded.Len()) > routes.config.ResponseBytes { // #nosec G115 -- bytes.Buffer.Len is non-negative.
		writeFailure(writer, FailureSet{Dependency: tap.ErrUnavailable})
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_, _ = writer.Write(encoded.Bytes())
}
