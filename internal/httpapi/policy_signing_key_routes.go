package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/agentrollout"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

const (
	policySigningKeyPath   = "/api/v1/policy/signing-key"
	policySigningKeyFormat = "brewmdm.policy-signing-key.v1"
)

// PolicySigningKeyService reads and changes the key that signs policy. No
// method takes or returns key material.
type PolicySigningKeyService interface {
	SigningKeys(context.Context, auth.Session) (policy.SigningKeys, error)
	SigningKeyDevices(ctx context.Context, actor auth.Session, epoch int64, cursor string) (policy.SigningKeyDevicePage, error)
	ChangeSigningKey(ctx context.Context, actor auth.Session, expectedEpoch int64, leftBehind *int64) error
	RetireSigningKey(ctx context.Context, actor auth.Session, epoch int64) error
}

// AgentTrustProfile builds the profile that tells an agent which key to accept.
type AgentTrustProfile interface {
	TrustProfile(context.Context, auth.Session) ([]byte, error)
}

// PolicySigningKeyRoutesConfig is the seam production composition fills.
type PolicySigningKeyRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        PolicySigningKeyService
	Profile        AgentTrustProfile
	ExpectedOrigin string
}

type policySigningKeyRoutes struct {
	browser ownerEnrollmentRoutes
	service PolicySigningKeyService
	profile AgentTrustProfile
}

// MountPolicySigningKeyRoutes mounts the read, the change and the retirement.
func MountPolicySigningKeyRoutes(router chi.Router, config PolicySigningKeyRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || config.Profile == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("policy signing key route dependencies are required")
	}
	routes := policySigningKeyRoutes{browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}, service: config.Service, profile: config.Profile}
	router.Method(http.MethodGet, policySigningKeyPath, agentOperation{authz.PolicyRead, routes.read})
	router.Method(http.MethodGet, policySigningKeyPath+"/profile", agentOperation{authz.PolicyRead, routes.download})
	router.Method(http.MethodPost, policySigningKeyPath+"/change", agentOperation{authz.PolicyActivate, routes.change})
	router.Method(http.MethodPost, policySigningKeyPath+"/{epoch}/retire", agentOperation{authz.PolicyActivate, routes.retire})
	return nil
}

type policySigningKeyView struct {
	Epoch       int64  `json:"epoch"`
	Fingerprint string `json:"fingerprint"`
	State       string `json:"state"`
	CreatedAt   string `json:"createdAt"`
	RetiredAt   string `json:"retiredAt,omitempty"`
	Opens       bool   `json:"opens"`
	Macs        int64  `json:"macs"`
}

type policySigningKeyStatus struct {
	Format         string                 `json:"format"`
	Keys           []policySigningKeyView `json:"keys"`
	MacsAbleToMove int64                  `json:"macsAbleToMove"`
}

func (routes policySigningKeyRoutes) read(writer http.ResponseWriter, request *http.Request) {
	query, valid := singleValues(request, "devicesForEpoch", "cursor")
	transport, target := *request, *request.URL
	target.RawQuery = ""
	transport.URL = &target
	if !valid || !(mdmLayerRoutes{}).readRequest(&transport) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	if len(query) > 0 {
		raw, cursor := query.Get("devicesForEpoch"), query.Get("cursor")
		epoch, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || epoch < 1 || strconv.FormatInt(epoch, 10) != raw || cursor != "" && !canonicalid.Valid(cursor) {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		page, err := routes.service.SigningKeyDevices(request.Context(), session, epoch, cursor)
		if err != nil {
			writePolicySigningKeyFailure(writer, err)
			return
		}
		writeNoStoreJSON(writer, http.StatusOK, page)
		return
	}
	keys, err := routes.service.SigningKeys(request.Context(), session)
	if err != nil {
		writePolicySigningKeyFailure(writer, err)
		return
	}
	status := policySigningKeyStatus{Format: policySigningKeyFormat, Keys: make([]policySigningKeyView, 0, len(keys.Keys)), MacsAbleToMove: keys.MacsAbleToMove}
	for _, key := range keys.Keys {
		view := policySigningKeyView{Epoch: key.Epoch, Fingerprint: key.Fingerprint, State: key.State, CreatedAt: key.CreatedAt.UTC().Format(time.RFC3339), Opens: key.Opens, Macs: key.Macs}
		if !key.RetiredAt.IsZero() {
			view.RetiredAt = key.RetiredAt.UTC().Format(time.RFC3339)
		}
		status.Keys = append(status.Keys, view)
	}
	writeNoStoreJSON(writer, http.StatusOK, status)
}

// download serves the trust profile for Macs that another management server
// manages. This server sends it to its own Macs.
func (routes policySigningKeyRoutes) download(writer http.ResponseWriter, request *http.Request) {
	if !(mdmLayerRoutes{}).readRequest(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	profile, err := routes.profile.TrustProfile(request.Context(), session)
	switch {
	case errors.Is(err, auth.ErrSessionUnavailable):
		writeFailure(writer, FailureSet{Authorization: err})
		return
	case errors.Is(err, agentrollout.ErrUnavailable):
		writeFailure(writer, FailureSet{Resource: err})
		return
	case err != nil:
		writeFailure(writer, FailureSet{Dependency: err})
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", mobileconfigContentType)
	writer.Header().Set("Content-Disposition", `attachment; filename="brewmdm-agent-trust.mobileconfig"`)
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(profile) // #nosec G705 -- a property list this server built, served with nosniff as a profile.
}

// policySigningKeyBody names what the caller saw. A pointer is nil when the
// member is absent.
type policySigningKeyBody struct {
	Epoch          *int64 `json:"epoch"`
	MacsLeftBehind *int64 `json:"macsLeftBehind"`
}

func (routes policySigningKeyRoutes) body(writer http.ResponseWriter, request *http.Request, required, optional []string) (policySigningKeyBody, bool) {
	var body policySigningKeyBody
	if request.Body == nil || request.URL.RawQuery != "" || request.URL.ForceQuery || !routes.browser.validSchemaRequest(request) ||
		headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || browserauth.BrowserAuthOuterIngressBytes >= uint64(math.MaxInt64) {
		return body, false
	}
	raw, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, int64(browserauth.BrowserAuthOuterIngressBytes)))
	if err != nil || !baselineJSONHasNoNull(raw) || !strictBaselineObject(raw, required, optional) || json.Unmarshal(raw, &body) != nil {
		return policySigningKeyBody{}, false
	}
	return body, (body.Epoch == nil || *body.Epoch > 0) && (body.MacsLeftBehind == nil || *body.MacsLeftBehind >= 0)
}

func (routes policySigningKeyRoutes) change(writer http.ResponseWriter, request *http.Request) {
	body, ok := routes.body(writer, request, []string{"epoch"}, []string{"macsLeftBehind"})
	if !ok {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	if err := routes.service.ChangeSigningKey(request.Context(), session, *body.Epoch, body.MacsLeftBehind); err != nil {
		writePolicySigningKeyFailure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]any{"status": "changed", "epoch": *body.Epoch + 1})
}

func (routes policySigningKeyRoutes) retire(writer http.ResponseWriter, request *http.Request) {
	_, ok := routes.body(writer, request, nil, nil)
	raw := chi.URLParam(request, "epoch")
	epoch, err := strconv.ParseInt(raw, 10, 64)
	if !ok || err != nil || epoch <= 0 || strconv.FormatInt(epoch, 10) != raw {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	if err := routes.service.RetireSigningKey(request.Context(), session, epoch); err != nil {
		writePolicySigningKeyFailure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]any{"status": "retired", "epoch": epoch})
}

func writePolicySigningKeyFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, policy.ErrActivationForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, policy.ErrPolicyNotFound):
		writeFailure(writer, FailureSet{Resource: err})
	case errors.Is(err, policy.ErrSigningKeyInUse):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{
			"error": "signing-key-in-use",
			"cause": "The agent or the script runner of an enrolled device still holds this key and accepts no other. Stopping the key would end new policy or scripts there. Move each device to a new key, or revoke it, first.",
		})
	case errors.Is(err, policy.ErrSigningKeyConflict):
		writeFailure(writer, FailureSet{State: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}

// addPolicySigningKeyOpenAPI documents the routes. Every value is public.
func addPolicySigningKeyOpenAPI(document map[string]any, oidcOnly bool) {
	paths, ok := document["paths"].(map[string]any)
	if !ok {
		return
	}
	securitySchemes, schemas := openAPIComponents(document)
	securitySchemes["BrowserSessionCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-session"}
	securitySchemes["BrowserCSRFCookie"] = map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-brewmdm-csrf"}
	security := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	timestamp := map[string]any{"type": "string", "format": "date-time"}
	epoch := map[string]any{"type": "integer", "minimum": 1}
	macs := func(description string) map[string]any {
		return map[string]any{"type": "integer", "minimum": 0, "description": description}
	}
	schemas["PolicySigningKeysV1"] = closedOpenAPIObject([]string{"format", "keys", "macsAbleToMove"}, map[string]any{
		"format": map[string]any{"const": policySigningKeyFormat},
		"keys": map[string]any{"type": "array", "description": "Every key, newest first", "items": closedOpenAPIObject([]string{"epoch", "fingerprint", "state", "createdAt", "opens", "macs"}, map[string]any{
			"epoch":       epoch,
			"fingerprint": map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "SHA-256 of the public key"},
			"state":       map[string]any{"type": "string", "enum": []string{"active", "retiring", "retired"}, "description": "active signs for new enrolments and the Macs that hold it. retiring signs only for the Macs that still hold it. retired signs nothing, and its private key is erased"},
			"createdAt":   timestamp, "retiredAt": timestamp,
			"opens": map[string]any{"type": "boolean", "description": "Whether the server can sign with the key. false for a retired key, and for any other when BREWMDM_POLICY_WRAPPING_KEY does not open it"},
			"macs":  macs("Enrolled devices that hold this key, in the agent or in its script runner"),
		})},
		"macsAbleToMove": macs("Enrolled Macs whose agent can follow a change of key"),
	})
	csrf := map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must exactly match the paired CSRF cookie"}
	fetch := []map[string]any{
		{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
		{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
	}
	origin := map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string"}, "description": "Must be the console origin"}
	responses := func(description string, schema map[string]any, extra map[string]any) map[string]any {
		result := map[string]any{
			"200": map[string]any{"description": description, "content": map[string]any{"application/json": map[string]any{"schema": schema}}},
			"400": endpointLogErrorResponse("Invalid request"), "401": endpointLogErrorResponse("Unauthorized"),
			"403": endpointLogErrorResponse("Forbidden"), "503": endpointLogErrorResponse("Unavailable"),
		}
		for code, response := range extra {
			result[code] = response
		}
		return result
	}
	write := func(description string, parameters []map[string]any, body, response map[string]any, extra map[string]any) map[string]any {
		proof := "Needs an Owner or Admin with a recent passkey confirmation."
		if oidcOnly {
			proof = "Needs an Owner or Admin who has recently confirmed with the identity provider."
		}
		return map[string]any{"post": map[string]any{
			"description": description + " " + proof + " An issuer's full-access agent credential needs no confirmation. Idempotency-Key is rejected: a repeat is refused with 409.",
			"security":    security, "parameters": append(append(parameters, csrf, origin), fetch...),
			"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": body}}},
			"responses":   responses("Done", response, extra),
		}}
	}
	conflict := endpointLogErrorResponse("The keys or the number of Macs are not what the request names, or the key cannot be opened. Read them again")
	deviceID := map[string]any{"type": "string", "format": "uuid"}
	schemas["PolicySigningKeyDevicesV1"] = closedOpenAPIObject([]string{"epoch", "items", "nextCursor"}, map[string]any{
		"epoch":      epoch,
		"items":      map[string]any{"type": "array", "maxItems": policy.SigningKeyDevicePageSize, "items": closedOpenAPIObject([]string{"id", "name", "platform", "heldBy"}, map[string]any{"id": deviceID, "name": map[string]any{"type": "string"}, "platform": map[string]any{"type": "string"}, "heldBy": map[string]any{"type": "string", "enum": []string{"agent", "script-runner", "both"}}})},
		"nextCursor": map[string]any{"type": []string{"string", "null"}, "format": "uuid"},
	})
	paths[policySigningKeyPath] = map[string]any{"get": map[string]any{
		"description": "Read the keys that sign policy and how many devices depend on each. Whoever may retire a key can pass devicesForEpoch to list the active devices holding a retiring key instead. Each page contains up to 50 devices in device ID order. Pass nextCursor as cursor with the same epoch until nextCursor is null. No private key is ever returned.",
		"security":    security, "parameters": append([]map[string]any{csrf, {"name": "devicesForEpoch", "in": "query", "schema": epoch}, {"name": "cursor", "in": "query", "schema": deviceID, "description": "Only with devicesForEpoch"}}, fetch...),
		"responses": responses("The keys or a page of devices", map[string]any{"oneOf": []any{endpointLogRef("PolicySigningKeysV1"), endpointLogRef("PolicySigningKeyDevicesV1")}}, map[string]any{"404": endpointLogErrorResponse("No retiring key at that epoch")}),
	}}
	profile := responses("Unsigned Apple configuration profile", nil, map[string]any{"404": endpointLogErrorResponse("No key yet")})
	profile["200"] = map[string]any{"description": "Unsigned Apple configuration profile", "content": map[string]any{mobileconfigContentType: map[string]any{"schema": map[string]any{"type": "string", "format": "binary"}}}}
	paths[policySigningKeyPath+"/profile"] = map[string]any{"get": map[string]any{
		"description": "Download the profile that tells the agent which server and policy signing key to accept, for Macs that another management server manages. This server sends it to the Macs it manages. Replace it there after each change of key.",
		"security":    security, "parameters": append([]map[string]any{csrf}, fetch...),
		"responses": profile,
	}}
	paths[policySigningKeyPath+"/change"] = write(
		"Create a new policy signing key and make it active. The old key keeps signing for the Macs that hold it.", nil,
		closedOpenAPIObject([]string{"epoch"}, map[string]any{
			"epoch":          map[string]any{"type": "integer", "minimum": 1, "description": "The epoch of the active key the caller saw"},
			"macsLeftBehind": macs("Only when the active key does not open, so it cannot sign for the new one: the exact number of Macs on every key that is not retired and does not open. They keep their last policy and get no installs, removals, scripts or remote operations until the agent is uninstalled and the Mac enrolled again"),
		}),
		closedOpenAPIObject([]string{"status", "epoch"}, map[string]any{"status": map[string]any{"const": "changed"}, "epoch": epoch}),
		map[string]any{"409": conflict})
	paths[policySigningKeyPath+"/{epoch}/retire"] = write(
		"Stop using an old key and erase its private key. Refused while an enrolled device still holds the key, in its agent or in its script runner, because that part accepts no other. The key need not open. A device that holds it in both counts once, and a revoked device does not count. An agent takes the new key only when it is uninstalled and the Mac is enrolled again; then revoke the old record. A script runner takes it from the current trust profile or pin file, or after `brewmdm-script-runner reset-trust` is run as root on the Mac.",
		[]map[string]any{{"name": "epoch", "in": "path", "required": true, "schema": epoch}},
		closedOpenAPIObject([]string{}, map[string]any{}),
		closedOpenAPIObject([]string{"status", "epoch"}, map[string]any{"status": map[string]any{"const": "retired"}, "epoch": epoch}),
		map[string]any{"404": endpointLogErrorResponse("No such key"), "409": endpointLogErrorResponse("signing-key-in-use: an enrolled device still holds the key. Otherwise the key is active or already stopped")})
}
