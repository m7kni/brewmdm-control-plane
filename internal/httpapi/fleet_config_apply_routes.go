package httpapi

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
)

// FleetConfigApplyRoutesConfig carries the concrete apply authority. The apply
// route is bearer-only: no browser session, role or capability reaches it. The
// console applies through its own route.
type FleetConfigApplyRoutesConfig struct {
	Service *fleetconfig.ApplyService
}

func MountFleetConfigApplyRoutes(router chi.Router, config FleetConfigApplyRoutesConfig) error {
	if fleetRouteBoundsErr != nil || router == nil || config.Service == nil {
		return errors.New("fleet configuration apply route requires its apply authority")
	}
	router.Post("/api/v1/fleet-config/apply", fleetConfigApplyHandler(config.Service))
	return nil
}

const consoleApplyPath = "/api/v1/fleet-config/git-apply"

// mountFleetConfigConsoleApply serves the console's apply of a reviewed plan,
// to a person's session or their agent credential.
func mountFleetConfigConsoleApply(router chi.Router, browser FleetConfigRoutesConfig, service *fleetconfig.ApplyService) {
	sessions := ownerEnrollmentRoutes{sessions: browser.Sessions, expectedOrigin: browser.ExpectedOrigin}
	router.Method(http.MethodPost, consoleApplyPath, agentOperation{authz.FleetConfigApply, func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Cache-Control", "no-store")
		keys := request.Header.Values("Idempotency-Key")
		if request.URL.RawQuery != "" || !sessions.validSchemaRequest(request) || nonEmptyFleetEncoding(request) || len(keys) != 1 || !fleetconfig.ValidIdempotencyKey(keys[0]) || request.Body == nil {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		// The caller is authenticated before any request body byte is read.
		session, ok := sessions.authorizeRequest(writer, request)
		if !ok {
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, int64(fleetRouteBounds.TransportBytes))) // #nosec G115 -- limits authorities reject values at or above MaxInt64.
		if err != nil {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		input, err := fleetconfig.DecodeApplyRequest(raw)
		if err != nil {
			writeFleetApplyFailure(writer, err)
			return
		}
		outcome, err := service.ApplyConsole(request.Context(), session, keys[0], input)
		if err != nil {
			writeFleetApplyFailure(writer, err)
			return
		}
		writeFleetApplyOutcome(writer, outcome)
	}})
}

func writeFleetApplyOutcome(writer http.ResponseWriter, outcome fleetconfig.ApplyOutcome) {
	if outcome.Replayed {
		writer.Header().Set("Idempotency-Replayed", "true")
	}
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(outcome.Receipt)
}

func fleetConfigApplyHandler(service *fleetconfig.ApplyService) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Cache-Control", "no-store")
		bearer := headerPresent(request, "Authorization")
		browser := false
		for _, cookie := range request.Cookies() {
			if cookie.Name == "__Host-brewmdm-session" || cookie.Name == "__Host-brewmdm-csrf" {
				browser = true
			}
		}
		if bearer && browser {
			writeNoStoreJSON(writer, 400, map[string]string{"error": "ambiguous-authentication"})
			return
		}
		if browser {
			writeFailure(writer, FailureSet{Authorization: apitoken.ErrForbidden})
			return
		}
		keys := request.Header.Values("Idempotency-Key")
		if request.URL.RawQuery != "" || !exactSingletonHeader(request, "Content-Type", "application/json") || nonEmptyFleetEncoding(request) || len(keys) != 1 || !fleetconfig.ValidIdempotencyKey(keys[0]) || request.Body == nil {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		presentation, ok := bearerPresentation(request)
		if !ok {
			writeFailure(writer, FailureSet{Authentication: apitoken.ErrUnauthorized})
			return
		}
		// The bearer is checked before any request body byte is read. Both
		// admissions name the direct peer so a refused guess is attributed.
		admission := withTrustedBearerSource(request.Context(), request.RemoteAddr)
		if err := service.Preflight(admission, presentation); err != nil {
			writeFleetApplyFailure(writer, err)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, int64(fleetRouteBounds.TransportBytes))) // #nosec G115 -- limits authorities reject values at or above MaxInt64.
		if err != nil {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		input, err := fleetconfig.DecodeApplyRequest(raw)
		if err != nil {
			writeFleetApplyFailure(writer, err)
			return
		}
		outcome, err := service.Apply(admission, presentation, keys[0], input)
		if err != nil {
			writeFleetApplyFailure(writer, err)
			return
		}
		writeFleetApplyOutcome(writer, outcome)
	}
}

func writeFleetApplyFailure(writer http.ResponseWriter, err error) {
	var limited *apitoken.RateLimitedError
	switch {
	case errors.As(err, &limited):
		writer.Header().Set("Retry-After", strconv.Itoa(limited.RetryAfter))
		writeFailure(writer, FailureSet{Budget: err})
		return
	case errors.Is(err, apitoken.ErrBusy):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": "apply-conflict", "retryable": true})
		return
	case errors.Is(err, apitoken.ErrForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
		return
	case errors.Is(err, apitoken.ErrUnauthorized):
		writeFailure(writer, FailureSet{Authentication: err})
		return
	case errors.Is(err, apitoken.ErrUnavailable):
		writeFailure(writer, FailureSet{Dependency: err})
		return
	}
	var failure fleetconfig.Error
	if errors.As(err, &failure) {
		switch failure.Code {
		case "stale-plan", "plan-expired", "idempotency-conflict", "resource-in-use", "resource-conflict", "apply-conflict":
			// The shared writer adds the correlated cause and requestId members.
			writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": failure.Code, "retryable": failure.Code == "apply-conflict"})
			return
		}
	}
	writeFleetConfigFailure(writer, err)
}

// AddFleetConfigApplyOpenAPI publishes the bearer-only apply route. It reuses
// the bundle schemas registered by AddFleetConfigOpenAPI, so it runs after it.
func AddFleetConfigApplyOpenAPI(document map[string]any) error {
	limits, err := adminapi.FleetConfigLimitsV1()
	if err != nil {
		return err
	}
	paths := document["paths"].(map[string]any)
	_, schemas := openAPIComponents(document)
	if _, ok := schemas["FleetConfigRootFile"]; !ok {
		return errors.New("fleet configuration apply OpenAPI requires the bundle schemas")
	}
	ref := func(name string) map[string]any {
		return map[string]any{"$ref": "#/components/schemas/FleetConfig" + name}
	}
	digest := map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$", "minLength": 64, "maxLength": 64}
	sourceRevision := map[string]any{"type": "string", "pattern": fmt.Sprintf("^[0-9a-f]{%d}$", limits.SourceRevisionHexBytes), "minLength": limits.SourceRevisionHexBytes, "maxLength": limits.SourceRevisionHexBytes}
	timestamp := map[string]any{"type": "string", "format": "date-time", "pattern": `^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$`}
	revision := map[string]any{"type": []string{"integer", "null"}, "minimum": 1}
	kind := map[string]any{"type": "string", "enum": []string{"StaticGroup", "DynamicGroup", "Brewfile", "ADEDefinition", "ProfileAssignment", "Setting", "PlatformDefault", "PackageAssignment", "AppStoreAssignment"}}
	key := map[string]any{"type": "string", "minLength": 1, "maxLength": limits.ResourceKeyASCIIBytes, "pattern": "^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$"}
	schemas["FleetConfigApplyRequest"] = closedOpenAPIObject([]string{"root", "files", "planDigest", "bundleDigest", "sourceRevision", "expiresAt"}, map[string]any{
		"root": ref("RootFile"), "files": map[string]any{"type": "array", "minItems": 0, "maxItems": limits.ResourceFiles, "items": ref("File")},
		"planDigest": digest, "bundleDigest": digest, "sourceRevision": sourceRevision, "expiresAt": timestamp,
	})
	mutation := closedOpenAPIObject([]string{"kind", "key", "action", "observedRevision", "resultingRevision", "beforeSha256", "afterSha256", "policyRevision"}, map[string]any{
		"kind": kind, "key": key, "action": map[string]any{"type": "string", "enum": []string{"create", "update", "adopt", "delete"}},
		"observedRevision": revision, "resultingRevision": revision,
		"policyRevision": map[string]any{"type": []string{"integer", "null"}, "minimum": 1, "description": "Complete signed policy revision a created or updated Brewfile published in this apply"},
		"beforeSha256":   map[string]any{"type": []string{"string", "null"}, "pattern": "^[0-9a-f]{64}$"}, "afterSha256": digest,
	})
	schemas["FleetConfigApplyMutation"] = mutation
	schemas["FleetConfigApplyReceipt"] = closedOpenAPIObject([]string{"apiVersion", "receiptId", "instance", "sourceRevision", "bundleDigest", "planDigest", "observedStateDigest", "tokenId", "tokenScope", "appliedAt", "mutations"}, map[string]any{
		"apiVersion": map[string]any{"type": "string", "enum": []string{fleetconfig.APIVersion}}, "receiptId": map[string]any{"type": "string", "format": "uuid"},
		"instance": map[string]any{"type": "string", "format": "uuid"}, "sourceRevision": sourceRevision, "bundleDigest": digest, "planDigest": digest, "observedStateDigest": digest,
		"tokenId": map[string]any{"type": "string", "format": "uuid"}, "tokenScope": map[string]any{"type": "string", "enum": []string{string(apitoken.FleetConfigApply)}},
		"appliedAt": timestamp, "mutations": map[string]any{"type": "array", "minItems": 0, "maxItems": limits.MaximumPlanEntries(), "items": ref("ApplyMutation")},
	})
	applyError := closedOpenAPIObject([]string{"error", "cause", "retryable", "requestId"}, map[string]any{
		"error":     map[string]any{"type": "string", "enum": []string{"stale-plan", "plan-expired", "idempotency-conflict", "resource-in-use", "resource-conflict", "apply-conflict"}},
		"cause":     map[string]any{"type": "string", "maxLength": limits.GeneralStringUTF8Bytes},
		"retryable": map[string]any{"type": "boolean"}, "requestId": map[string]any{"type": "string", "maxLength": limits.GeneralStringUTF8Bytes},
	})
	schemas["FleetConfigApplyConflict"] = applyError
	responses := map[string]any{}
	for _, status := range []string{"400", "401", "403", "404", "422", "429", "503"} {
		response := map[string]any{"description": "Safe correlated fleet configuration refusal; nothing was applied", "content": map[string]any{"application/json": map[string]any{"schema": ref("Error")}}}
		if status == "429" {
			response["headers"] = map[string]any{"Retry-After": map[string]any{"required": true, "schema": map[string]any{"type": "integer", "minimum": 1}}}
		}
		responses[status] = response
	}
	responses["409"] = map[string]any{"description": "Stale or expired plan, changed request under a used Idempotency-Key, retained reference, domain conflict or concurrent write; nothing was applied", "content": map[string]any{"application/json": map[string]any{"schema": ref("ApplyConflict")}}}
	responses["200"] = map[string]any{"description": "Immutable apply receipt; an identical retry returns the same bytes", "headers": map[string]any{
		"Cache-Control":        map[string]any{"schema": map[string]any{"type": "string", "enum": []string{"no-store"}}},
		"Idempotency-Replayed": map[string]any{"description": "Present and true only for an identical replay", "schema": map[string]any{"type": "string", "enum": []string{"true"}}},
	}, "content": map[string]any{"application/json": map[string]any{"schema": ref("ApplyReceipt")}}}
	paths["/api/v1/fleet-config/apply"] = map[string]any{"post": map[string]any{
		"security":                       []map[string]any{{"APITokenBearer": []string{}}},
		"x-brewmdm-required-token-scope": string(apitoken.FleetConfigApply),
		"description":                    fmt.Sprintf("Exact fleet-config:apply bearer only; browser credentials are refused. Applies exactly the recomputed plan named by planDigest in one serializable transaction, or nothing; created or updated Brewfiles publish complete signed policy revisions in that same transaction. Absence never deletes; only an explicit absent resource with no retained reference does. Content-Type must be exactly application/json; non-empty Content-Encoding is refused; request transport at most %d bytes.", limits.TransportBytes),
		"parameters": []map[string]any{
			{"name": "Idempotency-Key", "in": "header", "required": true, "description": "Printable ASCII without spaces; a retry with identical request digests returns the original receipt", "schema": map[string]any{"type": "string", "minLength": limits.IdempotencyKeyMinimumBytes, "maxLength": limits.IdempotencyKeyMaximumBytes}},
			{"name": "Authorization", "in": "header", "required": true, "description": "Exact case-sensitive Bearer syntax, a single header, no whitespace in the presentation", "schema": map[string]any{"type": "string", "maxLength": limits.GeneralStringUTF8Bytes}},
		},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": ref("ApplyRequest")}}}, "responses": responses,
	}}
	receipt := schemas["FleetConfigApplyReceipt"].(map[string]any)
	properties := maps.Clone(receipt["properties"].(map[string]any))
	properties["tokenScope"] = map[string]any{"type": "string", "enum": []string{string(apitoken.AgentOperations)}}
	properties["userId"] = map[string]any{"type": "string", "format": "uuid"}
	properties["sessionId"] = map[string]any{"type": "string", "format": "uuid"}
	console := closedOpenAPIObject([]string{"apiVersion", "receiptId", "instance", "sourceRevision", "bundleDigest", "planDigest", "observedStateDigest", "appliedAt", "mutations"}, properties)
	console["description"] = "Names one actor: userId and sessionId for a person, or tokenId and tokenScope for an agent credential."
	schemas["FleetConfigConsoleApplyReceipt"] = console
	consoleResponses := maps.Clone(responses)
	consoleResponses["403"] = map[string]any{"description": "Missing fleet-config:apply, or step-up-required when the session needs a recent sign-in; nothing was applied", "content": map[string]any{"application/json": map[string]any{"schema": ref("Error")}}}
	success := maps.Clone(responses["200"].(map[string]any))
	success["content"] = map[string]any{"application/json": map[string]any{"schema": ref("ConsoleApplyReceipt")}}
	consoleResponses["200"] = success
	text := map[string]any{"type": "string"}
	paths[consoleApplyPath] = map[string]any{"post": map[string]any{
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"description": "Applies the reviewed plan named by planDigest for an Owner or Admin, in one serializable transaction, or nothing. A browser needs recent session confirmation. Only the plan of the latest comparison with the saved repository is accepted: after a newer one, or a change of repository, branch or environment, it is stale-plan. A bundle that holds a Brewfile is refused: publish it with an apply token.",
		"parameters": []map[string]any{
			{"name": "Idempotency-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string", "minLength": limits.IdempotencyKeyMinimumBytes, "maxLength": limits.IdempotencyKeyMaximumBytes}},
			{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": text},
			{"name": "Origin", "in": "header", "required": true, "schema": text},
		},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": ref("ApplyRequest")}}}, "responses": consoleResponses,
	}}
	return nil
}
