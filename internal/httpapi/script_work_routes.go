package httpapi

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/scriptwork"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

const (
	agentPolicyRootPath       = "/agent/v1/policy/root"
	agentScriptWorkPath       = "/agent/v1/scripts/work"
	agentScriptWorkRunsPath   = "/agent/v1/scripts/runs"
	agentScriptWorkStatusPath = "/agent/v1/scripts/status"
)

// AgentPolicyRootService returns the public half of the active policy key.
type AgentPolicyRootService interface {
	PolicyRoot(context.Context) ([]byte, error)
}

// AgentScriptWorkService delivers signed script work and records what a Mac
// reports. It checks the session again under its own locks.
type AgentScriptWorkService interface {
	Work(context.Context, endpoint.SessionTokenDigest, *uint64) (*scriptwork.Document, error)
	Record(context.Context, endpoint.SessionTokenDigest, []byte) (scriptwork.Receipt, error)
	SetStatus(context.Context, endpoint.SessionTokenDigest, []byte) error
}

// AgentScriptWorkRoutesConfig mounts the script runner's device channel. A
// server that leaves it out answers 404 on every route, and its Macs run no
// scripts.
type AgentScriptWorkRoutesConfig struct {
	Authority AgentSessionAuthorizer
	Root      AgentPolicyRootService
	Service   AgentScriptWorkService
}

// MountAgentScriptWorkRoutes mounts all four routes or none.
func MountAgentScriptWorkRoutes(router chi.Router, config *AgentScriptWorkRoutesConfig) error {
	if config == nil {
		return nil
	}
	if router == nil || config.Authority == nil || config.Root == nil || config.Service == nil {
		return errors.New("script work agent route dependencies are required")
	}
	routes := agentScriptWorkRoutes{authority: agentWaveTwoRoutes{authority: config.Authority}, root: config.Root, service: config.Service}
	router.Get(agentPolicyRootPath, routes.policyRoot)
	router.Get(agentScriptWorkPath, routes.work)
	router.Post(agentScriptWorkRunsPath, routes.record)
	router.Put(agentScriptWorkStatusPath, routes.status)
	return nil
}

type agentScriptWorkRoutes struct {
	authority agentWaveTwoRoutes
	root      AgentPolicyRootService
	service   AgentScriptWorkService
}

// policyRoot answers anyone. Every field is a public fact, and the caller's
// only assurance is the TLS connection.
func (routes agentScriptWorkRoutes) policyRoot(writer http.ResponseWriter, request *http.Request) {
	if request.URL.RawQuery != "" || request.URL.ForceQuery || !emptyBody(request) {
		agentSchemaFailure(writer)
		return
	}
	document, err := routes.root.PolicyRoot(request.Context())
	if err != nil {
		writeFailure(writer, FailureSet{Dependency: err})
		return
	}
	writeExactJSON(writer, document)
}

func (routes agentScriptWorkRoutes) work(writer http.ResponseWriter, request *http.Request) {
	if headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || !emptyBody(request) {
		agentSchemaFailure(writer)
		return
	}
	after, ok := scriptWorkAfter(request)
	if !ok {
		agentSchemaFailure(writer)
		return
	}
	digest, ok := routes.device(writer, request)
	if !ok {
		return
	}
	document, err := routes.service.Work(request.Context(), digest, after)
	if err != nil {
		writeScriptWorkFailure(writer, err)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	if document == nil {
		writer.WriteHeader(http.StatusNoContent)
		return
	}
	tag := strconv.Quote(document.Digest)
	writer.Header().Set("ETag", tag)
	if exactSingletonHeader(request, "If-None-Match", tag) {
		writer.WriteHeader(http.StatusNotModified)
		return
	}
	writeExactJSON(writer, document.Envelope)
}

// scriptWorkAfter reads the optional issue time. It takes one plain decimal, so
// each time has one spelling.
func scriptWorkAfter(request *http.Request) (*uint64, bool) {
	if request.URL.RawQuery == "" {
		return nil, !request.URL.ForceQuery
	}
	query := request.URL.Query()
	if len(query) != 1 || len(query["after"]) != 1 {
		return nil, false
	}
	text := query.Get("after")
	after, err := strconv.ParseUint(text, 10, 64)
	if err != nil || strconv.FormatUint(after, 10) != text || request.URL.RawQuery != "after="+text {
		return nil, false
	}
	return &after, true
}

func (routes agentScriptWorkRoutes) record(writer http.ResponseWriter, request *http.Request) {
	digest, raw, ok := routes.document(writer, request, protocol.ScriptWorkV1RunBytes)
	if !ok {
		return
	}
	receipt, err := routes.service.Record(request.Context(), digest, raw)
	if err != nil {
		writeScriptWorkFailure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]string{"runId": receipt.RunID, "status": receipt.Status})
}

func (routes agentScriptWorkRoutes) status(writer http.ResponseWriter, request *http.Request) {
	digest, raw, ok := routes.document(writer, request, protocol.ScriptWorkV1StatusBytes)
	if !ok {
		return
	}
	if err := routes.service.SetStatus(request.Context(), digest, raw); err != nil {
		writeScriptWorkFailure(writer, err)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusNoContent)
}

func (routes agentScriptWorkRoutes) device(writer http.ResponseWriter, request *http.Request) (endpoint.SessionTokenDigest, bool) {
	digest, _, ok := agentBearerDigests(request)
	if !ok {
		agentAuthenticationFailure(writer)
		return nil, false
	}
	token := endpoint.SessionTokenDigest(digest)
	return token, routes.authority.authorize(writer, request, token)
}

// document reads one bounded JSON body after it has authenticated the device.
func (routes agentScriptWorkRoutes) document(writer http.ResponseWriter, request *http.Request, maximum uint64) (endpoint.SessionTokenDigest, []byte, bool) {
	if !exactSingletonHeader(request, "Content-Type", "application/json") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") ||
		request.URL.RawQuery != "" || request.URL.ForceQuery || request.Body == nil {
		agentSchemaFailure(writer)
		return nil, nil, false
	}
	digest, ok := routes.device(writer, request)
	if !ok {
		return nil, nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, int64(maximum)+1)) // #nosec G115 -- a protocol byte limit.
	if err != nil {
		writeFailure(writer, FailureSet{Dependency: err})
		return nil, nil, false
	}
	if uint64(len(raw)) > maximum {
		writeScriptWorkFailure(writer, scriptwork.ErrInvalid)
		return nil, nil, false
	}
	return digest, raw, true
}

// writeScriptWorkFailure keeps the daemon's rule simple: it gives up on 409 and
// 422, and keeps a result on anything else, a full day's storage (429) included.
func writeScriptWorkFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, scriptwork.ErrInvalid):
		writeNoStoreJSON(writer, http.StatusUnprocessableEntity, map[string]any{"error": "script-work-refused"})
	case errors.Is(err, scriptwork.ErrConflict):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": "script-run-conflict"})
	case errors.Is(err, scriptwork.ErrLimited):
		writeFailure(writer, FailureSet{Budget: err})
	case errors.Is(err, scriptwork.ErrUnauthorized):
		agentAuthenticationFailure(writer)
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}
