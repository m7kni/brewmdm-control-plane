package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

const (
	mcpPath           = "/api/v1/mcp"
	mcpVersion        = "2025-11-25"
	mcpEarlierVersion = "2025-06-18"
	mcpVersionHeader  = "MCP-Protocol-Version"
)

type mcpReadAuthority interface {
	LiveReadScopes(context.Context, string) ([]apitoken.Scope, error)
	AdmitExactRead(context.Context, string, apitoken.Scope) (apitoken.Actor, error)
}

// Legacy-only compositions need neither selected discovery nor admission.
type mcpToolAuthority interface {
	LiveReadAccess(context.Context, string) ([]apitoken.Scope, bool, error)
	AdmitToolRead(context.Context, string, apitoken.Scope, string) (auth.Session, apitoken.Actor, error)
}

var _ mcpToolAuthority = (*apitoken.Service)(nil)

type mcpAccess struct {
	scopes   []apitoken.Scope
	selected bool
}

func (access mcpAccess) allows(tool mcpTool) bool {
	// The legacy rollup shares fleet:read, but is not a selected operation.
	return slices.Contains(access.scopes, tool.scope) && (!access.selected || apitoken.SelectedAction("GET "+tool.pattern) == string(tool.scope))
}

type mcpEndpoint struct {
	authority    mcpReadAuthority
	tools        []mcpTool
	release      string
	requestBytes int64
}

func mountMCPReadRoute(router chi.Router, authority mcpReadAuthority, release string, mounted map[string]readScopedOperation) (bool, error) {
	var tools []mcpTool
	projections := scopedProjectionSchemas()
	for _, tool := range mcpToolDefinitions() {
		op, present := mounted[tool.pattern]
		if !present {
			continue
		}
		projection, _ := scopedProjectionName("GET " + tool.pattern)
		schema, ok := projections[projection].(map[string]any)
		if op.scope != tool.scope || !ok {
			return false, errors.New("MCP tool does not match its masked read contract")
		}
		tool.description.OutputSchema = schema
		tool.operation = op
		tools = append(tools, tool)
	}
	if len(tools) == 0 {
		return false, nil
	}
	limit, err := adminapi.MCPRequestBytesV1()
	if err != nil {
		return false, err
	}
	endpoint := mcpEndpoint{authority: authority, tools: tools, release: release, requestBytes: limit}
	router.Post(mcpPath, endpoint.serve)
	return true, nil
}

func (endpoint mcpEndpoint) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// This is a bearer-only server-to-server route. No browser Origin is valid.
	if headerPresent(r, "Origin") {
		writeFailure(w, FailureSet{Authorization: apitoken.ErrForbidden})
		return
	}
	for _, header := range []string{"X-CSRF-Token", "Sec-Fetch-Site", "Content-Encoding", "Idempotency-Key"} {
		if headerPresent(r, header) {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
	}
	r, ok := withoutProxyCookies(r)
	if !ok {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || len(r.Header.Values("Content-Type")) != 1 || r.URL.ForceQuery || r.URL.RawQuery != "" {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	if versions := r.Header.Values(mcpVersionHeader); len(versions) > 1 || len(versions) == 1 && !supportedMCPVersion(versions[0]) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	presentation, ok := bearerPresentation(r)
	if !ok {
		writeMCPAdmissionFailure(w, apitoken.ErrUnauthorized)
		return
	}
	ctx := withTrustedBearerSource(r.Context(), r.RemoteAddr)
	var access mcpAccess
	if authority, ok := endpoint.authority.(mcpToolAuthority); ok {
		access.scopes, access.selected, err = authority.LiveReadAccess(ctx, presentation)
	} else {
		access.scopes, err = endpoint.authority.LiveReadScopes(ctx, presentation)
	}
	if err != nil {
		writeMCPAdmissionFailure(w, err)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, endpoint.requestBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request-too-large"})
		} else {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
		}
		return
	}
	if !utf8.Valid(raw) || !json.Valid(raw) {
		writeMCPError(w, http.StatusBadRequest, nil, -32700, "Parse error")
		return
	}
	message, ok := mcpClosedObject(raw, mcpMessageField)
	var version, method string
	if !ok || json.Unmarshal(message["jsonrpc"], &version) != nil || version != "2.0" || json.Unmarshal(message["method"], &method) != nil || method == "" {
		writeMCPError(w, http.StatusBadRequest, nil, -32600, "Invalid request")
		return
	}
	id := message["id"]
	if id == nil && method != "notifications/initialized" || id != nil && (!mcpRequestID(id) || strings.HasPrefix(method, "notifications/")) {
		writeMCPError(w, http.StatusBadRequest, nil, -32600, "Invalid request")
		return
	}

	params := message["params"]
	if params == nil {
		params = json.RawMessage(`{}`)
	}
	switch method {
	case "initialize":
		endpoint.initialize(w, id, params)
	case "notifications/initialized", "ping", "tools/list":
		if _, ok := mcpClosedObject(params, mcpMetaField); !ok {
			writeMCPError(w, http.StatusBadRequest, id, -32602, "Invalid params")
			return
		}
		switch method {
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "ping":
			writeMCPResult(w, id, struct{}{})
		default:
			visible := make([]mcpToolDescription, 0, len(endpoint.tools))
			for _, tool := range endpoint.tools {
				if access.allows(tool) {
					visible = append(visible, tool.description)
				}
			}
			writeMCPResult(w, id, map[string]any{"tools": visible})
		}
	case "tools/call":
		endpoint.call(ctx, w, id, params, presentation, access)
	default:
		writeMCPError(w, http.StatusOK, id, -32601, "Method not found")
	}
}

func supportedMCPVersion(version string) bool {
	return version == mcpVersion || version == mcpEarlierVersion
}

func (endpoint mcpEndpoint) initialize(w http.ResponseWriter, id, params json.RawMessage) {
	values, ok := mcpClosedObject(params, func(key string, value json.RawMessage) bool {
		return key == "protocolVersion" || ((key == "capabilities" || key == "clientInfo") && mcpObject(value)) || mcpMetaField(key, value)
	})
	var version string
	if !ok || !mcpObject(values["capabilities"]) || !mcpObject(values["clientInfo"]) || json.Unmarshal(values["protocolVersion"], &version) != nil || version == "" {
		writeMCPError(w, http.StatusOK, id, -32602, "Invalid params")
		return
	}
	if !supportedMCPVersion(version) {
		version = mcpVersion
	}
	writeMCPResult(w, id, map[string]any{
		"protocolVersion": version,
		"capabilities":    map[string]any{"tools": struct{}{}},
		"serverInfo":      map[string]string{"name": "brewmdm", "version": endpoint.release},
	})
}

func (endpoint mcpEndpoint) call(ctx context.Context, w http.ResponseWriter, id, params json.RawMessage, presentation string, access mcpAccess) {
	values, ok := mcpClosedObject(params, func(key string, value json.RawMessage) bool {
		return key == "name" || key == "arguments" || mcpMetaField(key, value)
	})
	var name string
	if !ok || json.Unmarshal(values["name"], &name) != nil || name == "" {
		writeMCPError(w, http.StatusOK, id, -32602, "Invalid tool parameters")
		return
	}
	index := slices.IndexFunc(endpoint.tools, func(tool mcpTool) bool { return tool.description.Name == name })
	if index < 0 {
		writeMCPError(w, http.StatusOK, id, -32602, "Unknown tool")
		return
	}
	tool := endpoint.tools[index]
	if !access.allows(tool) {
		if access.selected {
			writeMCPToolError(w, id, "Read refused")
			return
		}
		writeMCPToolError(w, id, "Required read scope: "+string(tool.scope))
		return
	}
	read, ok := tool.request(ctx, values["arguments"])
	if !ok {
		writeMCPToolError(w, id, "Invalid tool arguments")
		return
	}
	// Discovery may be stale even within this request. Only the exact bearer
	// admission can mint a read grant, and the domain rechecks that grant.
	var session auth.Session
	var actor apitoken.Actor
	var err error
	if authority, ok := endpoint.authority.(mcpToolAuthority); ok {
		session, actor, err = authority.AdmitToolRead(ctx, presentation, tool.scope, "GET "+tool.pattern)
	} else {
		actor, err = endpoint.authority.AdmitExactRead(ctx, presentation, tool.scope)
	}
	if errors.Is(err, apitoken.ErrForbidden) {
		writeMCPToolError(w, id, "Required read scope: "+string(tool.scope))
		return
	}
	if err != nil {
		writeMCPAdmissionFailure(w, err)
		return
	}
	capture := &mcpReadResponse{header: make(http.Header)}
	if access.selected {
		grant := session.SelectedGrant
		if actor.Scope != "" || grant == nil || grant.Action != string(tool.scope) || grant.TokenID == uuid.Nil || grant.UseID == uuid.Nil || !canonicalid.Valid(session.UserID) {
			writeMCPAdmissionFailure(w, apitoken.ErrUnavailable)
			return
		}
		tool.operation.scoped(capture, read, auth.Session{UserID: session.UserID, SelectedGrant: grant})
	} else {
		tool.operation.serveScopedActor(capture, read, actor)
	}
	if capture.status != http.StatusOK || !mcpObject(capture.body.Bytes()) || !json.Valid(capture.body.Bytes()) {
		switch capture.status {
		case http.StatusBadRequest:
			writeMCPToolError(w, id, "Invalid tool arguments")
		case http.StatusUnauthorized, http.StatusForbidden:
			writeMCPToolError(w, id, "Read refused")
		case http.StatusNotFound:
			writeMCPToolError(w, id, "Not found")
		default:
			writeMCPToolError(w, id, "Read unavailable")
		}
		return
	}
	body := bytes.TrimSpace(capture.body.Bytes())
	writeMCPResult(w, id, map[string]any{"structuredContent": json.RawMessage(body), "content": mcpText(string(body))})
}

func writeMCPAdmissionFailure(w http.ResponseWriter, err error) {
	if errors.Is(err, apitoken.ErrUnauthorized) {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	writeAgentAdmissionFailure(w, err)
}

// Only the existing bounded scoped writer is allowed to write to this capture.
// Its headers and failure bodies never leave the MCP adapter.
type mcpReadResponse struct {
	status int
	header http.Header
	body   bytes.Buffer
}

func (r *mcpReadResponse) Header() http.Header { return r.header }
func (r *mcpReadResponse) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
}
func (r *mcpReadResponse) Write(value []byte) (int, error) {
	r.WriteHeader(http.StatusOK)
	return r.body.Write(value)
}

func writeMCPResult(w http.ResponseWriter, id json.RawMessage, result any) {
	writeJSON(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func writeMCPError(w http.ResponseWriter, status int, id json.RawMessage, code int, message string) {
	writeJSON(w, status, map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": message}})
}

func writeMCPToolError(w http.ResponseWriter, id json.RawMessage, message string) {
	writeMCPResult(w, id, map[string]any{"isError": true, "content": mcpText(message)})
}

func mcpText(text string) []map[string]string {
	return []map[string]string{{"type": "text", "text": text}}
}

func mcpRequestID(raw json.RawMessage) bool {
	value := string(raw)
	return len(value) != 0 && (value[0] == '"' || (value[0] == '-' || value[0] >= '0' && value[0] <= '9') && !strings.ContainsAny(value, ".eE"))
}

func mcpMessageField(key string, value json.RawMessage) bool {
	return key == "jsonrpc" || key == "id" || key == "method" || key == "params" && mcpObject(value)
}

func mcpMetaField(key string, value json.RawMessage) bool { return key == "_meta" && mcpObject(value) }

func mcpObject(raw []byte) bool {
	value := bytes.TrimSpace(raw)
	return len(value) != 0 && value[0] == '{'
}

// mcpClosedObject rejects duplicate or unrecognised keys before typed decoding.
// Input is a JSON value validated at the transport boundary.
func mcpClosedObject(raw json.RawMessage, field func(string, json.RawMessage) bool) (map[string]json.RawMessage, bool) {
	if !mcpObject(raw) {
		return nil, false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if _, err := decoder.Token(); err != nil {
		return nil, false
	}
	values := make(map[string]json.RawMessage)
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || values[key] != nil {
			return nil, false
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil || !field(key, value) {
			return nil, false
		}
		values[key] = value
	}
	return values, true
}
