package httpapi

import (
	"context"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/nodes"
)

const systemNodesPath = "/api/v1/system/nodes"

// SystemNodesReader reads the control plane node registry. It owns the
// governance.read check for the session or agent credential it is given.
type SystemNodesReader interface {
	Read(context.Context, auth.Session) (nodes.View, error)
}

// SystemNodesRoutesConfig mounts the registry read behind Settings > System.
type SystemNodesRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Reader         SystemNodesReader
	ExpectedOrigin string
}

// MountSystemNodesRoutes mounts the read only. Nodes register and expire
// themselves, so there is no write route and nothing here needs step-up.
func MountSystemNodesRoutes(router chi.Router, config *SystemNodesRoutesConfig) error {
	if config == nil {
		return nil
	}
	if router == nil || config.Sessions == nil || config.Reader == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("system nodes route dependencies are required")
	}
	routes := systemNodesRoutes{config: *config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, systemNodesPath, agentOperation{authz.GovernanceRead, routes.read})
	return nil
}

type systemNodesRoutes struct {
	config  SystemNodesRoutesConfig
	browser ownerEnrollmentRoutes
}

func (routes systemNodesRoutes) read(writer http.ResponseWriter, request *http.Request) {
	if !validOnboardingRead(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	view, err := routes.config.Reader.Read(request.Context(), session)
	if errors.Is(err, nodes.ErrForbidden) {
		writeFailure(writer, FailureSet{Authorization: err})
		return
	}
	if err != nil {
		writeFailure(writer, FailureSet{Dependency: err})
		return
	}
	if view.Nodes == nil {
		view.Nodes = []nodes.NodeView{}
	}
	if view.Warnings == nil {
		view.Warnings = []string{}
	}
	writeNoStoreJSON(writer, http.StatusOK, view)
}

func addSystemNodesOpenAPI(document map[string]any, config *SystemNodesRoutesConfig) {
	if config == nil {
		return
	}
	_, schemas := openAPIComponents(document)
	dateTime := map[string]any{"type": "string", "format": "date-time"}
	schemas["ControlPlaneNodeV1"] = closedOpenAPIObject(
		[]string{"nodeId", "hostLabel", "releaseVersion", "state", "live", "startedAt", "lastSeenAt", "schemaCurrent", "configurationMatches", "holdsMaintenanceLease"},
		map[string]any{
			"nodeId":                map[string]any{"type": "string", "format": "uuid"},
			"hostLabel":             map[string]any{"type": "string", "minLength": 1, "maxLength": 255, "description": "The host name the process started with, reduced to printable ASCII."},
			"releaseVersion":        map[string]any{"type": "string", "minLength": 1, "maxLength": 128},
			"state":                 map[string]any{"type": "string", "enum": []string{string(nodes.StateStarting), string(nodes.StateServing), string(nodes.StateDraining)}},
			"live":                  map[string]any{"type": "boolean", "description": "The node's last heartbeat is within 30 seconds of the database clock."},
			"startedAt":             dateTime,
			"lastSeenAt":            dateTime,
			"schemaCurrent":         map[string]any{"type": "boolean", "description": "The schema the node was built for is the committed schema."},
			"configurationMatches":  map[string]any{"type": "boolean", "description": "The node's start-up configuration matches the one most live nodes share."},
			"holdsMaintenanceLease": map[string]any{"type": "boolean"},
		},
	)
	schemas["ControlPlaneNodesViewV1"] = closedOpenAPIObject(
		[]string{"committedSchemaDigest", "maintenanceLease", "nodes", "warnings"},
		map[string]any{
			"committedSchemaDigest": map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$"},
			"maintenanceLease": closedOpenAPIObject([]string{"holderNodeId", "expiresAt"}, map[string]any{
				"holderNodeId": map[string]any{"type": []string{"string", "null"}, "format": "uuid"},
				"expiresAt":    map[string]any{"type": []string{"string", "null"}, "format": "date-time"},
			}),
			"nodes":              map[string]any{"type": "array", "maxItems": 256, "items": map[string]any{"$ref": "#/components/schemas/ControlPlaneNodeV1"}},
			"refusedDeviceCount": map[string]any{"type": "integer", "minimum": 1, "description": "Active devices with an unresolved check-in warning. Absent when none are affected."},
			"warnings":           map[string]any{"type": "array", "uniqueItems": true, "items": map[string]any{"type": "string", "enum": nodes.Warnings()}},
		},
	)
	paths := document["paths"].(map[string]any)
	paths[systemNodesPath] = map[string]any{"get": map[string]any{
		"summary":    "Read the control plane nodes that serve this deployment",
		"security":   []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters": browserSessionHeaders(false),
		"responses": map[string]any{
			"200": map[string]any{"description": "The node registry", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/ControlPlaneNodesViewV1"}}}},
			"400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Forbidden"}, "503": map[string]any{"description": "Unavailable"},
		},
	}}
}
