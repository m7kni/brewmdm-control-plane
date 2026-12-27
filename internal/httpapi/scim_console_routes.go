package httpapi

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/scim"
)

const scimBasePath = "/scim/v2"

func (routes scimRoutes) consoleStatus(writer http.ResponseWriter, request *http.Request) {
	// Browsers omit Origin on same-origin GET. Use the same Fetch Metadata
	// and paired credentials as the other console reads.
	if request.URL.RawQuery != "" || request.URL.ForceQuery || !emptyBody(request) ||
		headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") ||
		!ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if _, err := routes.config.Sessions.AuthorizeReportRequest(request, authz.IdentityManage); err != nil {
		writeSessionFailure(writer, err)
		return
	}
	status, err := routes.config.Service.ReadConsoleStatus(request.Context())
	if err != nil {
		writeFailure(writer, FailureSet{Dependency: err})
		return
	}
	requests, lastUnverified := routes.history.forConnection(status.ConnectionID)
	var last *time.Time
	if len(requests) > 0 {
		last = &requests[0].At
	}
	writeNoStoreJSON(writer, http.StatusOK, struct {
		scim.ConsoleStatus
		BaseURL              string               `json:"baseUrl"`
		ConnectionConfigured bool                 `json:"connectionConfigured"`
		ObservedAt           time.Time            `json:"observedAt"`
		LastRequestAt        *time.Time           `json:"lastRequestAt"`
		LastUnverifiedAt     *time.Time           `json:"lastUnverifiedAt"`
		Requests             []scimRequestOutcome `json:"requests"`
	}{status, routes.config.ExpectedOrigin + scimBasePath, status.ConnectionID != uuid.Nil, time.Now().UTC(), last, lastUnverified, requests})
}

// mappingChoice translates validated, canonical group IDs without losing an empty limit.
func mappingChoice(body access.RoleChoice) (scim.GroupMappingChoice, bool) {
	if !validRoleChoice(body) || authz.IsStructuralOwner(body.Role) {
		return scim.GroupMappingChoice{}, false
	}
	choice := scim.GroupMappingChoice{Role: scim.ProvisionedRole(body.Role)}
	if body.CustomRoleID != "" {
		choice.CustomRoleID = uuid.MustParse(body.CustomRoleID)
	}
	choice.Scope.Limited = body.Scope.Kind == "groups"
	if choice.Scope.Limited {
		if slices.Contains(authz.AdministrativePresets(), body.Role) {
			return scim.GroupMappingChoice{}, false
		}
		choice.Scope.GroupIDs = make([]uuid.UUID, 0, len(body.Scope.DeviceGroupIDs))
	}
	for _, id := range body.Scope.DeviceGroupIDs {
		choice.Scope.GroupIDs = append(choice.Scope.GroupIDs, uuid.MustParse(id))
	}
	return choice, true
}

func (routes scimRoutes) previewMapping(writer http.ResponseWriter, request *http.Request) {
	if _, ok := routes.mappingActor(writer, request); !ok {
		return
	}
	var body struct {
		ExternalGroupID string `json:"externalGroupId"`
		access.RoleChoice
	}
	if !decodeAccessRequest(request, &body, 4096) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	choice, ok := mappingChoice(body.RoleChoice)
	if !ok || body.ExternalGroupID == "" {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	preview, err := routes.config.Service.PreviewGroupMapping(request.Context(), body.ExternalGroupID, choice)
	if err != nil {
		writeFailure(writer, scimMappingFailure(err))
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]any{"changes": preview.Changes, "version": preview.Version, "observedAt": time.Now().UTC()})
}

// This bounded, per-server view is an operator aid, not an audit trail. It
// exposes no bodies, headers, arbitrary URLs, IDs or filter values. Failed
// authentication is reported separately, since it cannot be attributed to
// a directory and must not displace verified traffic.
const scimRecentRequests = 25

type scimRequestHistory struct {
	mu               sync.Mutex
	items            []scimRequestObservation
	lastUnverifiedAt time.Time
}

type scimRequestObservationKey struct{}

type scimRequestObservation struct {
	connectionID uuid.UUID
	outcome      scimRequestOutcome
}

type scimRequestOutcome struct {
	At       time.Time `json:"at"`
	Method   string    `json:"method"`
	Resource string    `json:"resource"`
	Status   int       `json:"status"`
}

func (routes scimRoutes) observeRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		observation := scimRequestObservation{}
		response := middleware.NewWrapResponseWriter(writer, request.ProtoMajor)
		next.ServeHTTP(response, request.WithContext(context.WithValue(request.Context(), scimRequestObservationKey{}, &observation)))
		if observation.connectionID == uuid.Nil {
			if response.Status() == http.StatusUnauthorized {
				routes.history.mu.Lock()
				routes.history.lastUnverifiedAt = time.Now().UTC()
				routes.history.mu.Unlock()
			}
			return
		}
		if response.Status() == 0 {
			return
		}
		observation.outcome = scimRequestOutcome{
			Method: request.Method, Resource: strings.TrimPrefix(chi.RouteContext(request.Context()).RoutePattern(), scimBasePath), Status: response.Status(),
		}
		history := routes.history
		history.mu.Lock()
		defer history.mu.Unlock()
		observation.outcome.At = time.Now().UTC()
		if len(history.items) == scimRecentRequests {
			copy(history.items, history.items[1:])
			history.items[len(history.items)-1] = observation
		} else {
			history.items = append(history.items, observation)
		}
	})
}

func (history *scimRequestHistory) forConnection(id uuid.UUID) ([]scimRequestOutcome, *time.Time) {
	history.mu.Lock()
	defer history.mu.Unlock()
	outcomes := []scimRequestOutcome{}
	for i := len(history.items) - 1; i >= 0; i-- {
		if item := history.items[i]; item.connectionID == id {
			outcomes = append(outcomes, item.outcome)
		}
	}
	var lastUnverified *time.Time
	if !history.lastUnverifiedAt.IsZero() {
		observed := history.lastUnverifiedAt
		lastUnverified = &observed
	}
	return outcomes, lastUnverified
}
