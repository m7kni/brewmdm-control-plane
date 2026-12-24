package httpapi

import (
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// AgentEnrollmentMode describes which setup instructions the claim queue can
// offer for a new Mac. It does not grant authority to start or approve a claim.
type AgentEnrollmentMode string

const (
	agentEnrollmentModeHeader = "BrewMDM-Agent-Enrolment-Mode"

	AgentEnrollmentInteractive                 AgentEnrollmentMode = "interactive"
	AgentEnrollmentPreauthorisationRequired    AgentEnrollmentMode = "pre-authorisation-required"
	AgentEnrollmentPreauthorisationUnavailable AgentEnrollmentMode = "pre-authorisation-unavailable"
)

type EnrollmentClaimQueueRoutesConfig struct {
	Sessions            OwnerEnrollmentSessions
	Reads               EnrollmentClaimQueueReads
	ExpectedOrigin      string
	CursorUTF8Bytes     uint64
	ResponseBytes       uint64
	AgentEnrollmentMode AgentEnrollmentMode
}

func MountEnrollmentClaimQueueRoutes(router chi.Router, config EnrollmentClaimQueueRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Reads == nil || !validHTTPSOrigin(config.ExpectedOrigin) || config.CursorUTF8Bytes == 0 || config.ResponseBytes == 0 || config.CursorUTF8Bytes >= uint64(math.MaxInt64) || config.ResponseBytes >= uint64(math.MaxInt64) {
		return errors.New("complete enrollment claim queue route dependencies are required")
	}
	routes := enrollmentClaimQueueRoutes{config: config}
	router.Method(http.MethodGet, "/api/v1/device-enrollment/claims", agentOperation{authz.DeviceApprove, routes.list})
	return nil
}

type enrollmentClaimQueueRoutes struct {
	config EnrollmentClaimQueueRoutesConfig
}

func (routes enrollmentClaimQueueRoutes) list(w http.ResponseWriter, r *http.Request) {
	if !ownerTransportHeader(r, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(r, "Sec-Fetch-Mode", "cors") || headerPresent(r, "Content-Type") || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	origins := r.Header.Values("Origin")
	if len(origins) > 1 || len(origins) == 1 && origins[0] != routes.config.ExpectedOrigin {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	query, ok := routes.query(r)
	if !ok {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := (ownerEnrollmentRoutes{sessions: routes.config.Sessions, expectedOrigin: routes.config.ExpectedOrigin}).authorizeRequest(w, r)
	if !ok {
		return
	}
	result, err := routes.config.Reads.ListEnrollmentClaimsQuery(r.Context(), session, query)
	if err != nil {
		routes.writeFailure(w, err)
		return
	}
	encoded, err := json.Marshal(result)
	if err != nil || uint64(len(encoded)+1) > routes.config.ResponseBytes {
		writeFailure(w, FailureSet{Dependency: ErrEnrollmentClaimQueueUnavailable})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	if mode := routes.config.AgentEnrollmentMode; mode != "" {
		w.Header().Set(agentEnrollmentModeHeader, string(mode))
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(append(encoded, '\n'))
}

func (routes enrollmentClaimQueueRoutes) query(request *http.Request) (EnrollmentClaimQueueQuery, bool) {
	result := EnrollmentClaimQueueQuery{Filters: map[string]string{}}
	allowed := map[string]bool{"search": true, "sort": true, "direction": true, "cursor": true, "state": true, "placement": true, "confirmationCursor": true, "choiceCursor": true}
	for key, values := range request.URL.Query() {
		if !allowed[key] || len(values) != 1 || values[0] == "" || !utf8.ValidString(values[0]) || strings.ContainsRune(values[0], '\x00') || uint64(len([]byte(values[0]))) > routes.config.CursorUTF8Bytes {
			return EnrollmentClaimQueueQuery{}, false
		}
		value := values[0]
		switch key {
		case "search":
			result.Search = value
		case "sort":
			result.Sort = value
		case "direction":
			result.Direction = value
		case "cursor":
			result.Cursor = value
		case "confirmationCursor":
			result.ConfirmationCursor = value
		case "choiceCursor":
			result.ChoiceCursor = value
		default:
			result.Filters[key] = value
		}
	}
	// A confirmation or choice page stands alone: it takes no claim query.
	if (result.ConfirmationCursor != "" || result.ChoiceCursor != "") && len(request.URL.Query()) != 1 {
		return EnrollmentClaimQueueQuery{}, false
	}
	if (result.Sort == "") != (result.Direction == "") || (result.Sort != "" && result.Direction != "asc" && result.Direction != "desc") {
		return EnrollmentClaimQueueQuery{}, false
	}
	if result.Sort != "" && result.Sort != "proposedDeviceName" && result.Sort != "createdAt" && result.Sort != "expiresAt" {
		return EnrollmentClaimQueueQuery{}, false
	}
	if state := result.Filters["state"]; state != "" && state != "proof-verified" && state != "blocked" {
		return EnrollmentClaimQueueQuery{}, false
	}
	return result, true
}

func (routes enrollmentClaimQueueRoutes) writeFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrEnrollmentClaimQueueInvalid):
		writeFailure(w, FailureSet{Schema: err})
	case errors.Is(err, ErrEnrollmentClaimQueueForbidden):
		writeFailure(w, FailureSet{Authorization: err})
	default:
		writeFailure(w, FailureSet{Dependency: err})
	}
}
