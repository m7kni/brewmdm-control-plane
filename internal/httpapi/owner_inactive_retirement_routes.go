package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
)

// MDMInactiveRetirementService is reviewed retirement of inactive enrolments.
// The implementation re-authorises fresh native Owner authority in each
// transaction; the browser never supplies a trusted role. There is no
// unattended path: Apply retires only the enrolments the Owner confirms, each
// through the existing retirement service.
type MDMInactiveRetirementService interface {
	Settings(ctx context.Context, owner, session uuid.UUID) (enrolmentlife.InactiveSettings, error)
	SetSettings(context.Context, enrolmentlife.InactiveSettingsUpdate) (enrolmentlife.InactiveSettings, error)
	Candidates(ctx context.Context, owner, session uuid.UUID) (enrolmentlife.InactiveCandidateList, error)
	Apply(context.Context, enrolmentlife.InactiveApplyRequest) (enrolmentlife.InactiveApplyResult, error)
}

type MDMInactiveRetirementRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        MDMInactiveRetirementService
	ExpectedOrigin string
	// Limits supplies the day bounds echoed to the console; zero loads the
	// embedded Owner API limits.
	Limits adminapi.Limits
}

const (
	mdmInactiveRetirementSettingsPath    = "/api/v1/mdm/inactive-retirement/settings"
	mdmInactiveRetirementCandidatesPath  = "/api/v1/mdm/inactive-retirement/candidates"
	mdmInactiveRetirementRetirementsPath = "/api/v1/mdm/inactive-retirement/retirements"
)

// MountMDMInactiveRetirementRoutes registers the owner-console routes. The
// application runtime owns composition.
func MountMDMInactiveRetirementRoutes(router chi.Router, config MDMInactiveRetirementRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("inactive retirement routes require browser sessions, retirement authority, and HTTPS origin")
	}
	if config.Limits.InactiveEnrolmentRetirementMaximumDays == 0 {
		limits, err := adminapi.LimitsV1()
		if err != nil {
			return err
		}
		config.Limits = limits
	}
	routes := mdmInactiveRetirementRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, mdmInactiveRetirementSettingsPath, agentOperation{authz.IdentityManage, routes.getSettings})
	router.Method(http.MethodPut, mdmInactiveRetirementSettingsPath, agentOperation{authz.IdentityManage, routes.putSettings})
	router.Method(http.MethodGet, mdmInactiveRetirementCandidatesPath, agentOperation{authz.IdentityManage, routes.candidates})
	router.Method(http.MethodPost, mdmInactiveRetirementRetirementsPath, agentOperation{authz.IdentityManage, routes.apply})
	return nil
}

type mdmInactiveRetirementRoutes struct {
	config  MDMInactiveRetirementRoutesConfig
	browser ownerEnrollmentRoutes
}

var mdmInactiveSettingsSchema = strictObject{
	fields:   map[string]strictRule{"thresholdDays": {kind: strictNumber}, "excludedGroupIds": {kind: strictStringArray}, "expectedRevision": {kind: strictNumber}},
	required: required("thresholdDays", "excludedGroupIds", "expectedRevision"),
}
var mdmInactiveApplySchema = strictObject{fields: map[string]strictRule{"enrolmentIds": {kind: strictStringArray}}, required: required("enrolmentIds")}

// validGET is the owner GET contract: same-origin Fetch Metadata, no body,
// query, Content-Type, Content-Encoding or Idempotency-Key. The CSRF header and
// cookie are checked by authorizeRequest, GET included.
func (r mdmInactiveRetirementRoutes) validGET(request *http.Request) bool {
	if request == nil || request.URL.RawQuery != "" || request.URL.ForceQuery || !emptyBody(request) ||
		!ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") ||
		headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") ||
		headerPresent(request, "Authorization") {
		return false
	}
	origins := request.Header.Values("Origin")
	return len(origins) <= 1 && (len(origins) == 0 || origins[0] == r.config.ExpectedOrigin)
}

// validMutation checks the common mutation headers. The settings update is
// replace-with-revision and so rejects an Idempotency-Key; the confirmation
// requires one.
func (r mdmInactiveRetirementRoutes) validMutation(request *http.Request, wantKey bool) (string, bool) {
	if request == nil || request.URL.RawQuery != "" || request.URL.ForceQuery || headerPresent(request, "Content-Encoding") || headerPresent(request, "Authorization") ||
		!r.browser.validSchemaRequest(request) {
		return "", false
	}
	if !wantKey {
		return "", !headerPresent(request, "Idempotency-Key")
	}
	key, ok := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	return key, ok && len(key) >= 16 && len(key) <= 128
}

func (r mdmInactiveRetirementRoutes) failure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, enrolmentlife.ErrInvalid):
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
	case errors.Is(err, enrolmentlife.ErrForbidden):
		writeFailure(w, FailureSet{Authorization: err})
	case errors.Is(err, enrolmentlife.ErrConflict):
		writeFailure(w, FailureSet{State: err})
	default:
		writeFailure(w, FailureSet{Dependency: errInvalidRequest})
	}
}

type mdmInactiveSettingsBody struct {
	SchemaVersion int                            `json:"schemaVersion"`
	Settings      enrolmentlife.InactiveSettings `json:"settings"`
	MinimumDays   uint64                         `json:"minimumDays"`
	MaximumDays   uint64                         `json:"maximumDays"`
}

func (r mdmInactiveRetirementRoutes) settingsBody(settings enrolmentlife.InactiveSettings) mdmInactiveSettingsBody {
	if settings.ExcludedGroupIDs == nil {
		settings.ExcludedGroupIDs = []uuid.UUID{}
	}
	return mdmInactiveSettingsBody{SchemaVersion: 1, Settings: settings, MinimumDays: r.config.Limits.InactiveEnrolmentRetirementMinimumDays, MaximumDays: r.config.Limits.InactiveEnrolmentRetirementMaximumDays}
}

func (r mdmInactiveRetirementRoutes) getSettings(w http.ResponseWriter, request *http.Request) {
	if !r.validGET(request) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	settings, err := r.config.Service.Settings(request.Context(), uuid.MustParse(session.UserID), inactiveReadSessionID(session))
	if err != nil {
		r.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, r.settingsBody(settings))
}

func (r mdmInactiveRetirementRoutes) putSettings(w http.ResponseWriter, request *http.Request) {
	if _, ok := r.validMutation(request, false); !ok {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := r.browser.strictBody(w, request, mdmInactiveSettingsSchema)
	if !ok {
		return
	}
	var days int
	var revision int64
	groupText, groupsOK := decodeJSONStringArray(fields["excludedGroupIds"])
	if json.Unmarshal(fields["thresholdDays"], &days) != nil || json.Unmarshal(fields["expectedRevision"], &revision) != nil || !groupsOK || days < 0 || revision < 0 {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	groups := make([]uuid.UUID, 0, len(groupText))
	for _, text := range groupText {
		if !canonicalid.Valid(text) {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
		groups = append(groups, uuid.MustParse(text))
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	settings, err := r.config.Service.SetSettings(request.Context(), enrolmentlife.InactiveSettingsUpdate{
		OwnerUserID: uuid.MustParse(session.UserID), SessionID: inactiveReadSessionID(session), ThresholdDays: days, ExcludedGroupIDs: groups, ExpectedRevision: revision,
	})
	if err != nil {
		r.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, r.settingsBody(settings))
}

func (r mdmInactiveRetirementRoutes) candidates(w http.ResponseWriter, request *http.Request) {
	if !r.validGET(request) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	list, err := r.config.Service.Candidates(request.Context(), uuid.MustParse(session.UserID), inactiveReadSessionID(session))
	if err != nil {
		r.failure(w, err)
		return
	}
	if list.Candidates == nil {
		list.Candidates = []enrolmentlife.InactiveCandidate{}
	}
	writeNoStoreJSON(w, http.StatusOK, struct {
		SchemaVersion int `json:"schemaVersion"`
		enrolmentlife.InactiveCandidateList
	}{1, list})
}

func (r mdmInactiveRetirementRoutes) apply(w http.ResponseWriter, request *http.Request) {
	key, ok := r.validMutation(request, true)
	if !ok {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := r.browser.strictBody(w, request, mdmInactiveApplySchema)
	if !ok {
		return
	}
	texts, textOK := decodeJSONStringArray(fields["enrolmentIds"])
	if !textOK || len(texts) == 0 {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	ids := make([]uuid.UUID, 0, len(texts))
	for _, text := range texts {
		if !canonicalid.Valid(text) {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
		ids = append(ids, uuid.MustParse(text))
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	result, err := r.config.Service.Apply(request.Context(), enrolmentlife.InactiveApplyRequest{
		OwnerUserID: uuid.MustParse(session.UserID), SessionID: inactiveReadSessionID(session), Key: key, EnrolmentIDs: ids,
	})
	if err != nil {
		r.failure(w, err)
		return
	}
	if result.Outcomes == nil {
		result.Outcomes = []enrolmentlife.InactiveApplyOutcome{}
	}
	writeNoStoreJSON(w, http.StatusOK, struct {
		SchemaVersion int `json:"schemaVersion"`
		enrolmentlife.InactiveApplyResult
	}{1, result})
}

func inactiveReadSessionID(actor auth.Session) uuid.UUID {
	if actor.AgentGrant != nil {
		return uuid.Nil
	}
	return uuid.MustParse(actor.ID)
}
