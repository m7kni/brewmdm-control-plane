package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cohort"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
)

type MDMCohortRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        *cohort.Service
	ExpectedOrigin string
}

func MountMDMCohortRoutes(router chi.Router, config MDMCohortRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("complete cohort route dependencies required")
	}
	limits, err := adminapi.CohortLimitsV1()
	if err != nil {
		return err
	}
	routes := mdmCohortRoutes{config: config, limits: limits, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodPost, "/api/v1/mdm/cohorts/previews", agentOperation{authz.OperationsCreate, routes.preview})
	router.Method(http.MethodGet, "/api/v1/mdm/cohorts/previews/{previewId}", agentOperation{authz.OperationsRead, routes.previewPage})
	router.Method(http.MethodPost, "/api/v1/mdm/cohorts/previews/{previewId}/publish", agentOperation{authz.OperationsCreate, routes.publish})
	router.Method(http.MethodGet, "/api/v1/mdm/cohorts/publications/{publicationId}", agentOperation{authz.OperationsRead, routes.publication})
	router.Method(http.MethodGet, "/api/v1/mdm/cohorts/publications/{publicationId}/targets", agentOperation{authz.OperationsRead, routes.publicationPage})
	router.Method(http.MethodPost, "/api/v1/mdm/cohorts/publications/{publicationId}/reconcile", agentOperation{authz.OperationsCreate, routes.reconcile})
	router.Method(http.MethodGet, "/api/v1/mdm/cohorts/sources", agentOperation{authz.OperationsRead, routes.sources})
	router.Method(http.MethodGet, "/api/v1/mdm/cohorts/update-preview", agentOperation{authz.OperationsRead, routes.updatePreview})
	router.Method(http.MethodPut, "/api/v1/mdm/cohorts/profile-roles/{issuanceId}", agentOperation{authz.OperationsCreate, routes.role})
	router.Method(http.MethodGet, configurationRolloutsPath, agentOperation{authz.OperationsRead, routes.rolloutList})
	router.Method(http.MethodGet, configurationRolloutPath, agentOperation{authz.OperationsRead, routes.rolloutDetail})
	router.Post(configurationRolloutsPath, routes.rolloutStart)
	router.Post(configurationRolloutPath+"/approve", routes.rolloutApprove)
	return nil
}

type mdmCohortRoutes struct {
	config  MDMCohortRoutesConfig
	limits  adminapi.CohortLimits
	browser ownerEnrollmentRoutes
}

func (r mdmCohortRoutes) body(w http.ResponseWriter, request *http.Request, target any) bool {
	guard := mdmLayerRoutes{config: MDMLayerRoutesConfig{ExpectedOrigin: r.config.ExpectedOrigin}}
	if _, ok := guard.mutationRequest(request); !ok {
		layerBadRequest(w)
		return false
	}
	// #nosec G115 -- CohortLimitsV1 rejects bounds above signed/native integer maxima before routes are mounted.
	raw, err := io.ReadAll(http.MaxBytesReader(w, request.Body, int64(r.limits.RequestBytes)))
	if err != nil || validateRawJSONEncoding(raw) != nil || uniqueCohortJSON(json.NewDecoder(bytes.NewReader(raw)), 0, r.limits.Rules) != nil {
		layerBadRequest(w)
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil {
		layerBadRequest(w)
		return false
	}
	return true
}

// This token walk rejects duplicate members at every nesting level before the
// typed decoder handles the closed request shape. No second policy grammar.
func uniqueCohortJSON(d *json.Decoder, depth, maximum uint64) error {
	if depth > maximum {
		return cohort.ErrInvalid
	}
	token, err := d.Token()
	if err != nil {
		return err
	}
	if delim, ok := token.(json.Delim); ok {
		switch delim {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				token, err = d.Token()
				key, ok := token.(string)
				if err != nil || !ok || seen[key] {
					return cohort.ErrInvalid
				}
				seen[key] = true
				if err = uniqueCohortJSON(d, depth+1, maximum); err != nil {
					return err
				}
			}
		case '[':
			for d.More() {
				if err = uniqueCohortJSON(d, depth+1, maximum); err != nil {
					return err
				}
			}
		default:
			return cohort.ErrInvalid
		}
		if _, err = d.Token(); err != nil {
			return err
		}
	}
	if depth == 0 {
		if _, err = d.Token(); !errors.Is(err, io.EOF) {
			return cohort.ErrInvalid
		}
	}
	return nil
}
func (r mdmCohortRoutes) read(w http.ResponseWriter, request *http.Request, allowCursor bool) bool {
	readRequest := request.Clone(request.Context())
	readRequest.URL = new(url.URL)
	*readRequest.URL = *request.URL
	if allowCursor {
		query, err := url.ParseQuery(request.URL.RawQuery)
		if err != nil || len(query) > 1 || len(query["cursor"]) > 1 || (len(query) == 1 && !query.Has("cursor")) {
			layerBadRequest(w)
			return false
		}
		readRequest.URL.RawQuery = ""
	}
	if !(mdmLayerRoutes{}).readRequest(readRequest) {
		layerBadRequest(w)
		return false
	}
	return true
}
func (r mdmCohortRoutes) respond(w http.ResponseWriter, value any, err error) {
	if err != nil {
		code := http.StatusServiceUnavailable
		message := "cohort-unavailable"
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			code = http.StatusNotFound
			message = "cohort-not-found"
		case errors.Is(err, cohort.ErrInvalid):
			code = http.StatusBadRequest
			message = "invalid-cohort-request"
		case errors.Is(err, cohort.ErrForbidden):
			code = http.StatusForbidden
			message = "cohort-forbidden"
		case errors.Is(err, cohort.ErrConflict):
			code = http.StatusConflict
			message = "cohort-preview-stale"
		case errors.Is(err, cohort.ErrBlocked):
			code = http.StatusConflict
			message = "cohort-targets-blocked"
		}
		writeNoStoreJSON(w, code, map[string]string{"error": message})
		return
	}
	// Reserve the newline appended by writeNoStoreJSON's json.Encoder so the
	// complete successful wire body fits before any HTTP 200 is written.
	if uint64(len(marshalCohortResponse(value))) >= r.limits.ResponseBytes {
		writeNoStoreJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "cohort-response-bound"})
		return
	}
	writeNoStoreJSON(w, http.StatusOK, value)
}
func marshalCohortResponse(value any) []byte { raw, _ := json.Marshal(value); return raw }

type cohortPreviewInput struct {
	cohort.Request
	Draft *cohort.Draft `json:"draft,omitempty"`
}

func (r mdmCohortRoutes) preview(w http.ResponseWriter, request *http.Request) {
	var input cohortPreviewInput
	if !r.body(w, request, &input) {
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	if input.Draft != nil {
		value, err := r.config.Service.DraftImpact(request.Context(), session, input.Request, *input.Draft)
		r.respond(w, value, err)
		return
	}
	value, err := r.config.Service.Preview(request.Context(), session, input.Request)
	r.respond(w, value, err)
}
func (r mdmCohortRoutes) previewPage(w http.ResponseWriter, request *http.Request) {
	if !r.read(w, request, true) {
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	value, err := r.config.Service.PreviewPage(request.Context(), session, chi.URLParam(request, "previewId"), request.URL.Query().Get("cursor"))
	r.respond(w, value, err)
}
func (r mdmCohortRoutes) publish(w http.ResponseWriter, request *http.Request) {
	var input struct {
		OverrideReason           string                              `json:"overrideReason"`
		DeadlineAcknowledgements []updateenforcement.Acknowledgement `json:"deadlineAcknowledgements"`
	}
	if !r.body(w, request, &input) {
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	value, err := r.config.Service.PublishAcknowledged(request.Context(), session, chi.URLParam(request, "previewId"), input.OverrideReason, input.DeadlineAcknowledgements)
	r.respond(w, value, err)
}
func (r mdmCohortRoutes) publication(w http.ResponseWriter, request *http.Request) {
	if !r.read(w, request, false) {
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	value, err := r.config.Service.Publication(request.Context(), session, chi.URLParam(request, "publicationId"))
	r.respond(w, value, err)
}
func (r mdmCohortRoutes) reconcile(w http.ResponseWriter, request *http.Request) {
	var input struct{}
	if !r.body(w, request, &input) {
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	value, err := r.config.Service.ReconcilePublication(request.Context(), session, chi.URLParam(request, "publicationId"))
	r.respond(w, value, err)
}
func (r mdmCohortRoutes) sources(w http.ResponseWriter, request *http.Request) {
	if !r.read(w, request, false) {
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	value, err := r.config.Service.Choices(request.Context(), session)
	r.respond(w, value, err)
}

// updatePreview is read-only: it neither queues a command nor publishes a
// declaration, and shares the owner read contract of every cohort GET.
func (r mdmCohortRoutes) updatePreview(w http.ResponseWriter, request *http.Request) {
	if !r.read(w, request, false) {
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	value, err := r.config.Service.UpdatePreview(request.Context(), session)
	r.respond(w, value, err)
}
func (r mdmCohortRoutes) role(w http.ResponseWriter, request *http.Request) {
	var input struct {
		Role string `json:"role"`
	}
	if !r.body(w, request, &input) {
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	err := r.config.Service.AnnotateRole(request.Context(), session, chi.URLParam(request, "issuanceId"), input.Role)
	r.respond(w, map[string]string{"status": "annotated"}, err)
}

func (r mdmCohortRoutes) publicationPage(w http.ResponseWriter, request *http.Request) {
	if !r.read(w, request, true) {
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	value, err := r.config.Service.PublicationPage(request.Context(), session, chi.URLParam(request, "publicationId"), request.URL.Query().Get("cursor"))
	r.respond(w, value, err)
}
