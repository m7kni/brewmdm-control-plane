package httpapi

import (
	"net/http"
	"net/url"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cohort"
)

const configurationRolloutsPath = "/api/v1/mdm/configuration-rollouts"
const configurationRolloutPath = configurationRolloutsPath + "/{rolloutId}"

func (r mdmCohortRoutes) rolloutList(w http.ResponseWriter, request *http.Request) {
	query, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil || len(query) > 1 || (len(query) == 1 && len(query["status"]) != 1) ||
		!validLayerReadTransport(request) {
		layerBadRequest(w)
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	value, err := r.config.Service.ListRollouts(request.Context(), session, query.Get("status"))
	r.respond(w, value, err)
}

func (r mdmCohortRoutes) rolloutDetail(w http.ResponseWriter, request *http.Request) {
	if !r.read(w, request, false) {
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	value, err := r.config.Service.Rollout(request.Context(), session, chi.URLParam(request, "rolloutId"))
	r.respond(w, value, err)
}

func (r mdmCohortRoutes) rolloutStart(w http.ResponseWriter, request *http.Request) {
	var input cohort.RolloutStart
	if !r.body(w, request, &input) {
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	value, err := r.config.Service.StartRollout(request.Context(), session, input)
	r.respond(w, value, err)
}

func (r mdmCohortRoutes) rolloutApprove(w http.ResponseWriter, request *http.Request) {
	var input struct{}
	if !r.body(w, request, &input) {
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	value, err := r.config.Service.ApproveRollout(request.Context(), session, chi.URLParam(request, "rolloutId"))
	r.respond(w, value, err)
}
