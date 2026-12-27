package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

type brewfileLegacyPublicationService interface {
	ReviewLegacyPublication(context.Context, auth.Session, string) (brewfile.LegacyPublicationReview, error)
	AdoptLegacyPublication(context.Context, auth.Session, brewfile.AdoptLegacyPublicationInput) (brewfile.LegacyPublicationAdoption, error)
}

func mountBrewfileLegacyPublicationRoutes(router chi.Router, x brewfileRoutes) {
	if _, ok := x.service.(brewfileLegacyPublicationService); !ok {
		return
	}
	router.Method(http.MethodGet, "/api/v1/brewfiles/{brewfileId}/publication-adoption", agentOperation{authz.BrewfilesManage, x.reviewLegacyPublication})
	router.Method(http.MethodPost, "/api/v1/brewfiles/{brewfileId}/publication-adoption", agentOperation{authz.BrewfilesManage, x.adoptLegacyPublication})
}
func (x brewfileRoutes) reviewLegacyPublication(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "brewfileId")
	if !x.validRead(r) || !canonicalid.Valid(id) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	review, err := x.service.(brewfileLegacyPublicationService).ReviewLegacyPublication(r.Context(), session, id)
	if err != nil {
		legacyPublicationFailure(x, w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, review)
}

var brewfileLegacyAdoptionSchema = strictObject{fields: map[string]strictRule{
	"expectedConfigurationRevision": {kind: strictNumber}, "observedLegacyPolicyRevision": {kind: strictNumber}, "sourceDigest": {kind: strictString}, "reviewed": {kind: strictBoolean},
}, required: required("expectedConfigurationRevision", "observedLegacyPolicyRevision", "sourceDigest", "reviewed")}

func (x brewfileRoutes) adoptLegacyPublication(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "brewfileId")
	if !x.browser.validSchemaRequest(r) || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") || r.Body == nil || !canonicalid.Valid(id) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, int64(browserauth.BrowserAuthOuterIngressBytes)+1))
	if err != nil || uint64(len(raw)) > browserauth.BrowserAuthOuterIngressBytes {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	if _, err = decodeStrictObject(raw, brewfileLegacyAdoptionSchema); err != nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	var body struct {
		ExpectedConfigurationRevision uint64 `json:"expectedConfigurationRevision"`
		ObservedLegacyPolicyRevision  uint64 `json:"observedLegacyPolicyRevision"`
		SourceDigest                  string `json:"sourceDigest"`
		Reviewed                      bool   `json:"reviewed"`
	}
	if json.Unmarshal(raw, &body) != nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	receipt, err := x.service.(brewfileLegacyPublicationService).AdoptLegacyPublication(r.Context(), session, brewfile.AdoptLegacyPublicationInput{ID: id, ExpectedConfigurationRevision: body.ExpectedConfigurationRevision, ObservedLegacyPolicyRevision: body.ObservedLegacyPolicyRevision, SourceDigest: body.SourceDigest, Reviewed: body.Reviewed})
	if err != nil {
		legacyPublicationFailure(x, w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusCreated, receipt)
}
func legacyPublicationFailure(x brewfileRoutes, w http.ResponseWriter, err error) {
	if errors.Is(err, brewfile.ErrLegacyReviewConflict) || errors.Is(err, brewfile.ErrUnqualifiedContribution) {
		writeNoStoreJSON(w, http.StatusConflict, map[string]any{"error": "resource-conflict", "cause": "Refresh the exact legacy source review. Cutover requires an unadopted legacy publication with a positively witnessed fleet selector; unknown historical selectors remain refused.", "retryable": false})
		return
	}
	x.failure(w, err)
}
