package httpapi

import (
	"encoding/json"
	"errors"
	"math"
	"net/http"

	"github.com/go-chi/chi/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/builderread"
)

// The revision diff with values (BMC-0400). It is NOT a fleet.read read: it
// returns configured payload values, so it needs a fresh native Owner session
// re-resolved and locked in the transaction that reads the revisions and writes
// the value-free audit event. The fleet.read diff beside it stays value-free.
// Values are masked by key name and by payload-type path even here, and the response is
// bounded by responseBytes in api/admin-api-limits.v1.json.
const mdmBuilderDiffValuesPath = "/api/v1/mdm/builder/declarations/{declarationId}/revisions/{fromRevisionId}/diff/{toRevisionId}/values"

const mdmProfileDiffPath = mdmBuilderProfileRevisionsPath + "/{fromRevisionId}/diff/{toRevisionId}"
const mdmProfileDiffValuesPath = mdmProfileDiffPath + "/values"

func (routes mdmBuilderRoutes) mountOwnerValueReads(router chi.Router) {
	router.Method(http.MethodGet, mdmProfileDiffValuesPath, agentOperation{"", routes.diffValues})
	router.Method(http.MethodGet, mdmBuilderDiffValuesPath, agentOperation{"", routes.diffValues})
}

func (routes mdmBuilderRoutes) responseBytes() (int, error) {
	limit := routes.config.ResponseBytes
	if limit == 0 {
		limits, err := adminapi.LimitsV1()
		if err != nil {
			return 0, err
		}
		limit = limits.ResponseBytes
	}
	if limit == 0 || limit >= uint64(math.MaxInt32) {
		return 0, errors.New("MDM builder response bound is invalid")
	}
	return int(limit), nil
}

func (routes mdmBuilderRoutes) diffValues(w http.ResponseWriter, r *http.Request) {
	id, from, to := chi.URLParam(r, "declarationId"), chi.URLParam(r, "fromRevisionId"), chi.URLParam(r, "toRevisionId")
	profile := chi.URLParam(r, "profileId")
	if profile != "" {
		id = profile
	}
	if !routes.validRead(r) || !canonicalid.Valid(id) || !canonicalid.Valid(from) || !canonicalid.Valid(to) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	limit, err := routes.responseBytes()
	if err != nil {
		writeFailure(w, FailureSet{Dependency: builderread.ErrUnavailable})
		return
	}
	var diff any
	reader := builderread.NewOwnerValueReader(routes.config.Pool)
	if profile != "" {
		diff, err = reader.ReadProfileDiffValues(r.Context(), session, id, from, to, limit)
	} else {
		diff, err = reader.ReadRevisionDiffValues(r.Context(), session, id, from, to, limit)
	}
	switch {
	case err == nil:
	case errors.Is(err, builderread.ErrForbidden):
		writeFailure(w, FailureSet{Authorization: err})
		return
	case errors.Is(err, builderread.ErrInvalid):
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	case errors.Is(err, builderread.ErrNotFound):
		writeFailure(w, FailureSet{Resource: builderread.ErrNotFound})
		return
	default:
		writeFailure(w, FailureSet{Dependency: builderread.ErrUnavailable})
		return
	}
	body, err := json.Marshal(diff)
	if err != nil || len(body) > limit {
		writeFailure(w, FailureSet{Dependency: errors.New("MDM builder read exceeds response bound")})
		return
	}
	writeNoStoreJSON(w, http.StatusOK, json.RawMessage(body))
}
