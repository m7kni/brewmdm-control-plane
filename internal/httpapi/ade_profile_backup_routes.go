package httpapi

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
)

var adeProfileBackupBody = strictObject{fields: map[string]strictRule{
	"mode": {kind: strictString}, "resource": {kind: strictString}, "expectedPlanDigest": {kind: strictString},
}, required: required("mode", "resource")}

func (r adeProfileRoutes) restoreBackup(w http.ResponseWriter, req *http.Request) {
	id := chi.URLParam(req, "changeId")
	if !canonicalid.Valid(id) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, fields, ok := r.write(w, req, adeProfileBackupBody)
	if !ok {
		return
	}
	destination, err := r.config.Service.BackupRestoreDestination(req.Context(), session)
	if err != nil {
		r.respond(w, http.StatusOK, nil, err)
		return
	}
	mode, _ := decodeJSONString(fields["mode"])
	raw, _ := decodeJSONString(fields["resource"])
	expected, hasDigest := fields["expectedPlanDigest"]
	if (mode != "plan" && mode != "definitions-only") || (mode == "plan" && hasDigest) || (mode == "definitions-only" && !hasDigest) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	review, input, err := fleetconfig.DecodeADEBackupRestore([]byte(raw), uuid.MustParse(id), destination)
	if err != nil {
		writeFleetApplyFailure(w, err)
		return
	}
	if mode == "plan" {
		r.respond(w, http.StatusOK, review, nil)
		return
	}
	digest, _ := decodeJSONString(expected)
	if digest != review.Digest {
		writeFleetApplyFailure(w, fleetconfig.Error{Code: "stale-plan"})
		return
	}
	if input.ChangeID == uuid.Nil {
		writeFleetApplyFailure(w, fleetconfig.Error{Code: "resource-conflict"})
		return
	}
	out, err := r.config.Service.Define(req.Context(), session, input)
	r.respond(w, http.StatusAccepted, out, err)
}
