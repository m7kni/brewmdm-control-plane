package httpapi

import (
	"errors"
	"net/http"
	"regexp"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
)

const appsCatalogueRemovalsPath = appsCataloguePath + "/removals"
const appsCatalogueRemovalReadPath = appsCatalogueRemovalsPath + "/{removalId}"
const removalConfirmationPattern = `^[0-9a-f]{64}$`

var removalConfirmation = regexp.MustCompile(removalConfirmationPattern)

func (r appsCatalogueRoutes) requestRemoval(w http.ResponseWriter, req *http.Request) {
	if req.URL.RawQuery != "" || req.URL.ForceQuery || headerPresent(req, "Content-Encoding") || headerPresent(req, "Idempotency-Key") || !r.browser.validSchemaRequest(req) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, req)
	if !ok {
		return
	}
	fields, ok := readStrictBody(w, req, strictObject{
		fields: map[string]strictRule{
			"bundleIdentifier": {kind: strictString},
			"targetKind":       {kind: strictString},
			"targetId":         {kind: strictString},
			"confirmation":     {kind: strictString},
		},
		required: required("bundleIdentifier", "targetKind", "targetId"),
	}, int64(r.assignmentLimits.RequestBytes))
	if !ok {
		return
	}
	bundle, bundleOK := decodeJSONString(fields["bundleIdentifier"])
	kind, kindOK := decodeJSONString(fields["targetKind"])
	target, targetOK := decodeJSONString(fields["targetId"])
	if !bundleOK || !kindOK || !targetOK || !canonicalid.Valid(target) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	input := appsbooks.RemovalRequest{BundleIdentifier: bundle, TargetKind: kind, TargetID: uuid.MustParse(target)}
	raw, confirmed := fields["confirmation"]
	if !confirmed {
		out, err := r.config.Removals.PreviewRemoval(req.Context(), session, input)
		if err != nil {
			r.removalFailure(w, err)
			return
		}
		r.writeRead(w, out, nil)
		return
	}
	confirmation, ok := decodeJSONString(raw)
	if !ok || !removalConfirmation.MatchString(confirmation) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	out, err := r.config.Removals.RequestRemoval(req.Context(), session, input, confirmation)
	if err != nil {
		r.removalFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusAccepted, out)
}

func (r appsCatalogueRoutes) removalFailure(w http.ResponseWriter, err error) {
	var blocker *command.ManagedAppRemovalBlocker
	switch {
	case errors.As(err, &blocker):
		writeRegistrationFailure(w, FailureSet{State: blocker}, "invalid-state", blocker.Error())
	case errors.Is(err, appsbooks.ErrRemovalNoTargets):
		writeRegistrationFailure(w, FailureSet{State: appsbooks.ErrRemovalNoTargets}, "invalid-state", "No active device enrolments in this selection support managed app removal.")
	case errors.Is(err, appsbooks.ErrRemovalTooLarge):
		writeRegistrationFailure(w, FailureSet{State: appsbooks.ErrRemovalTooLarge}, "invalid-state", "This group exceeds the target limit for one managed app removal request. Select a smaller group.")
	case errors.Is(err, appsbooks.ErrRemovalChanged):
		writeRegistrationFailure(w, FailureSet{State: appsbooks.ErrRemovalChanged}, "invalid-state", "The app or target selection changed. Review the devices again before requesting uninstall.")
	default:
		r.assignmentFailure(w, err)
	}
}

func (r appsCatalogueRoutes) readRemoval(w http.ResponseWriter, req *http.Request) {
	id := chi.URLParam(req, "removalId")
	if !r.get.validGET(req) || !canonicalid.Valid(id) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, req)
	if !ok {
		return
	}
	out, err := r.config.Removals.ReadRemoval(req.Context(), session, uuid.MustParse(id))
	if err != nil {
		r.assignmentFailure(w, err)
		return
	}
	r.writeRead(w, out, nil)
}
