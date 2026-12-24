package httpapi

import (
	"errors"
	"net/http"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/advisory"
)

const advisoryRiskPath = "/api/v1/vulnerabilities/risk-acceptances"

var advisoryRiskSchema = strictObject{
	fields: map[string]strictRule{
		"advisoryId": {kind: strictString}, "reason": {kind: strictString}, "expiresAt": {kind: strictString},
		"packageKind": {kind: strictString}, "packageIdentity": {kind: strictString}, "groupId": {kind: strictString},
	},
	required: map[string]struct{}{"advisoryId": {}, "reason": {}, "expiresAt": {}},
}

func (routes advisoryRoutes) acceptRisk(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" || r.URL.ForceQuery || !routes.browser.validSchemaRequest(r) ||
		headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	fields, ok := routes.browser.strictBody(w, r, advisoryRiskSchema)
	if !ok {
		return
	}
	advisoryID, advisoryOK := decodeJSONString(fields["advisoryId"])
	reason, reasonOK := decodeJSONString(fields["reason"])
	expiry, expiryOK := decodeJSONString(fields["expiresAt"])
	packageKind, _ := decodeJSONString(fields["packageKind"])
	packageIdentity, _ := decodeJSONString(fields["packageIdentity"])
	groupID, _ := decodeJSONString(fields["groupId"])
	_, hasKind := fields["packageKind"]
	_, hasIdentity := fields["packageIdentity"]
	_, hasGroup := fields["groupId"]
	expiresAt, err := time.Parse(time.RFC3339Nano, expiry)
	if !advisoryOK || !reasonOK || !expiryOK || err != nil || hasKind != hasIdentity ||
		(hasKind && (packageKind == "" || packageIdentity == "")) || (hasGroup && groupID == "") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	id, err := routes.config.Risk.AcceptRisk(r.Context(), session, advisory.RiskAcceptance{
		AdvisoryID: advisoryID, Reason: reason, ExpiresAt: expiresAt, PackageKind: packageKind, PackageIdentity: packageIdentity, GroupID: groupID,
	})
	switch {
	case errors.Is(err, advisory.ErrForbidden):
		writeFailure(w, FailureSet{Authorization: err})
	case errors.Is(err, advisory.ErrRiskInput):
		writeFailure(w, FailureSet{Schema: err})
	case errors.Is(err, advisory.ErrRiskScope):
		writeFailure(w, FailureSet{Resource: err})
	case err != nil:
		writeFailure(w, FailureSet{Dependency: err})
	default:
		writeNoStoreJSON(w, http.StatusCreated, struct {
			ID string `json:"id"`
		}{ID: id})
	}
}
