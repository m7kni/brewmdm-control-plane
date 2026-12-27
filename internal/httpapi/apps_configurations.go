package httpapi

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appconfig"
)

const appsConfigurationsPath = appsCataloguePath + "/configurations"

func (r appsCatalogueRoutes) listConfigurations(w http.ResponseWriter, req *http.Request) {
	plain := req.Clone(req.Context())
	plain.URL.RawQuery = ""
	if !r.get.validGET(plain) || uint64(len(req.URL.RawQuery)) > r.config.Limits.CursorUTF8Bytes {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	q, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || !validAppConfigurationQuery(q) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, req)
	if !ok {
		return
	}
	if bundle := q.Get("bundleIdentifier"); bundle != "" {
		view := q.Get("view")
		if view == "" {
			view = "deliveries"
		}
		after := uuid.Nil
		if cursor := q.Get("afterId"); cursor != "" {
			after = uuid.MustParse(cursor)
		}
		page, err := r.config.Configurations.Targets(req.Context(), session, bundle, view, after)
		r.configurationResponse(w, page, err)
		return
	}
	page, err := r.config.Configurations.List(req.Context(), session, q.Get("after"))
	r.configurationResponse(w, page, err)
}

func validAppConfigurationQuery(q url.Values) bool {
	if !q.Has("bundleIdentifier") {
		return len(q) == 0 || len(q) == 1 && len(q["after"]) == 1 && q.Get("after") != ""
	}
	for key, values := range q {
		if len(values) != 1 || values[0] == "" {
			return false
		}
		switch key {
		case "bundleIdentifier", "view":
		case "afterId":
			if !canonicalid.Valid(values[0]) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func (r appsCatalogueRoutes) saveConfiguration(w http.ResponseWriter, req *http.Request) {
	if req.URL.RawQuery != "" || req.URL.ForceQuery || headerPresent(req, "Content-Encoding") || headerPresent(req, "Idempotency-Key") || !r.browser.validSchemaRequest(req) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, req)
	if !ok {
		return
	}
	// #nosec G115 -- route construction checks ResponseBytes against MaxInt64.
	fields, ok := readStrictBody(w, req, strictObject{fields: map[string]strictRule{
		"bundleIdentifier": {kind: strictString}, "expectedRevision": {kind: strictNumber}, "plist": {kind: strictString},
		"targetKind": {kind: strictString}, "targetId": {kind: strictString}, "assigned": {kind: strictBoolean},
	}, required: required("bundleIdentifier")}, int64(r.config.Limits.ResponseBytes))
	if !ok {
		return
	}
	bundle, bundleOK := decodeJSONString(fields["bundleIdentifier"])
	if bundleOK && len(fields) == 4 {
		kind, kindOK := decodeJSONString(fields["targetKind"])
		id, idOK := decodeCanonicalUUID(fields["targetId"])
		assigned := string(fields["assigned"])
		if kindOK && idOK && (assigned == "true" || assigned == "false") {
			out, err := r.config.Configurations.Assign(req.Context(), session, bundle, kind, uuid.MustParse(id), assigned == "true")
			r.configurationResponse(w, out, err)
			return
		}
	}
	plist, plistOK := decodeJSONString(fields["plist"])
	rev, err := strconv.ParseInt(string(fields["expectedRevision"]), 10, 64)
	if len(fields) != 3 || !bundleOK || !plistOK || err != nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	metadata, err := r.config.Configurations.Save(req.Context(), session, bundle, rev, plist)
	r.configurationResponse(w, metadata, err)
}

func (r appsCatalogueRoutes) configurationResponse(w http.ResponseWriter, value any, err error) {
	switch {
	case errors.Is(err, appconfig.ErrInvalid):
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
	case errors.Is(err, appconfig.ErrForbidden):
		writeFailure(w, FailureSet{Authorization: err})
	case errors.Is(err, appconfig.ErrDeclarativeConflict):
		writeNoStoreJSON(w, http.StatusConflict, map[string]any{"error": "invalid-state", "cause": "The app is managed declaratively on this enrolment."})
	case errors.Is(err, appconfig.ErrTargetIneligible):
		writeNoStoreJSON(w, http.StatusConflict, map[string]any{"error": "invalid-state", "cause": "This enrolment does not support imperative app configuration or lacks the required MDM rights."})
	case errors.Is(err, appconfig.ErrConflict):
		writeFailure(w, FailureSet{State: err})
	default:
		r.writeRead(w, value, err)
	}
}
