package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/packagerollup"
)

type PackageRollupReads interface {
	List(context.Context, auth.Session, string, string, string, bool, bool, bool) (packagerollup.Page, error)
	ListWithVersionSummaries(context.Context, auth.Session, string, string, string, bool, bool, bool) (packagerollup.Page, error)
	Read(context.Context, auth.Session, string, string, bool) (packagerollup.Detail, error)
}
type PackageRollupRoutesConfig struct {
	Sessions                      OwnerEnrollmentSessions
	Reads                         PackageRollupReads
	ExpectedOrigin                string
	QueryUTF8Bytes, ResponseBytes uint64
}

func MountPackageRollupRoutes(router chi.Router, config PackageRollupRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Reads == nil || !validHTTPSOrigin(config.ExpectedOrigin) || config.QueryUTF8Bytes == 0 || config.QueryUTF8Bytes >= uint64(math.MaxInt64) || config.ResponseBytes == 0 || config.ResponseBytes >= uint64(math.MaxInt64) {
		return errors.New("complete package rollup route dependencies are required")
	}
	routes := packageRollupRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/inventory/homebrew/package-rollups", readScoped(apitoken.FleetRead, routes.list, routes.listScoped))
	router.Method(http.MethodGet, "/api/v1/inventory/homebrew/package-rollups/detail", agentOperation{authz.FleetRead, routes.read})
	return nil
}

type packageRollupRoutes struct {
	config  PackageRollupRoutesConfig
	browser ownerEnrollmentRoutes
}

func (routes packageRollupRoutes) list(w http.ResponseWriter, r *http.Request) {
	kind, search, license, unknownLicense, outdatedOnly, hideDependencies, ok := routes.query(r)
	summaries, summariesOK := optionalTrueQuery(r.URL.Query(), "includeVersionSummaries")
	if !ok || !summariesOK {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.authorize(w, r)
	if !ok {
		return
	}
	if wantsMatchingCSV(r) {
		writeMatchingCSV(w, r, "packages", "", routes.config.ResponseBytes, packageCSVColumns, func(string) (matchingPage[packagerollup.Package], error) {
			page, err := routes.config.Reads.List(r.Context(), session, kind, search, license, unknownLicense, outdatedOnly, hideDependencies)
			return matchingPage[packagerollup.Package]{items: page.Items, capped: page.Truncated}, err
		}, routes.failure)
		return
	}
	read := routes.config.Reads.List
	if summaries {
		read = routes.config.Reads.ListWithVersionSummaries
	}
	result, err := read(r.Context(), session, kind, search, license, unknownLicense, outdatedOnly, hideDependencies)
	if err != nil {
		routes.failure(w, err)
		return
	}
	routes.write(w, result)
}
func (routes packageRollupRoutes) read(w http.ResponseWriter, r *http.Request) {
	values := r.URL.Query()
	kind, identity := values.Get("kind"), values.Get("identity")
	outdatedOnly, filtersOK := optionalTrueQuery(values, "outdated")
	if len(values) < 2 || len(values) > 3 || len(values["kind"]) != 1 || len(values["identity"]) != 1 || !validPackageKind(kind) || identity == "" || !validRouteText(identity, routes.config.QueryUTF8Bytes) || !filtersOK {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.authorize(w, r)
	if !ok {
		return
	}
	result, err := routes.config.Reads.Read(r.Context(), session, kind, identity, outdatedOnly)
	if err != nil {
		routes.failure(w, err)
		return
	}
	routes.write(w, result)
}
func (routes packageRollupRoutes) query(r *http.Request) (string, string, string, bool, bool, bool, bool) {
	values := r.URL.Query()
	kind, search, license := values.Get("kind"), values.Get("search"), values.Get("license")
	outdatedOnly, filtersOK := optionalTrueQuery(values, "outdated")
	unknownLicense, unknownOK := optionalTrueQuery(values, "licenseUnknown")
	hideDependencies, hideDependenciesOK := optionalTrueQuery(values, "hideDependencies")
	if len(values) > 7 || len(values["kind"]) != 1 || !validPackageKind(kind) || (search != "" && (len(values["search"]) != 1 || !validRouteText(search, routes.config.QueryUTF8Bytes))) || (license != "" && (len(values["license"]) != 1 || !validRouteText(license, routes.config.QueryUTF8Bytes))) || (license != "" && unknownLicense) || !filtersOK || !unknownOK || !hideDependenciesOK {
		return "", "", "", false, false, false, false
	}
	return kind, search, license, unknownLicense, outdatedOnly, hideDependencies, true
}

func optionalTrueQuery(values map[string][]string, key string) (bool, bool) {
	entries, present := values[key]
	if !present {
		return false, true
	}
	return len(entries) == 1 && entries[0] == "true", len(entries) == 1 && entries[0] == "true"
}
func (routes packageRollupRoutes) authorize(w http.ResponseWriter, r *http.Request) (auth.Session, bool) {
	if !ownerTransportHeader(r, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(r, "Sec-Fetch-Mode", "cors") || headerPresent(r, "Content-Type") || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, false
	}
	origins := r.Header.Values("Origin")
	if len(origins) > 1 || len(origins) == 1 && origins[0] != routes.config.ExpectedOrigin {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, false
	}
	return routes.browser.authorizeRequest(w, r)
}
func (routes packageRollupRoutes) write(w http.ResponseWriter, result any) {
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(result) != nil || uint64(encoded.Len()) > routes.config.ResponseBytes { // #nosec G115 -- bytes.Buffer length is non-negative.
		writeFailure(w, FailureSet{Dependency: packagerollup.ErrUnavailable})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(encoded.Bytes())
}
func (routes packageRollupRoutes) failure(w http.ResponseWriter, err error) {
	if errors.Is(err, packagerollup.ErrInvalidInput) {
		writeFailure(w, FailureSet{Schema: err})
	} else if errors.Is(err, packagerollup.ErrForbidden) {
		writeFailure(w, FailureSet{Authorization: err})
	} else if errors.Is(err, packagerollup.ErrNotFound) {
		writeFailure(w, FailureSet{Resource: err})
	} else {
		writeFailure(w, FailureSet{Dependency: err})
	}
}
func validPackageKind(value string) bool { return value == "formula" || value == "cask" }
func validRouteText(value string, bound uint64) bool {
	return utf8.ValidString(value) && !strings.ContainsRune(value, '\x00') && uint64(len([]byte(value))) <= bound
}
