package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deliveryurl"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

// MDMHostedPackageService reads signed assets within the current delivery authority.
// It is separate from the browser package catalogue service.
type MDMHostedPackageService interface {
	HostedManifest(context.Context, uuid.UUID, deliveryurl.Access) ([]byte, error)
	OpenHostedPackage(context.Context, uuid.UUID, deliveryurl.Access) (pkgcatalogue.HostedPackage, error)
}

type mdmHostedPackageRoutes struct{ service MDMHostedPackageService }

// MountMDMHostedPackageRoutes registers the fetch handlers on an isolated
// router. Its caller must keep request targets out of access logs and traces,
// including on refusals.
func MountMDMHostedPackageRoutes(router chi.Router, service MDMHostedPackageService) error {
	if router == nil || service == nil {
		return errors.New("hosted packages require a private router and package service")
	}
	routes := mdmHostedPackageRoutes{service: service}
	router.Get(pkgcatalogue.HostedManifestRoute, routes.hostedManifest)
	router.Get(pkgcatalogue.HostedPackageRoute, routes.hostedPackage)
	return nil
}

// ComposePrivateHostedPackageRoutes serves signed catalogue requests on one
// selected HTTPS origin, outside application request logging and tracing.
// The deployment must suppress access logging and caching on this ingress.
// The package namespace never falls through to the general device or console router.
func ComposePrivateHostedPackageRoutes(base http.Handler, origin string, service MDMHostedPackageService) (http.Handler, error) {
	return composePrivateHostedPackageRoutesWithManifest(base, origin, service, hostedPackageRouteAuthorityManifest)
}

func composePrivateHostedPackageRoutesWithManifest(base http.Handler, origin string, service MDMHostedPackageService, manifest map[string]routeAuthority) (http.Handler, error) {
	if base == nil || !appinstall.ValidHostedOrigin(origin) {
		return nil, errors.New("hosted packages require a base handler and an exact HTTPS origin")
	}
	parsed, err := url.Parse(origin)
	if err != nil {
		return nil, errors.New("invalid hosted package origin")
	}
	prefix := appinstall.HostedRoutePrefix
	private := chi.NewRouter()
	var privateAuthority routeAuthorityRegistry
	private.Use(routeAuthorityBoundary(private, &privateAuthority))
	refuse := func(w http.ResponseWriter, _ *http.Request) { hostedFailure(w, nil) }
	private.NotFound(refuse)
	private.MethodNotAllowed(refuse)
	if err := MountMDMHostedPackageRoutes(private, service); err != nil {
		return nil, err
	}
	privateAuthority, err = compileRouteAuthorityWithOptions(private, manifest, false)
	if err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != strings.TrimSuffix(prefix, "/") && !strings.HasPrefix(r.URL.Path, prefix) {
			base.ServeHTTP(w, r)
			return
		}
		if !strings.EqualFold(r.Host, parsed.Host) || r.URL.RawPath != "" {
			hostedFailure(w, nil)
			return
		}
		private.ServeHTTP(w, r)
	}), nil
}

// hostedAccess reads the delivery and its access from the path, which has one
// spelling, with no query and no body.
func hostedAccess(request *http.Request) (uuid.UUID, deliveryurl.Access, bool) {
	if request.URL.RawPath != "" || request.URL.RawQuery != "" || request.URL.ForceQuery || !emptyBody(request) {
		return uuid.Nil, deliveryurl.Access{}, false
	}
	delivery, ok := catalogueUUID(request, "deliveryId")
	if !ok {
		return uuid.Nil, deliveryurl.Access{}, false
	}
	access, err := deliveryurl.ParseAccess(chi.URLParam(request, "expires"), chi.URLParam(request, "signature"))
	return delivery, access, err == nil
}

func hostedHeaders(writer http.ResponseWriter) http.Header {
	header := writer.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Content-Security-Policy", "sandbox; default-src 'none'")
	return header
}

// hostedFailure answers every refusal alike, so an expired, foreign, withdrawn
// or unknown URL says nothing of the delivery. Anything else is unavailable and
// the Mac may try again.
func hostedFailure(writer http.ResponseWriter, err error) {
	hostedHeaders(writer)
	if err == nil || errors.Is(err, pkgcatalogue.ErrNotFound) {
		http.Error(writer, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}
	http.Error(writer, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
}

func (routes mdmHostedPackageRoutes) hostedManifest(writer http.ResponseWriter, request *http.Request) {
	delivery, access, ok := hostedAccess(request)
	if !ok {
		hostedFailure(writer, nil)
		return
	}
	body, err := routes.service.HostedManifest(request.Context(), delivery, access)
	if err != nil {
		hostedFailure(writer, err)
		return
	}
	header := hostedHeaders(writer)
	header.Set("Content-Type", "application/xml; charset=utf-8")
	header.Set("Content-Disposition", `attachment; filename="manifest.plist"`)
	writer.WriteHeader(http.StatusOK)
	// #nosec G705 -- server-encoded plist, fixed non-HTML media type and nosniff.
	_, _ = writer.Write(body)
}

// hostedPackage serves the delivery's exact bytes, whole or by range. A range
// retry is a new request: it is authorised again and every response of one
// delivery comes from the same verified object.
func (routes mdmHostedPackageRoutes) hostedPackage(writer http.ResponseWriter, request *http.Request) {
	delivery, access, ok := hostedAccess(request)
	if !ok {
		hostedFailure(writer, nil)
		return
	}
	pkg, err := routes.service.OpenHostedPackage(request.Context(), delivery, access)
	if err != nil {
		hostedFailure(writer, err)
		return
	}
	defer func() { _ = pkg.Body.Close() }()
	header := hostedHeaders(writer)
	header.Set("Content-Type", "application/octet-stream")
	header.Set("Content-Disposition", `attachment; filename="package.pkg"`)
	header.Set("ETag", `"`+hex.EncodeToString(pkg.SHA256[:])+`"`)
	header.Set("Repr-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(pkg.SHA256[:])+":")
	http.ServeContent(hostedPackageResponse{writer}, request, "", time.Time{}, pkg.Body)
}

// ServeContent strips Cache-Control on its error responses, including a bad
// range. Set it again when the final status is written.
type hostedPackageResponse struct{ http.ResponseWriter }

func (w hostedPackageResponse) WriteHeader(status int) {
	w.Header().Set("Cache-Control", "no-store")
	w.ResponseWriter.WriteHeader(status)
}
