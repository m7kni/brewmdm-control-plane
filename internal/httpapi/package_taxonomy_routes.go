package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/packagetaxonomy"
)

type PackageTaxonomyReads interface {
	ListForOwner(context.Context, auth.Session, string, string) ([]packagetaxonomy.PackageView, error)
	TagCountsForOwner(context.Context, auth.Session) ([]packagetaxonomy.TagCount, error)
}

// PackageTaxonomyWrites is the operator override boundary. The concrete
// service re-authorizes each call inside its own transaction and audits it.
type PackageTaxonomyWrites interface {
	ReadForOwner(context.Context, auth.Session, packagetaxonomy.PackageRef) (packagetaxonomy.Record, error)
	SetOverrideForOwner(context.Context, auth.Session, packagetaxonomy.PackageRef, []string) (packagetaxonomy.OverrideChange, error)
	ClearOverrideForOwner(context.Context, auth.Session, packagetaxonomy.PackageRef) (packagetaxonomy.OverrideChange, error)
}

type PackageTaxonomyRoutesConfig struct {
	Sessions OwnerEnrollmentSessions
	Reads    PackageTaxonomyReads
	// Writes is optional: without it the single-package read and the override
	// routes are not mounted.
	Writes         PackageTaxonomyWrites
	ExpectedOrigin string
	ResponseBytes  uint64
}

func MountPackageTaxonomyRoutes(router chi.Router, config PackageTaxonomyRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Reads == nil || !validHTTPSOrigin(config.ExpectedOrigin) || config.ResponseBytes == 0 || config.ResponseBytes >= uint64(math.MaxInt64) {
		return errors.New("complete package-taxonomy route dependencies are required")
	}
	routes := packageTaxonomyRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/package-taxonomy/tags", agentOperation{authz.FleetRead, routes.tags})
	router.Method(http.MethodGet, "/api/v1/package-taxonomy/packages", agentOperation{authz.FleetRead, routes.packages})
	if config.Writes != nil {
		router.Method(http.MethodGet, packageTaxonomyPackagePath, agentOperation{authz.FleetRead, routes.packageRecord})
		router.Method(http.MethodPut, packageTaxonomyPackagePath+"/override", agentOperation{packagetaxonomy.OverrideCapability, routes.setOverride})
		router.Method(http.MethodDelete, packageTaxonomyPackagePath+"/override", agentOperation{packagetaxonomy.OverrideCapability, routes.clearOverride})
	}
	return nil
}

const (
	packageTaxonomyPackagePath   = "/api/v1/package-taxonomy/packages/{kind}/{identity}"
	packageTaxonomyPackagePrefix = "/api/v1/package-taxonomy/packages/"
	// packageTaxonomyOverrideBodyBytes bounds a tag list: 256 tags of at most 64 bytes.
	packageTaxonomyOverrideBodyBytes = 32 * 1024
)

type packageTaxonomyRoutes struct {
	config  PackageTaxonomyRoutesConfig
	browser ownerEnrollmentRoutes
}

type packageTaxonomyTagCountResponse struct {
	Tag              string `json:"tag"`
	InstalledDevices uint64 `json:"installedDevices"`
}

type packageTaxonomyPackageResponse struct {
	Kind             string   `json:"kind"`
	TapKey           string   `json:"tapKey"`
	Token            string   `json:"token"`
	Identity         string   `json:"identity"`
	Tags             []string `json:"tags"`
	InstalledDevices uint64   `json:"installedDevices"`
}

func (routes packageTaxonomyRoutes) tags(writer http.ResponseWriter, request *http.Request) {
	if request.URL.RawQuery != "" || request.URL.ForceQuery {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	routes.read(writer, request, func(ctx context.Context, session auth.Session) (any, error) {
		counts, err := routes.config.Reads.TagCountsForOwner(ctx, session)
		if err != nil {
			return nil, err
		}
		items := make([]packageTaxonomyTagCountResponse, len(counts))
		for i, count := range counts {
			items[i] = packageTaxonomyTagCountResponse{Tag: count.Tag, InstalledDevices: count.InstalledDevices}
		}
		return items, nil
	})
}

func (routes packageTaxonomyRoutes) packages(writer http.ResponseWriter, request *http.Request) {
	query := request.URL.Query()
	kind, tag := query.Get("kind"), query.Get("tag")
	if len(query) == 0 || len(query) > 2 || len(query["kind"]) != 1 || !validPackageKind(kind) || len(query["tag"]) != 1 || tag == "" {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	routes.read(writer, request, func(ctx context.Context, session auth.Session) (any, error) {
		packages, err := routes.config.Reads.ListForOwner(ctx, session, kind, tag)
		if err != nil {
			return nil, err
		}
		items := make([]packageTaxonomyPackageResponse, len(packages))
		for i, pkg := range packages {
			tags := pkg.Tags
			if tags == nil {
				tags = []string{}
			}
			items[i] = packageTaxonomyPackageResponse{
				Kind: pkg.Kind, TapKey: pkg.TapKey, Token: pkg.Token, Identity: pkg.Identity,
				Tags: tags, InstalledDevices: pkg.InstalledDevices,
			}
		}
		return items, nil
	})
}

type packageTaxonomyRecordResponse struct {
	Kind          string   `json:"kind"`
	TapKey        string   `json:"tapKey"`
	Token         string   `json:"token"`
	Identity      string   `json:"identity"`
	AutomaticTags []string `json:"automaticTags"`
	Tags          []string `json:"tags"`
	Overridden    bool     `json:"overridden"`
}

func packageTaxonomyRecordView(record packagetaxonomy.Record) packageTaxonomyRecordResponse {
	nonNil := func(tags []string) []string {
		if tags == nil {
			return []string{}
		}
		return tags
	}
	return packageTaxonomyRecordResponse{
		Kind: record.Kind, TapKey: record.TapKey, Token: record.Token, Identity: record.Identity(),
		AutomaticTags: nonNil(record.AutomaticTags), Tags: nonNil(record.EffectiveTags), Overridden: record.OverrideTags != nil,
	}
}

// packageTaxonomyReference reads the kind and the percent-encoded identity
// from the escaped path, so an identity carrying "/" or "%" round-trips. The
// default tap is implied for an identity without one, as the inventory joins do.
func packageTaxonomyReference(request *http.Request) (packagetaxonomy.PackageRef, bool) {
	rest, ok := strings.CutPrefix(request.URL.EscapedPath(), packageTaxonomyPackagePrefix)
	if !ok {
		return packagetaxonomy.PackageRef{}, false
	}
	rest = strings.TrimSuffix(rest, "/override")
	kind, escaped, ok := strings.Cut(rest, "/")
	if !ok || !validPackageKind(kind) || escaped == "" || strings.Contains(escaped, "/") {
		return packagetaxonomy.PackageRef{}, false
	}
	identity, err := url.PathUnescape(escaped)
	if err != nil || identity == "" || strings.ContainsRune(identity, 0) {
		return packagetaxonomy.PackageRef{}, false
	}
	tap, token := "", identity
	if index := strings.LastIndex(identity, "/"); index >= 0 {
		tap, token = identity[:index], identity[index+1:]
	} else if kind == "cask" {
		tap = "homebrew/cask"
	} else {
		tap = "homebrew/core"
	}
	if token == "" {
		return packagetaxonomy.PackageRef{}, false
	}
	return packagetaxonomy.PackageRef{Kind: kind, TapKey: tap, Token: token}, true
}

func (routes packageTaxonomyRoutes) serviceFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, packagetaxonomy.ErrInvalidInput):
		writeFailure(writer, FailureSet{Schema: err})
	case errors.Is(err, packagetaxonomy.ErrForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, packagetaxonomy.ErrNotFound):
		writeFailure(writer, FailureSet{Resource: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}

func (routes packageTaxonomyRoutes) packageRecord(writer http.ResponseWriter, request *http.Request) {
	reference, ok := packageTaxonomyReference(request)
	if !ok || request.URL.RawQuery != "" || strings.HasSuffix(request.URL.EscapedPath(), "/override") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	routes.read(writer, request, func(ctx context.Context, session auth.Session) (any, error) {
		record, err := routes.config.Writes.ReadForOwner(ctx, session, reference)
		if errors.Is(err, packagetaxonomy.ErrUnclassified) {
			return (*packageTaxonomyRecordResponse)(nil), nil
		}
		if err != nil {
			return nil, err
		}
		return packageTaxonomyRecordView(record), nil
	})
}

func (routes packageTaxonomyRoutes) setOverride(writer http.ResponseWriter, request *http.Request) {
	routes.writeOverride(writer, request, true)
}

func (routes packageTaxonomyRoutes) clearOverride(writer http.ResponseWriter, request *http.Request) {
	routes.writeOverride(writer, request, false)
}

func (routes packageTaxonomyRoutes) writeOverride(writer http.ResponseWriter, request *http.Request, set bool) {
	reference, ok := packageTaxonomyReference(request)
	if !ok || request.URL.RawQuery != "" || !ownerTransportHeader(request, "Origin", routes.config.ExpectedOrigin) ||
		!ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") ||
		headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") ||
		(set && !exactSingletonHeader(request, "Content-Type", "application/json")) ||
		(!set && (headerPresent(request, "Content-Type") || !emptyBody(request))) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	var change packagetaxonomy.OverrideChange
	var err error
	if set {
		var body struct {
			Tags *[]string `json:"tags"`
		}
		decoder := json.NewDecoder(io.LimitReader(request.Body, packageTaxonomyOverrideBodyBytes+1))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&body) != nil || decoder.Decode(&struct{}{}) != io.EOF || body.Tags == nil {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		change, err = routes.config.Writes.SetOverrideForOwner(request.Context(), session, reference, *body.Tags)
	} else {
		change, err = routes.config.Writes.ClearOverrideForOwner(request.Context(), session, reference)
	}
	if err != nil {
		routes.serviceFailure(writer, err)
		return
	}
	nonNil := func(tags []string) []string {
		if tags == nil {
			return []string{}
		}
		return tags
	}
	var output bytes.Buffer
	encoder := json.NewEncoder(&output)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(map[string]any{
		"kind": change.Package.Kind, "tapKey": change.Package.TapKey, "token": change.Package.Token, "identity": change.Package.Identity(),
		"before": nonNil(change.Before), "tags": nonNil(change.After), "overridden": !change.Cleared,
	})
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(output.Bytes())
}

func (routes packageTaxonomyRoutes) read(writer http.ResponseWriter, request *http.Request, load func(context.Context, auth.Session) (any, error)) {
	if request == nil || !emptyBody(request) || !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") || headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	origins := request.Header.Values("Origin")
	if len(origins) > 1 || len(origins) == 1 && origins[0] != routes.config.ExpectedOrigin {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	items, err := load(request.Context(), session)
	if err != nil {
		switch {
		case errors.Is(err, packagetaxonomy.ErrInvalidInput):
			writeFailure(writer, FailureSet{Schema: err})
		case errors.Is(err, packagetaxonomy.ErrForbidden):
			writeFailure(writer, FailureSet{Authorization: err})
		case errors.Is(err, packagetaxonomy.ErrNotFound):
			writeFailure(writer, FailureSet{Resource: err})
		default:
			writeFailure(writer, FailureSet{Dependency: err})
		}
		return
	}
	var output bytes.Buffer
	encoder := json.NewEncoder(&output)
	encoder.SetEscapeHTML(false)
	var payload any = map[string]any{"items": items}
	switch items.(type) {
	case packageTaxonomyRecordResponse, *packageTaxonomyRecordResponse:
		payload = items
	}
	if encoder.Encode(payload) != nil || uint64(output.Len()) > routes.config.ResponseBytes { // #nosec G115 -- bytes.Buffer length is non-negative.
		writeFailure(writer, FailureSet{Dependency: packagetaxonomy.ErrUnavailable})
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(output.Bytes())
}
