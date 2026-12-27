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
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
)

// FleetDepthReads is intentionally a read-only projection boundary. Its
// inputs do not include enrollment, operation, or dispatch authority.
type FleetDepthReads interface {
	InventoryHistoryQuery(context.Context, auth.Session, string, ownerread.DepthQuery) (ownerread.InventoryHistoryPage, error)
	InventoryHistoryDiffQuery(context.Context, auth.Session, string, string, string, ownerread.DepthQuery) (ownerread.InventoryHistoryDiff, error)
	PackageCurrentDevicesQuery(context.Context, auth.Session, string, string, ownerread.DepthQuery) (ownerread.PackageCurrentDevicePage, error)
	PackageHistoryQuery(context.Context, auth.Session, string, string, ownerread.DepthQuery) (ownerread.PackageHistoryEventPage, error)
	ComplianceHistoryQuery(context.Context, auth.Session, string, ownerread.DepthQuery) (ownerread.ComplianceHistoryPage, error)
	TimelineQuery(context.Context, auth.Session, string, ownerread.DepthQuery) (ownerread.TimelinePage, error)
	PackageAdoption(context.Context, auth.Session, string) (ownerread.PackageAdoptionPage, error)
}

type FleetDepthRoutesConfig struct {
	Sessions        OwnerEnrollmentSessions
	Reads           FleetDepthReads
	ExpectedOrigin  string
	CursorUTF8Bytes uint64
	ResponseBytes   uint64
}

func MountFleetDepthRoutes(router chi.Router, config FleetDepthRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Reads == nil || !validHTTPSOrigin(config.ExpectedOrigin) || config.CursorUTF8Bytes == 0 || config.ResponseBytes == 0 || config.CursorUTF8Bytes >= uint64(math.MaxInt64) || config.ResponseBytes >= uint64(math.MaxInt64) {
		return errors.New("complete fleet-depth route dependencies are required")
	}
	routes := fleetDepthRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/devices/{deviceId}/inventory/homebrew/history", agentOperation{authz.FleetRead, routes.inventoryHistory})
	router.Method(http.MethodGet, "/api/v1/devices/{deviceId}/inventory/homebrew/history/diff", agentOperation{authz.FleetRead, routes.inventoryHistoryDiff})
	router.Method(http.MethodGet, "/api/v1/inventory/homebrew/packages", agentOperation{authz.FleetRead, routes.packageCurrentDevices})
	router.Method(http.MethodGet, "/api/v1/inventory/homebrew/packages/history", agentOperation{authz.FleetRead, routes.packageHistory})
	router.Method(http.MethodGet, "/api/v1/devices/{deviceId}/compliance/homebrew/history", agentOperation{authz.FleetRead, routes.complianceHistory})
	router.Method(http.MethodGet, "/api/v1/devices/{deviceId}/timeline", agentOperation{authz.FleetRead, routes.timeline})
	router.Method(http.MethodGet, "/api/v1/devices/{deviceId}/packages/adoption", agentOperation{authz.FleetRead, routes.packageAdoption})
	return nil
}

type fleetDepthRoutes struct {
	config  FleetDepthRoutesConfig
	browser ownerEnrollmentRoutes
}

func (routes fleetDepthRoutes) inventoryHistory(w http.ResponseWriter, r *http.Request) {
	routes.read(w, r, "inventory-history", nil, func(ctx context.Context, session auth.Session, id string, query ownerread.DepthQuery) (any, error) {
		return routes.config.Reads.InventoryHistoryQuery(ctx, session, id, query)
	})
}

func (routes fleetDepthRoutes) inventoryHistoryDiff(w http.ResponseWriter, r *http.Request) {
	query, extra, ok := routes.depthQuery(r, "inventory-diff", map[string]bool{"fromObservationId": true, "toObservationId": true})
	if !ok {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	fromValues, hasFrom := extra["fromObservationId"]
	toValues, hasTo := extra["toObservationId"]
	deviceID := chi.URLParam(r, "deviceId")
	if !hasFrom || !hasTo || !canonicalid.Valid(deviceID) || !canonicalid.Valid(fromValues) || !canonicalid.Valid(toValues) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.authorizeGET(w, r)
	if !ok {
		return
	}
	result, err := routes.config.Reads.InventoryHistoryDiffQuery(r.Context(), session, deviceID, fromValues, toValues, query)
	if err != nil {
		routes.writeFailure(w, err)
		return
	}
	routes.writeResult(w, result)
}

func (routes fleetDepthRoutes) packageCurrentDevices(w http.ResponseWriter, r *http.Request) {
	routes.readPackage(w, r, "package-current", func(ctx context.Context, session auth.Session, kind, identity string, query ownerread.DepthQuery) (any, error) {
		return routes.config.Reads.PackageCurrentDevicesQuery(ctx, session, kind, identity, query)
	})
}

func (routes fleetDepthRoutes) packageHistory(w http.ResponseWriter, r *http.Request) {
	routes.readPackage(w, r, "package-events", func(ctx context.Context, session auth.Session, kind, identity string, query ownerread.DepthQuery) (any, error) {
		return routes.config.Reads.PackageHistoryQuery(ctx, session, kind, identity, query)
	})
}
func (routes fleetDepthRoutes) complianceHistory(w http.ResponseWriter, r *http.Request) {
	routes.read(w, r, "compliance-history", nil, func(ctx context.Context, session auth.Session, id string, query ownerread.DepthQuery) (any, error) {
		return routes.config.Reads.ComplianceHistoryQuery(ctx, session, id, query)
	})
}
func (routes fleetDepthRoutes) timeline(w http.ResponseWriter, r *http.Request) {
	routes.read(w, r, "timeline", nil, func(ctx context.Context, session auth.Session, id string, query ownerread.DepthQuery) (any, error) {
		return routes.config.Reads.TimelineQuery(ctx, session, id, query)
	})
}

// packageAdoption takes no query: the list is the device's whole required set.
func (routes fleetDepthRoutes) packageAdoption(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "deviceId")
	if r.URL.RawQuery != "" || !canonicalid.Valid(id) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.authorizeGET(w, r)
	if !ok {
		return
	}
	result, err := routes.config.Reads.PackageAdoption(r.Context(), session, id)
	if err != nil {
		routes.writeFailure(w, err)
		return
	}
	routes.writeResult(w, result)
}

func (routes fleetDepthRoutes) read(w http.ResponseWriter, r *http.Request, surface string, required map[string]bool, read func(context.Context, auth.Session, string, ownerread.DepthQuery) (any, error)) {
	if !ownerTransportHeader(r, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(r, "Sec-Fetch-Mode", "cors") || headerPresent(r, "Content-Type") || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	origins := r.Header.Values("Origin")
	if len(origins) > 1 || (len(origins) == 1 && origins[0] != routes.config.ExpectedOrigin) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	query, _, ok := routes.depthQuery(r, surface, required)
	if !ok {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	id := chi.URLParam(r, "deviceId")
	if !canonicalid.Valid(id) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.authorizeGET(w, r)
	if !ok {
		return
	}
	result, err := read(r.Context(), session, id, query)
	if err != nil {
		routes.writeFailure(w, err)
		return
	}
	routes.writeResult(w, result)
}

func (routes fleetDepthRoutes) readPackage(w http.ResponseWriter, r *http.Request, surface string, read func(context.Context, auth.Session, string, string, ownerread.DepthQuery) (any, error)) {
	query, extra, ok := routes.depthQuery(r, surface, map[string]bool{"kind": true, "identity": true})
	if !ok {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.authorizeGET(w, r)
	if !ok {
		return
	}
	result, err := read(r.Context(), session, extra["kind"], extra["identity"], query)
	if err != nil {
		routes.writeFailure(w, err)
		return
	}
	routes.writeResult(w, result)
}

// depthQuery has a deliberately small URL vocabulary. Every supplied value is
// singleton, non-empty, valid UTF-8, and bounded before the route authenticates
// a browser session. Required identifiers remain outside the shared query
// object so they cannot be smuggled into a cursor-bound result set.
func (routes fleetDepthRoutes) depthQuery(r *http.Request, surface string, required map[string]bool) (ownerread.DepthQuery, map[string]string, bool) {
	values := r.URL.Query()
	query := ownerread.DepthQuery{Filters: map[string]string{}}
	extra := map[string]string{}
	allowed := map[string]bool{"search": true, "sort": true, "direction": true, "cursor": true}
	for key := range required {
		allowed[key] = true
	}
	for _, filter := range depthRouteFilters(surface) {
		allowed[filter] = true
	}
	for key, entries := range values {
		if !allowed[key] || len(entries) != 1 || entries[0] == "" || !utf8.ValidString(entries[0]) || strings.ContainsRune(entries[0], '\x00') || uint64(len([]byte(entries[0]))) > routes.config.CursorUTF8Bytes {
			return ownerread.DepthQuery{}, nil, false
		}
		value := entries[0]
		switch key {
		case "search":
			query.Search = value
		case "sort":
			query.Sort = value
		case "direction":
			query.Direction = value
		case "cursor":
			query.Cursor = value
		default:
			if required[key] {
				extra[key] = value
			} else {
				query.Filters[key] = value
			}
		}
	}
	for key := range required {
		if extra[key] == "" {
			return ownerread.DepthQuery{}, nil, false
		}
	}
	if (query.Sort == "") != (query.Direction == "") {
		return ownerread.DepthQuery{}, nil, false
	}
	if err := ownerread.ValidateDepthQuery(surface, query); err != nil {
		return ownerread.DepthQuery{}, nil, false
	}
	return query, extra, true
}

func depthRouteFilters(surface string) []string {
	switch surface {
	case "inventory":
		return []string{"kind", "outdated"}
	case "inventory-history":
		return []string{"projectionOutcome", "changesComplete"}
	case "inventory-diff":
		return []string{"kind", "changeKind"}
	case "package-events":
		return []string{"changeKind"}
	case "compliance-history":
		return []string{"operation", "status", "outcome"}
	case "timeline":
		return []string{"kind"}
	default:
		return nil
	}
}

func (routes fleetDepthRoutes) authorizeGET(w http.ResponseWriter, r *http.Request) (auth.Session, bool) {
	if !ownerTransportHeader(r, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(r, "Sec-Fetch-Mode", "cors") || headerPresent(r, "Content-Type") || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, false
	}
	origins := r.Header.Values("Origin")
	if len(origins) > 1 || (len(origins) == 1 && origins[0] != routes.config.ExpectedOrigin) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, false
	}
	return routes.browser.authorizeRequest(w, r)
}

func (routes fleetDepthRoutes) writeResult(w http.ResponseWriter, result any) {
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(result); err != nil {
		writeFailure(w, FailureSet{Dependency: ownerread.ErrUnavailable})
		return
	}
	encodedBytes := uint64(encoded.Len()) // #nosec G115 -- bytes.Buffer.Len is non-negative and route bounds are below MaxInt64.
	if encodedBytes > routes.config.ResponseBytes {
		writeFailure(w, FailureSet{Dependency: ownerread.ErrUnavailable})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(encoded.Bytes())
}

func (routes fleetDepthRoutes) writeFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ownerread.ErrInvalidInput):
		writeFailure(w, FailureSet{Schema: err})
	case errors.Is(err, ownerread.ErrForbidden):
		writeFailure(w, FailureSet{Authorization: err})
	case errors.Is(err, ownerread.ErrNotFound):
		writeFailure(w, FailureSet{Resource: err})
	default:
		writeFailure(w, FailureSet{Dependency: err})
	}
}
