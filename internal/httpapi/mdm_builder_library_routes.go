package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/builderread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

// Builder library reads (BMC-0181.01 backend gaps A2, A3, A4). Same authority
// and transport as the catalogue reads: a browser session with persisted
// fleet.read re-resolved in the read's own read-only transaction, CSRF on GET,
// and no body on GET. The palette search accepts its terms only in the body.
// These reads return metadata and counts, never a configured
// value or a server token (an unsalted payload digest would let a reader
// confirm a guessed value). Library group names additionally require
// persisted device-groups.read on the browser session.
const (
	mdmBuilderLibraryPath          = "/api/v1/mdm/builder/library"
	mdmBuilderLibrarySearchPath    = "/api/v1/mdm/builder/library/search"
	mdmBuilderProfileRevisionsPath = "/api/v1/mdm/builder/profiles/{profileId}/revisions"
	mdmBuilderRevisionsPath        = "/api/v1/mdm/builder/declarations/{declarationId}/revisions"
	mdmBuilderDiffPath             = "/api/v1/mdm/builder/declarations/{declarationId}/revisions/{fromRevisionId}/diff/{toRevisionId}"
	mdmBuilderDependenciesPath     = "/api/v1/mdm/builder/declarations/{declarationId}/dependencies"
)

func (routes mdmBuilderRoutes) mountLibraryReads(router chi.Router) {
	router.Method(http.MethodGet, mdmBuilderLibraryPath, agentOperation{authz.FleetRead, routes.library})
	router.Method(http.MethodPost, mdmBuilderLibrarySearchPath, agentOperation{authz.FleetRead, routes.searchLibrary})
	router.Method(http.MethodGet, mdmProfileDiffPath, agentOperation{authz.FleetRead, routes.profileDiff})
	router.Method(http.MethodGet, mdmBuilderProfileRevisionsPath, agentOperation{authz.FleetRead, routes.profileRevisions})
	router.Method(http.MethodGet, mdmBuilderRevisionsPath, agentOperation{authz.FleetRead, routes.revisions})
	router.Method(http.MethodGet, mdmBuilderDiffPath, agentOperation{authz.FleetRead, routes.diff})
	router.Method(http.MethodGet, mdmBuilderDependenciesPath, agentOperation{authz.FleetRead, routes.dependencies})
}

// serveRead applies the shared transport and session checks, then runs read
// inside the fleet.read transaction, on that transaction's bounded context,
// and maps builderread errors to statuses.
func (routes mdmBuilderRoutes) serveRead(w http.ResponseWriter, r *http.Request, read func(context.Context, pgx.Tx, time.Time, auth.Session, builderread.Scope) (any, error)) {
	if !routes.validRead(r) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	var result any
	err := routes.withScopedFleetRead(r.Context(), session, func(ctx context.Context, tx pgx.Tx, now time.Time, scope builderread.Scope) error {
		value, err := read(ctx, tx, now, session, scope)
		result = value
		return err
	})
	switch {
	case err == nil:
		writeMDMBuilderJSON(w, result)
	case errors.Is(err, errMDMBuilderReadForbidden):
		writeFailure(w, FailureSet{Authorization: err})
	case errors.Is(err, builderread.ErrInvalid):
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
	case errors.Is(err, builderread.ErrNotFound):
		writeFailure(w, FailureSet{Resource: builderread.ErrNotFound})
	default:
		writeFailure(w, FailureSet{Dependency: builderread.ErrUnavailable})
	}
}

func (routes mdmBuilderRoutes) library(w http.ResponseWriter, r *http.Request) {
	// An exact ID lets a palette link open a record outside the browse cap.
	// No free text enters this GET route or its logs.
	values, ok := closedQuery(r, nil, "configurationId")
	id := values.Get("configurationId")
	if !ok || (id != "" && !canonicalid.Valid(id)) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	readRequest := r.Clone(r.Context())
	readRequest.URL.RawQuery = ""
	routes.serveRead(w, readRequest, func(ctx context.Context, tx pgx.Tx, now time.Time, session auth.Session, scope builderread.Scope) (any, error) {
		// Keep group names under their browser capability for browse and detail.
		includeGroupNames := false
		if session.AgentGrant == nil && session.ReadGrant == nil {
			err := auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.DeviceGroupsRead)
			if err != nil && !errors.Is(err, auth.ErrSessionUnavailable) {
				return nil, err
			}
			includeGroupNames = err == nil
		}
		return builderread.ReadLibraryScoped(ctx, tx, now, includeGroupNames, id, declarative.ReadStandingAudienceTx, scope)
	})
}

var mdmLibrarySearchSchema = strictObject{fields: map[string]strictRule{"search": {kind: strictString}}, required: required("search")}

func (routes mdmBuilderRoutes) searchLibrary(w http.ResponseWriter, r *http.Request) {
	// A palette query can contain a device custodian or user name. Keep it out
	// of the request URL even when this source does not find a configuration.
	if !routes.browser.validSchemaRequest(r) || r.URL.RawQuery != "" || r.URL.ForceQuery || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.browser.strictBody(w, r, mdmLibrarySearchSchema)
	if !ok {
		return
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		writeFailure(w, FailureSet{Dependency: builderread.ErrUnavailable})
		return
	}
	var raw string
	if json.Unmarshal(fields["search"], &raw) != nil || !validMetadataSearch(raw, limits.CursorUTF8Bytes) || strings.TrimSpace(raw) == "" {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	var result builderread.SearchPage
	err = routes.withScopedFleetRead(r.Context(), session, func(ctx context.Context, tx pgx.Tx, _ time.Time, scope builderread.Scope) error {
		var err error
		result, err = builderread.SearchLibraryScoped(ctx, tx, strings.TrimSpace(raw), limits.PageItems, scope, declarative.ReadStandingAudienceTx)
		return err
	})
	switch {
	case err == nil:
		writeMDMBuilderJSON(w, result)
	case errors.Is(err, errMDMBuilderReadForbidden):
		writeFailure(w, FailureSet{Authorization: err})
	default:
		writeFailure(w, FailureSet{Dependency: builderread.ErrUnavailable})
	}
}

func revisionPageRequest(r *http.Request) (*http.Request, string, bool) {
	const parameter = "beforeRevisionId"
	values, ok := closedQuery(r, nil, parameter)
	before := values.Get(parameter)
	if !ok || values.Has(parameter) && !canonicalid.Valid(before) {
		return r, "", false
	}
	request := r.Clone(r.Context())
	request.URL.RawQuery = ""
	return request, before, true
}

func (routes mdmBuilderRoutes) profileRevisions(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "profileId")
	request, before, valid := revisionPageRequest(r)
	if !valid || !canonicalid.Valid(id) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	routes.serveRead(w, request, func(ctx context.Context, tx pgx.Tx, _ time.Time, _ auth.Session, scope builderread.Scope) (any, error) {
		return builderread.ReadProfileRevisionPageScoped(ctx, tx, id, before, scope)
	})
}

func (routes mdmBuilderRoutes) revisions(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "declarationId")
	request, before, valid := revisionPageRequest(r)
	if !valid || !canonicalid.Valid(id) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	routes.serveRead(w, request, func(ctx context.Context, tx pgx.Tx, _ time.Time, _ auth.Session, _ builderread.Scope) (any, error) {
		return builderread.ReadRevisionPage(ctx, tx, id, before)
	})
}

func (routes mdmBuilderRoutes) diff(w http.ResponseWriter, r *http.Request) {
	id, from, to := chi.URLParam(r, "declarationId"), chi.URLParam(r, "fromRevisionId"), chi.URLParam(r, "toRevisionId")
	if !canonicalid.Valid(id) || !canonicalid.Valid(from) || !canonicalid.Valid(to) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	routes.serveRead(w, r, func(ctx context.Context, tx pgx.Tx, _ time.Time, _ auth.Session, _ builderread.Scope) (any, error) {
		return builderread.ReadDiff(ctx, tx, id, from, to)
	})
}

func (routes mdmBuilderRoutes) dependencies(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "declarationId")
	if !canonicalid.Valid(id) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	routes.serveRead(w, r, func(ctx context.Context, tx pgx.Tx, _ time.Time, _ auth.Session, _ builderread.Scope) (any, error) {
		return builderread.ReadDependencies(ctx, tx, id)
	})
}

func (routes mdmBuilderRoutes) profileDiff(w http.ResponseWriter, r *http.Request) {
	id, from, to := chi.URLParam(r, "profileId"), chi.URLParam(r, "fromRevisionId"), chi.URLParam(r, "toRevisionId")
	if !canonicalid.Valid(id) || !canonicalid.Valid(from) || !canonicalid.Valid(to) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	routes.serveRead(w, r, func(ctx context.Context, tx pgx.Tx, _ time.Time, _ auth.Session, scope builderread.Scope) (any, error) {
		limit, err := routes.responseBytes()
		if err != nil {
			return nil, err
		}
		return builderread.ReadProfileDiff(ctx, tx, id, from, to, scope, limit)
	})
}
