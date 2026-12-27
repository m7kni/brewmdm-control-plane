package httpapi

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher"
	"github.com/m7kni/brewmdm-protocol/go/definitionfiles"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

const (
	agentAppReportingScopePath    = "/agent/v1/app-reporting/scope"
	agentAppReportingPendingPath  = "/agent/v1/app-reporting/pending-app"
	agentAppReportingPatcherPath  = "/agent/v1/app-reporting/patcher-progress"
	agentDefinitionFilesPath      = "/agent/v1/app-reporting/definition-files"
	agentDefinitionFilesScopePath = agentDefinitionFilesPath + "/scope"
	definitionReaderHeader        = "BrewMDM-Definition-Reader"
	sharedDefinitionReader        = "shared-labels-v1"
)

// AgentAppReportingService resolves current collection scope and accepts only reporting facts.
type AgentAppReportingService interface {
	ListAppReportingScopes(context.Context, endpoint.SessionTokenDigest, uuid.UUID) (pkgcatalogue.ReportingScopePage, error)
	AcceptAppReport(context.Context, endpoint.SessionTokenDigest, string, []byte) error
	ListDefinitionFileScopes(context.Context, endpoint.SessionTokenDigest, uuid.UUID, bool) (pkgcatalogue.DefinitionFileScopePage, error)
	AcceptDefinitionFileReport(context.Context, endpoint.SessionTokenDigest, pkgcatalogue.DefinitionFileReport) error
}

// AgentAppReportingRoutesConfig binds the existing device session authority.
type AgentAppReportingRoutesConfig struct {
	Authority AgentSessionAuthorizer
	Service   AgentAppReportingService
}

// MountAgentAppReportingRoutes mounts the app scope and its two strict receipt
// families, and the separate definition file scope and receipt.
func MountAgentAppReportingRoutes(router chi.Router, config AgentAppReportingRoutesConfig) error {
	if router == nil || config.Authority == nil || config.Service == nil {
		return errors.New("app reporting authority and service are required")
	}
	routes := agentAppReportingRoutes{config}
	router.Get(agentAppReportingScopePath, routes.scope)
	router.Post(agentAppReportingPendingPath, routes.report(pkgcatalogue.ReportPendingApp))
	router.Post(agentAppReportingPatcherPath, routes.report(pkgcatalogue.ReportPatcher))
	router.Get(agentDefinitionFilesScopePath, routes.definitionScope)
	router.Post(agentDefinitionFilesPath, routes.definitionReport)
	return nil
}

type agentAppReportingRoutes struct{ AgentAppReportingRoutesConfig }

func (r agentAppReportingRoutes) authorize(w http.ResponseWriter, req *http.Request) (endpoint.SessionTokenDigest, bool) {
	raw, _, valid := agentBearerDigests(req)
	if !valid {
		agentAuthenticationFailure(w)
		return nil, false
	}
	digest := endpoint.SessionTokenDigest(raw)
	return digest, authorizeEndpointUpdateAgent(w, req, r.Authority, digest)
}

// page authorises a strict scope read and returns its cursor, uuid.Nil for the
// first page.
func (r agentAppReportingRoutes) page(w http.ResponseWriter, req *http.Request) (endpoint.SessionTokenDigest, uuid.UUID, bool) {
	token, ok := r.authorize(w, req)
	if !ok {
		return nil, uuid.Nil, false
	}
	query, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil || req.ContentLength != 0 || len(req.TransferEncoding) != 0 || headerPresent(req, "Content-Type") ||
		headerPresent(req, "Content-Encoding") || headerPresent(req, "Idempotency-Key") {
		agentSchemaFailure(w)
		return nil, uuid.Nil, false
	}
	var after uuid.UUID
	if len(query) != 0 {
		if len(query) != 1 || len(query["after"]) != 1 || !canonicalid.Valid(query.Get("after")) {
			agentSchemaFailure(w)
			return nil, uuid.Nil, false
		}
		after = uuid.MustParse(query.Get("after"))
		if after == uuid.Nil {
			agentSchemaFailure(w)
			return nil, uuid.Nil, false
		}
	}
	return token, after, true
}

func (r agentAppReportingRoutes) scope(w http.ResponseWriter, req *http.Request) {
	token, after, ok := r.page(w, req)
	if !ok {
		return
	}
	page, err := r.Service.ListAppReportingScopes(req.Context(), token, after)
	if err != nil {
		writeAppReportingFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, page)
}

// receipt authorises a strict bounded receipt and returns its bytes.
func (r agentAppReportingRoutes) receipt(w http.ResponseWriter, req *http.Request) (endpoint.SessionTokenDigest, []byte, bool) {
	token, ok := r.authorize(w, req)
	if !ok {
		return nil, nil, false
	}
	const maximum = int64(deviceauthv2.DeviceAuthenticationV2AuthenticationIngressBytes)
	if req.URL.RawQuery != "" || req.Body == nil || !exactSingletonHeader(req, "Content-Type", "application/json") ||
		headerPresent(req, "Content-Encoding") || headerPresent(req, "Idempotency-Key") || req.ContentLength > maximum {
		agentSchemaFailure(w)
		return nil, nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(req.Body, maximum+1))
	if err != nil || int64(len(raw)) > maximum {
		agentSchemaFailure(w)
		return nil, nil, false
	}
	return token, raw, true
}

func writeAppReportingResult(w http.ResponseWriter, err error) {
	if err != nil {
		writeAppReportingFailure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (r agentAppReportingRoutes) report(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		if token, raw, ok := r.receipt(w, req); ok {
			writeAppReportingResult(w, r.Service.AcceptAppReport(req.Context(), token, kind, raw))
		}
	}
}

// Older agents reject a whole page if even one path is unfamiliar. Never
// infer support from a previous request, an agent version or a partial token.
func readsSharedDefinitions(req *http.Request) bool {
	values := req.Header.Values(definitionReaderHeader)
	return len(values) == 1 && values[0] == sharedDefinitionReader
}

// definitionScope lists the fixed reviewed locations this Mac may read now.
func (r agentAppReportingRoutes) definitionScope(w http.ResponseWriter, req *http.Request) {
	token, after, ok := r.page(w, req)
	if !ok {
		return
	}
	page, err := r.Service.ListDefinitionFileScopes(req.Context(), token, after, readsSharedDefinitions(req))
	if err != nil {
		writeAppReportingFailure(w, err)
		return
	}
	out := definitionfiles.DefinitionFileScopePageV1{SchemaID: definitionfiles.DefinitionFileScopePageSchemaIDV1,
		ProtocolVersion: definitionfiles.DefinitionFilesV1FormatVersion, Scopes: make([]definitionfiles.DefinitionFileScopeV1, 0, len(page.Scopes))}
	for _, scope := range page.Scopes {
		out.Scopes = append(out.Scopes, definitionfiles.DefinitionFileScopeV1{ScopeID: scope.ScopeID.String(), ItemID: scope.ItemID.String(), AttemptID: scope.AttemptID.String(),
			Kind: scope.Kind, Root: scope.Root, Paths: scope.Paths, IssuedAt: uint64(max(scope.IssuedAt, 0))}) // #nosec G115 -- never negative.
	}
	if page.NextAfter != nil {
		next := page.NextAfter.String()
		out.NextAfter = &next
	}
	writeNoStoreJSON(w, http.StatusOK, out)
}

// definitionReport stores one reading. The service decides whether its scope
// is still current; a reading is never a verdict about the files.
func (r agentAppReportingRoutes) definitionReport(w http.ResponseWriter, req *http.Request) {
	token, raw, ok := r.receipt(w, req)
	if !ok {
		return
	}
	receipt, err := definitionfiles.DecodeDefinitionFileReceiptV1(raw)
	if err != nil {
		agentSchemaFailure(w)
		return
	}
	// The pinned decoder requires canonical identifiers and bounds the time and sizes.
	report := pkgcatalogue.DefinitionFileReport{ScopeID: uuid.MustParse(receipt.ScopeID), AttemptID: uuid.MustParse(receipt.AttemptID),
		SharedReader: readsSharedDefinitions(req),
		ObservedAt:   time.Unix(int64(receipt.ObservedAt), 0).UTC(), Files: make([]thirdpartypatcher.DefinitionFile, 0, len(receipt.Files))} // #nosec G115 -- decoder limit.
	for _, file := range receipt.Files {
		report.Files = append(report.Files, thirdpartypatcher.DefinitionFile{Path: file.Path, Size: int(file.Size), SHA256: file.SHA256}) // #nosec G115 -- decoder limit.
	}
	writeAppReportingResult(w, r.Service.AcceptDefinitionFileReport(req.Context(), token, report))
}

func writeAppReportingFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, pkgcatalogue.ErrForbidden):
		agentAuthenticationFailure(w)
	case errors.Is(err, pkgcatalogue.ErrInvalid):
		agentSchemaFailure(w)
	case errors.Is(err, pkgcatalogue.ErrReportingScope):
		writeFailure(w, FailureSet{State: err})
	default:
		writeFailure(w, FailureSet{Dependency: err})
	}
}
