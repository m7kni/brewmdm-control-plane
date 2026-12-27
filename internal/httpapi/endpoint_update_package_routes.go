package httpapi

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/update"
)

// EndpointUpdatePackageService is the frozen authority and custody seam for
// immutable endpoint-update package bytes.
type EndpointUpdatePackageService interface {
	StorePackage(context.Context, auth.Session, string, io.Reader) error
	OpenPackage(context.Context, endpoint.SessionTokenDigest, string) (update.PackageDownload, error)
}

// EndpointUpdatePackageRoutesConfig supplies the independently mountable
// browser upload and agent download adapters. The runtime owns whether and
// when this frozen seam is mounted.
type EndpointUpdatePackageRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Authority      AgentSessionAuthorizer
	Service        EndpointUpdatePackageService
	ExpectedOrigin string
}

// MountEndpointUpdatePackageRoutes registers the frozen package-transfer
// routes without wiring them into the application router.
func MountEndpointUpdatePackageRoutes(router chi.Router, config EndpointUpdatePackageRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Authority == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("endpoint update package routes require browser sessions, agent authority, package custody, and canonical HTTPS origin")
	}
	routes := endpointUpdatePackageRoutes{
		browser:   ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin},
		authority: config.Authority,
		service:   config.Service,
	}
	router.Method(http.MethodPut, "/api/v1/endpoint-update/packages/{manifestId}", agentOperation{authz.EndpointUpdateManage, routes.store})
	router.Get("/agent/v1/endpoint-update/packages/{manifestId}", routes.open)
	return nil
}

type endpointUpdatePackageRoutes struct {
	browser   ownerEnrollmentRoutes
	authority AgentSessionAuthorizer
	service   EndpointUpdatePackageService
}

func (routes endpointUpdatePackageRoutes) store(writer http.ResponseWriter, request *http.Request) {
	if !routes.validOwnerStoreRequest(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	manifestID := chi.URLParam(request, "manifestId")
	if !canonicalid.Valid(manifestID) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	// The server bounds every request body read until the caller is known. An
	// authenticated upload streams a large package at the client's pace, so lift
	// the deadline only now; every refusal above keeps it.
	_ = http.NewResponseController(writer).SetReadDeadline(time.Time{})
	if err := routes.service.StorePackage(request.Context(), session, manifestID, request.Body); err != nil {
		writeOwnerEndpointUpdateFailure(writer, err)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusNoContent)
}

func (routes endpointUpdatePackageRoutes) validOwnerStoreRequest(request *http.Request) bool {
	return request != nil && !request.URL.ForceQuery && request.URL.RawQuery == "" &&
		exactSingletonHeader(request, "Content-Type", "application/octet-stream") &&
		ownerTransportHeader(request, "Origin", routes.browser.expectedOrigin) &&
		ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") &&
		ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") &&
		!headerPresent(request, "Content-Encoding") && !headerPresent(request, "Idempotency-Key") && !headerPresent(request, "Range")
}

func (routes endpointUpdatePackageRoutes) open(writer http.ResponseWriter, request *http.Request) {
	if !routes.validAgentOpenHeaders(request) {
		agentSchemaFailure(writer)
		return
	}
	manifestID := chi.URLParam(request, "manifestId")
	if !canonicalid.Valid(manifestID) {
		agentSchemaFailure(writer)
		return
	}
	digest, _, ok := agentBearerDigests(request)
	if !ok {
		agentAuthenticationFailure(writer)
		return
	}
	if !authorizeEndpointUpdateAgent(writer, request, routes.authority, endpoint.SessionTokenDigest(digest)) {
		return
	}
	if !emptyBody(request) {
		agentSchemaFailure(writer)
		return
	}
	download, err := routes.service.OpenPackage(request.Context(), endpoint.SessionTokenDigest(digest), manifestID)
	if err != nil {
		writeAgentEndpointUpdateFailure(writer, err)
		return
	}
	routes.writeDownload(writer, download)
}

func (routes endpointUpdatePackageRoutes) validAgentOpenHeaders(request *http.Request) bool {
	return request != nil && !request.URL.ForceQuery && request.URL.RawQuery == "" &&
		!headerPresent(request, "Content-Type") && !headerPresent(request, "Content-Encoding") && !headerPresent(request, "Idempotency-Key") && !headerPresent(request, "Range")
}

func (routes endpointUpdatePackageRoutes) writeDownload(writer http.ResponseWriter, download update.PackageDownload) {
	if download.Body == nil || download.Size < 0 {
		writeFailure(writer, FailureSet{Dependency: update.ErrUnavailable})
		return
	}
	defer func() { _ = download.Body.Close() }()
	if download.Size == 0 {
		var extra [1]byte
		count, err := download.Body.Read(extra[:])
		if count != 0 || !errors.Is(err, io.EOF) {
			writeFailure(writer, FailureSet{Dependency: update.ErrUnavailable})
			return
		}
		routes.writeDownloadHeaders(writer, 0)
		return
	}

	// Keep the final byte back until EOF is proved. This retains direct
	// streaming while ensuring an overlong source cannot become a valid
	// Content-Length-delimited representation.
	routes.writeDownloadHeaders(writer, download.Size)
	if copied, err := io.CopyN(writer, download.Body, download.Size-1); err != nil || copied != download.Size-1 {
		panic(http.ErrAbortHandler)
	}
	var last [1]byte
	if _, err := io.ReadFull(download.Body, last[:]); err != nil {
		panic(http.ErrAbortHandler)
	}
	var extra [1]byte
	count, err := download.Body.Read(extra[:])
	if count != 0 || !errors.Is(err, io.EOF) {
		panic(http.ErrAbortHandler)
	}
	if _, err := writer.Write(last[:]); err != nil {
		panic(http.ErrAbortHandler)
	}
}

func (routes endpointUpdatePackageRoutes) writeDownloadHeaders(writer http.ResponseWriter, size int64) {
	writer.Header().Set("Content-Type", "application/octet-stream")
	writer.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusOK)
}
