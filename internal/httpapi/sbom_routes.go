package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/sbom"
)

type SBOMService interface {
	Create(context.Context, string, sbom.Scope, sbom.Format) (sbom.Artifact, error)
	Open(context.Context, string, string) (sbom.Artifact, error)
	ExportVerifierMetadata(context.Context, string) ([]byte, error)
}

type SBOMRoutesConfig struct {
	Sessions       AuditExportSessions
	Service        SBOMService
	ExpectedOrigin string
}

func MountSBOMRoutes(router chi.Router, config *SBOMRoutesConfig) error {
	if config == nil {
		return nil
	}
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("SBOM routes require browser sessions, service, and canonical HTTPS origin")
	}
	routes := sbomRoutes{config: *config}
	router.Method(http.MethodPost, "/api/v1/sbom-artifacts", agentOperation{authz.SBOMExport, routes.create})
	router.Method(http.MethodGet, "/api/v1/sbom-artifacts/{artifactId}", agentOperation{authz.SBOMExport, routes.open})
	router.Method(http.MethodGet, "/api/v1/sbom-verifier-metadata", agentOperation{authz.SBOMVerifierMetadata, routes.verifierMetadata})
	return nil
}

type sbomRoutes struct{ config SBOMRoutesConfig }

func (routes sbomRoutes) create(writer http.ResponseWriter, request *http.Request) {
	if !exactSingletonHeader(request, "Content-Type", "application/json") ||
		!ownerTransportHeader(request, "Origin", routes.config.ExpectedOrigin) ||
		!ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") ||
		!ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, 64<<10+1))
	if err != nil || len(raw) > 64<<10 {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	var input struct {
		Format sbom.Format `json:"format"`
		Scope  sbom.Scope  `json:"scope"`
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || decoder.Decode(&struct{}{}) != io.EOF || !validSBOMRequest(input.Scope, input.Format) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, err := routes.config.Sessions.AuthorizeReportRequest(request, authz.SBOMExport)
	if err != nil {
		writeSessionFailure(writer, err)
		return
	}
	artifact, err := routes.config.Service.Create(request.Context(), session.UserID, input.Scope, input.Format)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	routes.writeArtifact(writer, http.StatusCreated, artifact)
}

func (routes sbomRoutes) open(writer http.ResponseWriter, request *http.Request) {
	artifactID := chi.URLParam(request, "artifactId")
	if !routes.validRead(request) || !canonicalid.Valid(artifactID) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, err := routes.config.Sessions.AuthorizeReportRequest(request, authz.SBOMExport)
	if err != nil {
		writeSessionFailure(writer, err)
		return
	}
	artifact, err := routes.config.Service.Open(request.Context(), session.UserID, artifactID)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	routes.writeArtifact(writer, http.StatusOK, artifact)
}

func (routes sbomRoutes) verifierMetadata(writer http.ResponseWriter, request *http.Request) {
	if !routes.validRead(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, err := routes.config.Sessions.AuthorizeReportRequest(request, authz.SBOMVerifierMetadata)
	if err != nil {
		writeSessionFailure(writer, err)
		return
	}
	content, err := routes.config.Service.ExportVerifierMetadata(request.Context(), session.UserID)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.Header().Set("Content-Disposition", `attachment; filename="brewmdm-sbom-verifier-metadata.json"`)
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(content)
}

func (routes sbomRoutes) validRead(request *http.Request) bool {
	return request != nil && len(request.URL.Query()) == 0 && !headerPresent(request, "Content-Type") &&
		!headerPresent(request, "Content-Encoding") && !headerPresent(request, "Idempotency-Key") &&
		ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") && ownerTransportHeader(request, "Sec-Fetch-Mode", "cors")
}

func (routes sbomRoutes) writeArtifact(writer http.ResponseWriter, status int, artifact sbom.Artifact) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/zip")
	writer.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="brewmdm-sbom-%s.zip"`, artifact.ID))
	writer.Header().Set("X-BrewMDM-SBOM-Artifact-ID", artifact.ID)
	writer.Header().Set("X-BrewMDM-SBOM-Document-SHA256", artifact.DocumentSHA256)
	writer.Header().Set("X-BrewMDM-SBOM-Bundle-SHA256", artifact.BundleSHA256)
	writer.Header().Set("X-BrewMDM-SBOM-Component-Count", fmt.Sprint(artifact.ComponentCount))
	writer.Header().Set("X-BrewMDM-SBOM-Maximum-Components", fmt.Sprint(artifact.MaximumComponents))
	writer.Header().Set("X-BrewMDM-SBOM-Truncated", fmt.Sprint(artifact.Truncated))
	writer.Header().Set("X-BrewMDM-SBOM-Expires-At", artifact.ExpiresAt.Format(http.TimeFormat))
	writer.WriteHeader(status)
	_, _ = writer.Write(artifact.Content)
}

func (routes sbomRoutes) failure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, auth.ErrSessionUnavailable):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, sbom.ErrInvalidInput):
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
	case errors.Is(err, sbom.ErrNotFound):
		writeFailure(writer, FailureSet{Resource: sbom.ErrNotFound})
	default:
		writeFailure(writer, FailureSet{Dependency: sbom.ErrUnavailable})
	}
}

func validSBOMRequest(scope sbom.Scope, format sbom.Format) bool {
	validFormat := format == sbom.CycloneDX17JSON || format == sbom.SPDX301JSONLD
	validScope := scope.Type == "fleet" && scope.DeviceID == "" || scope.Type == "device" && canonicalid.Valid(scope.DeviceID)
	return validFormat && validScope
}
