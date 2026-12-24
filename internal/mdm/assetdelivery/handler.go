// Package assetdelivery implements the device-only DDM asset endpoint.
package assetdelivery

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

const (
	assetPathPrefix       = "/mdm/v1/assets/"
	certificateHeader     = "X-Forwarded-Tls-Client-Cert"
	maximumCertificatePEM = 16384
)

var (
	// ErrRefused means the request is not authorised. It is intentionally
	// indistinguishable from all other policy refusals at the HTTP boundary.
	ErrRefused = errors.New("asset request refused")
	// ErrUnavailable means authorisation or stored-triple verification cannot
	// complete safely.
	ErrUnavailable = errors.New("asset delivery unavailable")
)

// Repository obtains an already verified declaration asset for the exact
// certificate DER and declaration id. It must return ErrRefused for zero or
// ambiguous authorisation rows and ErrUnavailable for dependency failures or
// an invalid stored asset triple.
type Repository interface {
	Asset(context.Context, uuid.UUID, []byte, [sha256.Size]byte) (declarative.Asset, error)
}

// Handler exposes no router fallback: every request is either a refusal, an
// unavailable dependency, or a fully authorised asset response.
type Handler struct {
	repository Repository
	telemetry  *Telemetry
}

func NewHandler(repository Repository) *Handler { return &Handler{repository: repository} }

// Telemetry retains the closed HTTP outcome counter and log. The shared
// recorder adds bounded server-side refusal causes, never request material.
type Telemetry struct {
	logger   *slog.Logger
	version  string
	requests metric.Int64Counter
}

func NewTelemetry(logger *slog.Logger, version string, meters metric.MeterProvider, traces trace.TracerProvider) (*Telemetry, error) {
	if logger == nil || version == "" || meters == nil || traces == nil {
		return nil, errors.New("complete asset telemetry configuration is required")
	}
	requests, err := meters.Meter("github.com/m7kni/brewmdm-control-plane/internal/mdm/assetdelivery").Int64Counter("brewmdm.mdm.asset.requests", metric.WithUnit("{request}"))
	if err != nil {
		return nil, errors.New("create asset request counter")
	}
	return &Telemetry{logger: logger, version: version, requests: requests}, nil
}

func NewHandlerWithTelemetry(repository Repository, telemetry *Telemetry) *Handler {
	return &Handler{repository: repository, telemetry: telemetry}
}

func (handler *Handler) record(ctx context.Context, status int, cause obs.Cause) {
	if cause != "" {
		obs.RecordRefusal(ctx, obs.Refusal{Surface: obs.SurfaceMDMAsset, Step: obs.StepDeviceRequest, Cause: cause, Status: obs.StatusCode(status)})
	}
	if handler == nil || handler.telemetry == nil {
		return
	}
	outcome := strconv.Itoa(status)
	handler.telemetry.logger.InfoContext(ctx, "brewmdm.mdm.asset.request", "service.name", "brewmdm-mdm-assets", "service.version", handler.telemetry.version, "http.outcome", outcome)
	attrs := []attribute.KeyValue{attribute.String("http.outcome", outcome)}
	handler.telemetry.requests.Add(ctx, 1, metric.WithAttributes(attrs...))
}

func (handler *Handler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if request != nil {
		ctx := request.Context()
		if handler != nil && handler.telemetry != nil {
			ctx = obs.WithLogger(ctx, handler.telemetry.logger)
		}
		ctx, end := obs.StartStep(ctx, obs.SurfaceMDMAsset, obs.StepDeviceRequest)
		defer end()
		request = request.WithContext(ctx)
	}
	if request == nil || invalidHeaderNames(request.Header) {
		writeRefusal(writer, http.StatusBadRequest)
		if request != nil {
			handler.record(request.Context(), http.StatusBadRequest, obs.CauseAssetRequest)
		}
		return
	}
	der, digest, ok := forwardedCertificate(request.Header)
	if !ok {
		writeRefusal(writer, http.StatusBadRequest)
		handler.record(request.Context(), http.StatusBadRequest, obs.CauseAssetRequest)
		return
	}
	declarationID, ok := assetRequestID(request)
	if !ok {
		writeRefusal(writer, http.StatusBadRequest)
		handler.record(request.Context(), http.StatusBadRequest, obs.CauseAssetRequest)
		return
	}
	if handler == nil || handler.repository == nil {
		writeRefusal(writer, http.StatusServiceUnavailable)
		handler.record(request.Context(), http.StatusServiceUnavailable, obs.CauseAssetUnavailable)
		return
	}
	asset, err := handler.repository.Asset(request.Context(), declarationID, der, digest)
	if err != nil {
		if errors.Is(err, ErrRefused) {
			writeRefusal(writer, http.StatusBadRequest)
			handler.record(request.Context(), http.StatusBadRequest, obs.CauseAssetUnclassified)
		} else {
			writeRefusal(writer, http.StatusServiceUnavailable)
			handler.record(request.Context(), http.StatusServiceUnavailable, obs.CauseAssetUnavailable)
		}
		return
	}
	if asset.ContentType == "" || asset.Length != int64(len(asset.Bytes)) {
		writeRefusal(writer, http.StatusServiceUnavailable)
		handler.record(request.Context(), http.StatusServiceUnavailable, obs.CauseAssetUnavailable)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", asset.ContentType)
	writer.Header().Set("Content-Length", int64String(asset.Length))
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(asset.Bytes)
	handler.record(request.Context(), http.StatusOK, "")
}

func invalidHeaderNames(headers http.Header) bool {
	for key := range headers {
		if key == "" {
			return true
		}
		for _, character := range key {
			if !validHeaderNameCharacter(character) {
				return true
			}
		}
	}
	return false
}

func validHeaderNameCharacter(character rune) bool {
	switch {
	case character >= 'A' && character <= 'Z':
		return true
	case character >= 'a' && character <= 'z':
		return true
	case character >= '0' && character <= '9':
		return true
	default:
		return character == '-'
	}
}

func forwardedCertificate(headers http.Header) ([]byte, [sha256.Size]byte, bool) {
	values := headers.Values(certificateHeader)
	if len(values) != 1 || values[0] == "" || len(values[0]) > maximumCertificatePEM {
		return nil, [sha256.Size]byte{}, false
	}
	first, _, _ := strings.Cut(values[0], ",")
	der, err := base64.StdEncoding.Strict().DecodeString(first)
	if err != nil {
		return nil, [sha256.Size]byte{}, false
	}
	if _, err := x509.ParseCertificate(der); err != nil {
		return nil, [sha256.Size]byte{}, false
	}
	digest := sha256.Sum256(der)
	return der, digest, true
}

func assetRequestID(request *http.Request) (uuid.UUID, bool) {
	if request.Method != http.MethodGet || request.URL == nil || request.URL.User != nil || request.URL.RawQuery != "" || request.URL.Fragment != "" || request.URL.RawPath != "" || request.URL.ForceQuery || hasBody(request.Body) {
		return uuid.Nil, false
	}
	segment, found := strings.CutPrefix(request.URL.Path, assetPathPrefix)
	if !found || segment == "" || strings.Contains(segment, "/") {
		return uuid.Nil, false
	}
	parsed, err := canonicalid.Read(segment)
	if err != nil {
		return uuid.Nil, false
	}
	return parsed, true
}

func hasBody(body io.ReadCloser) bool {
	if body == nil || body == http.NoBody {
		return false
	}
	var byteBuffer [1]byte
	count, _ := body.Read(byteBuffer[:])
	return count != 0
}

func writeRefusal(writer http.ResponseWriter, status int) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Length", "0")
	writer.WriteHeader(status)
}

func int64String(value int64) string {
	return strconv.FormatInt(value, 10)
}
