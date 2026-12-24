// Package profiledelivery implements the device-only immutable profile endpoint.
package profiledelivery

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

const (
	profilePathPrefix     = "/mdm/v1/profiles/"
	certificateHeader     = "X-Forwarded-Tls-Client-Cert"
	maximumCertificateDER = 16384
	profileContentType    = "application/x-apple-aspen-config"
)

var (
	ErrRefused     = errors.New("profile request refused")
	ErrUnavailable = errors.New("profile delivery unavailable")
)

type Profile struct {
	Bytes        []byte
	Length       int64
	SHA256       [sha256.Size]byte
	XMLReference bool // The matched asset revision declares application/xml.
}

type Repository interface {
	Profile(context.Context, uuid.UUID, []byte, [sha256.Size]byte) (Profile, error)
}

type Handler struct{ repository Repository }

func NewHandler(repository Repository) *Handler { return &Handler{repository: repository} }

func (handler *Handler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if request == nil || invalidHeaderNames(request.Header) {
		writeRefusal(writer, http.StatusBadRequest)
		return
	}
	der, digest, ok := forwardedCertificate(request.Header)
	if !ok {
		writeRefusal(writer, http.StatusBadRequest)
		return
	}
	profileID, ok := profileRequestID(request)
	if !ok {
		writeRefusal(writer, http.StatusBadRequest)
		return
	}
	if handler == nil || handler.repository == nil {
		writeRefusal(writer, http.StatusServiceUnavailable)
		return
	}
	profile, err := handler.repository.Profile(request.Context(), profileID, der, digest)
	if err != nil {
		if errors.Is(err, ErrRefused) {
			writeRefusal(writer, http.StatusBadRequest)
		} else {
			writeRefusal(writer, http.StatusServiceUnavailable)
		}
		return
	}
	if profile.Length != int64(len(profile.Bytes)) || sha256.Sum256(profile.Bytes) != profile.SHA256 {
		writeRefusal(writer, http.StatusServiceUnavailable)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	contentType := profileContentType
	if profile.XMLReference {
		contentType = "application/xml"
	}
	writer.Header().Set("Content-Type", contentType)
	writer.Header().Set("Content-Length", strconv.FormatInt(profile.Length, 10))
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(profile.Bytes)
}

func profileRequestID(request *http.Request) (uuid.UUID, bool) {
	if request.Method != http.MethodGet || request.URL == nil || request.URL.User != nil || request.URL.RawQuery != "" || request.URL.Fragment != "" || request.URL.RawPath != "" || request.URL.ForceQuery || hasBody(request.Body) {
		return uuid.Nil, false
	}
	segment, found := strings.CutPrefix(request.URL.Path, profilePathPrefix)
	if !found || segment == "" || strings.Contains(segment, "/") {
		return uuid.Nil, false
	}
	parsed, err := canonicalid.Read(segment)
	return parsed, err == nil
}

func forwardedCertificate(headers http.Header) ([]byte, [sha256.Size]byte, bool) {
	values := headers.Values(certificateHeader)
	if len(values) != 1 || values[0] == "" || len(values[0]) > maximumCertificateDER*2 {
		return nil, [sha256.Size]byte{}, false
	}
	first, _, _ := strings.Cut(values[0], ",")
	der, err := base64.StdEncoding.Strict().DecodeString(first)
	if err != nil || len(der) == 0 || len(der) > maximumCertificateDER {
		return nil, [sha256.Size]byte{}, false
	}
	if _, err := x509.ParseCertificate(der); err != nil {
		return nil, [sha256.Size]byte{}, false
	}
	return der, sha256.Sum256(der), true
}

func invalidHeaderNames(headers http.Header) bool {
	for key := range headers {
		if key == "" {
			return true
		}
		// Match the asset handler's rule at the shared mTLS boundary.
		// Reject header spellings proxies could collapse onto the certificate.
		for _, c := range key {
			valid := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-'
			if !valid {
				return true
			}
		}
	}
	return false
}

func hasBody(body io.ReadCloser) bool {
	if body == nil || body == http.NoBody {
		return false
	}
	var one [1]byte
	count, _ := body.Read(one[:])
	return count != 0
}

func writeRefusal(writer http.ResponseWriter, status int) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Length", "0")
	writer.WriteHeader(status)
}
