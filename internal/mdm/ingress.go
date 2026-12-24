// Package mdm owns the transport boundary shared by Apple MDM endpoints.
package mdm

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

const (
	CheckInPath   = "/mdm/v1/checkin"
	ConnectPath   = "/mdm/v1/connect"
	DiscoveryPath = "/MDMServiceConfig"
)

// DiscoveryConfig contains the documented service discovery URLs. A publicly
// trusted TLS deployment omits TrustProfileURL but still serves an empty anchor
// certificate array from AnchorCertsURL.
type DiscoveryConfig struct {
	EnrollmentURL   string
	AnchorCertsURL  string
	TrustProfileURL string
}

type discoveryDocument struct {
	EnrollmentURL   string `json:"dep_enrollment_url"`
	AnchorCertsURL  string `json:"dep_anchor_certs_url"`
	TrustProfileURL string `json:"trust_profile_url,omitempty"`
}

// NewDiscoveryHandler constructs the unauthenticated MDMServiceConfig handler.
// Its callers retain route ownership and must mount it only when MDM is enabled.
func NewDiscoveryHandler(config DiscoveryConfig) (http.Handler, error) {
	enrollmentURL, err := parseExactHTTPSURL(config.EnrollmentURL)
	if err != nil {
		return nil, errors.New("enrollment URL must be an exact HTTPS URL")
	}
	anchorCertsURL, err := parseExactHTTPSURL(config.AnchorCertsURL)
	if err != nil {
		return nil, errors.New("anchor certs URL must be an exact HTTPS URL")
	}
	if enrollmentURL.Host != anchorCertsURL.Host {
		return nil, errors.New("MDM discovery URLs must use one host")
	}
	if config.TrustProfileURL != "" {
		trustProfileURL, parseErr := parseExactHTTPSURL(config.TrustProfileURL)
		if parseErr != nil {
			return nil, errors.New("trust profile URL must be an exact HTTPS URL")
		}
		if enrollmentURL.Host != trustProfileURL.Host {
			return nil, errors.New("MDM discovery URLs must use one host")
		}
	}

	body, err := json.Marshal(discoveryDocument(config))
	if err != nil {
		return nil, errors.New("encode MDM service discovery document")
	}

	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		ctx, end := obs.StartStep(request.Context(), obs.SurfaceMDMServiceConfig, obs.StepDeviceRequest)
		defer end()
		request = request.WithContext(ctx)
		if request.URL.Path != DiscoveryPath || request.URL.RawQuery != "" {
			obs.RecordRefusal(ctx, obs.Refusal{Surface: obs.SurfaceMDMServiceConfig, Step: obs.StepDeviceRequest, Cause: obs.CauseServiceConfigPath, Status: http.StatusNotFound})
			http.NotFound(writer, request)
			return
		}
		if request.Method != http.MethodGet {
			obs.RecordRefusal(ctx, obs.Refusal{Surface: obs.SurfaceMDMServiceConfig, Step: obs.StepDeviceRequest, Cause: obs.CauseServiceConfigMethod, Status: http.StatusMethodNotAllowed})
			writer.Header().Set("Allow", http.MethodGet)
			http.Error(writer, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		writer.Header().Set("Cache-Control", "no-store")
		writer.Header().Set("Content-Type", "application/json; charset=utf-8")
		writer.WriteHeader(http.StatusOK)
		_, _ = writer.Write(body)
	}), nil
}

func parseExactHTTPSURL(value string) (*url.URL, error) {
	if strings.TrimSpace(value) != value || strings.ContainsAny(value, "\r\n\t") {
		return nil, errors.New("URL is not exact")
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" || parsed.String() != value {
		return nil, errors.New("URL is not exact HTTPS")
	}
	return parsed, nil
}
