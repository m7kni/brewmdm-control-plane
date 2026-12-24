// Package deliveryorigin holds the canonical HTTPS origin rule shared by the
// control plane's configuration and the asset sidecar. It is a leaf package so
// the least-privilege sidecar validates its origin without linking the control
// plane's configuration, authentication or cryptography packages.
package deliveryorigin

import (
	"errors"
	"net/url"
	"strings"
)

// Validate accepts only an exact canonical HTTPS origin and returns it with its
// hostname.
func Validate(value string) (string, string, error) {
	if strings.TrimSpace(value) != value || strings.ContainsAny(value, "\r\n\t") {
		return "", "", errors.New("origin is not canonical")
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Opaque != "" || parsed.User != nil || parsed.Host == "" || parsed.Port() == "443" || parsed.Path != "" || parsed.RawPath != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return "", "", errors.New("origin is invalid")
	}
	hostname := parsed.Hostname()
	if hostname == "" || parsed.Host != strings.ToLower(parsed.Host) || hostname != strings.ToLower(hostname) || strings.HasSuffix(hostname, ".") || parsed.String() != value {
		return "", "", errors.New("origin is not canonical")
	}
	return value, hostname, nil
}
