// Package tapremote holds the public tap remote contract: the exact
// no-credential HTTPS Git remote a tap operation or managed tap trust may name.
// It is a leaf so policy producers can share the verdict without the tap
// operation store.
package tapremote

import (
	"net"
	"net/url"
	"strings"
	"unicode"
)

// Canonical enforces the frozen no-credential public transport shape. It
// rejects rather than normalises so the authored bytes are the bytes later
// bound into a request or signed policy and checked after execution. The
// shared verdict corpus is internal/tap/testdata/tap-public-remotes.v1.json.
func Canonical(raw string) (string, bool) {
	if raw == "" || strings.ContainsAny(raw, "\\\x00\r\n\t") {
		return "", false
	}
	for _, r := range raw {
		if unicode.IsSpace(r) || r > unicode.MaxASCII {
			return "", false
		}
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Opaque != "" || parsed.User != nil || parsed.Host == "" || parsed.Port() != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return "", false
	}
	host := parsed.Hostname()
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") || host != strings.ToLower(host) || strings.HasSuffix(host, ".") || net.ParseIP(host) != nil || !validDNSName(host) {
		return "", false
	}
	if parsed.RawPath != "" || parsed.Path == "" || parsed.Path == "/" || !strings.HasPrefix(parsed.Path, "/") || strings.Contains(parsed.Path, "//") || strings.Contains(parsed.Path, "\\") {
		return "", false
	}
	for _, segment := range strings.Split(strings.TrimPrefix(parsed.Path, "/"), "/") {
		if segment == "" || segment == "." || segment == ".." {
			return "", false
		}
	}
	if parsed.String() != raw {
		return "", false
	}
	return raw, true
}

func validDNSName(value string) bool {
	labels := strings.Split(value, ".")
	if len(labels) < 2 || strings.HasSuffix(value, ".local") {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || !asciiLetterOrDigit(label[0]) || !asciiLetterOrDigit(label[len(label)-1]) {
			return false
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
				return false
			}
		}
	}
	return true
}

func asciiLetterOrDigit(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= '0' && value <= '9'
}
