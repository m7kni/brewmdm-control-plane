package fleetclient

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

var ownershipKey = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$`)
var ownershipRevision = regexp.MustCompile(`^[0-9a-f]+$`)

// Ownership is a frozen three-field error contract. Do not extract arbitrary
// reflected fields from an error body, even when its error code looks familiar.
func ownershipFailure(response *http.Response, data []byte) (string, string, bool) {
	if response.StatusCode != 409 || response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Cache-Control") != "no-store" {
		return "", "", false
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return "", "", false
	}
	fields := map[string]string{}
	for decoder.More() {
		token, err = decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return "", "", false
		}
		if _, exists := fields[key]; exists {
			return "", "", false
		}
		if key != "error" && key != "resourceKey" && key != "sourceRevision" {
			return "", "", false
		}
		token, err = decoder.Token()
		value, ok := token.(string)
		if err != nil || !ok {
			return "", "", false
		}
		fields[key] = value
	}
	token, err = decoder.Token()
	if err != nil || token != json.Delim('}') || len(fields) != 3 {
		return "", "", false
	}
	if _, err = decoder.Token(); !errors.Is(err, io.EOF) {
		return "", "", false
	}
	bounds, err := adminapi.FleetConfigLimitsV1()
	if err != nil {
		return "", "", false
	}
	key, revision := fields["resourceKey"], fields["sourceRevision"]
	if fields["error"] != "code-owned" || !ownershipKey.MatchString(key) || uint64(len(key)) > bounds.ResourceKeyASCIIBytes || !ownershipRevision.MatchString(revision) || uint64(len(revision)) != bounds.SourceRevisionHexBytes {
		return "", "", false
	}
	return key, revision, true
}

// MarshalJSON keeps machine output ASCII too, preventing bidi and display
// controls from changing terminal rendering while preserving decoded values.
func (e APIError) MarshalJSON() ([]byte, error) {
	fields := map[string]any{"status": e.Status, "error": e.Code, "requiredScope": e.Scope, "retryAfter": e.RetryAfter, "resourceKey": e.ResourceKey, "sourceRevision": e.SourceRevision}
	if e.Cause != "" {
		fields["cause"] = e.Cause
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	var out strings.Builder
	for _, r := range string(raw) {
		if r <= 127 {
			out.WriteRune(r)
			continue
		}
		units := []rune{r}
		if r > 0xffff {
			a, b := utf16.EncodeRune(r)
			units = []rune{a, b}
		}
		for _, unit := range units {
			value := strconv.FormatInt(int64(unit), 16)
			out.WriteString(`\u`)
			out.WriteString(strings.Repeat("0", 4-len(value)))
			out.WriteString(value)
		}
	}
	return []byte(out.String()), nil
}
