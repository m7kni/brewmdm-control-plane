package auditstream

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
)

//go:embed audit-stream-limits.v1.json
var limitsJSON []byte

// Limits are the stream's numeric bounds. audit-stream-limits.v1.json is their
// only source.
type Limits struct {
	// MinimumSecretBytes is the shortest HMAC signing secret accepted. A short
	// secret makes the signature guessable offline.
	MinimumSecretBytes int
	// IsolateAfterRefusals is how many consecutive refusals of the content of a
	// whole batch (400, 413, 415, 422) make the stream send its first queued
	// event on its own, to find the one the destination will not take. A
	// transient failure counts for nothing here.
	IsolateAfterRefusals int
	// SkipAfterRefusals is how many times that single event, sent on its own,
	// must be refused before it is skipped: recorded as a gap with a skip
	// receipt, so one refused event cannot block the stream for ever. The
	// count restarts when the queue head changes or any batch is accepted.
	SkipAfterRefusals int
}

// LimitsV1 reads the embedded limits file strictly.
func LimitsV1() (Limits, error) { return parseLimits(limitsJSON) }

func parseLimits(raw []byte) (Limits, error) {
	invalid := errors.New("invalid audit stream limits")
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return Limits{}, invalid
	}
	var out Limits
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return Limits{}, invalid
		}
		seen[key] = true
		var number uint64
		if decoder.Decode(&number) != nil {
			return Limits{}, invalid
		}
		switch key {
		case "formatVersion":
			if number != 1 {
				return Limits{}, invalid
			}
		case "minimumSecretBytes":
			if number < 8 || number > 512 {
				return Limits{}, invalid
			}
			out.MinimumSecretBytes = int(number) // #nosec G115 -- bounded above.
		case "isolateAfterRefusals":
			if number < 1 || number > 100 {
				return Limits{}, invalid
			}
			out.IsolateAfterRefusals = int(number) // #nosec G115 -- bounded above.
		case "skipAfterRefusals":
			if number < 1 || number > 1000 {
				return Limits{}, invalid
			}
			out.SkipAfterRefusals = int(number) // #nosec G115 -- bounded above.
		default:
			return Limits{}, invalid
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return Limits{}, invalid
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return Limits{}, invalid
	}
	for _, key := range []string{"formatVersion", "minimumSecretBytes", "isolateAfterRefusals", "skipAfterRefusals"} {
		if !seen[key] {
			return Limits{}, invalid
		}
	}
	return out, nil
}
