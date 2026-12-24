package setupprogress

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"time"
)

//go:embed setup-progress-limits.v1.json
var limitsJSON []byte

// Limits are the setup read's numeric bounds. setup-progress-limits.v1.json is
// their only source.
type Limits struct {
	// NoContact is how long a task may wait on a device that has not been in
	// contact before it reads no-contact instead of waiting.
	NoContact time.Duration
	// RequiredItems bounds the required software items one read evaluates.
	RequiredItems int
}

// LimitsV1 reads the embedded limits file strictly.
func LimitsV1() (Limits, error) { return parseLimits(limitsJSON) }

func parseLimits(raw []byte) (Limits, error) {
	invalid := errors.New("invalid setup progress limits")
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
		case "noContactSeconds":
			if number < 60 || number > 7*24*60*60 {
				return Limits{}, invalid
			}
			out.NoContact = time.Duration(number) * time.Second // #nosec G115 -- bounded above.
		case "requiredItems":
			if number == 0 || number > 1000 {
				return Limits{}, invalid
			}
			out.RequiredItems = int(number) // #nosec G115 -- bounded above.
		default:
			return Limits{}, invalid
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') || len(seen) != 3 {
		return Limits{}, invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return Limits{}, invalid
	}
	return out, nil
}
