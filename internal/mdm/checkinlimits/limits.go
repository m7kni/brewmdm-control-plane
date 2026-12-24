// Package checkinlimits owns the check-in ingress and operation ceilings.
package checkinlimits

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"math"
	"time"
)

//go:embed checkin-limits.v1.json
var document []byte

type limits struct {
	MaximumWarningWriteMilliseconds int64 `json:"maximum_warning_write_milliseconds"`
	MaximumMessageBytes             int   `json:"maximum_message_bytes"`
	MaximumOperationSeconds         int64 `json:"maximum_operation_seconds"`
}

func decode(raw []byte) (limits, error) {
	var result limits
	// Reject duplicate keys as well as unknown fields and trailing documents.
	d := json.NewDecoder(bytes.NewReader(raw))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return result, errors.New("invalid check-in limits")
	}
	seen := map[string]bool{}
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return result, errors.New("invalid check-in limits")
		}
		seen[key] = true
		var discard json.RawMessage
		if d.Decode(&discard) != nil {
			return result, errors.New("invalid check-in limits")
		}
	}
	if _, err := d.Token(); err != nil {
		return result, err
	}
	if d.Decode(new(any)) != io.EOF {
		return result, errors.New("invalid check-in limits")
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&result); err != nil {
		return result, err
	}
	if result.MaximumMessageBytes <= 0 || result.MaximumMessageBytes == int(^uint(0)>>1) || result.MaximumOperationSeconds <= 0 || result.MaximumOperationSeconds > math.MaxInt64/int64(time.Second) {
		return result, errors.New("invalid check-in limits")
	}
	if result.MaximumWarningWriteMilliseconds <= 0 || result.MaximumWarningWriteMilliseconds >= result.MaximumOperationSeconds*1000 {
		return result, errors.New("invalid check-in warning write limit")
	}
	return result, nil
}

var configured = func() limits {
	result, err := decode(document)
	if err != nil {
		panic("invalid embedded check-in limits")
	}
	return result
}()

// MaximumMessageBytes is shared by raw-message validation and HTTP ingress.
func MaximumMessageBytes() int { return configured.MaximumMessageBytes }

// MaximumOperationDuration bounds the original CheckIn/ADE/SCEP operation,
// including preparation, held-resource waits and the outer commit.
func MaximumOperationDuration() time.Duration {
	return time.Duration(configured.MaximumOperationSeconds) * time.Second
}

// MaximumWarningWriteDuration bounds best-effort health writes on the reply path.
func MaximumWarningWriteDuration() time.Duration {
	return time.Duration(configured.MaximumWarningWriteMilliseconds) * time.Millisecond
}
