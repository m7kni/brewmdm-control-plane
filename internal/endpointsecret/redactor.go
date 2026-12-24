package endpointsecret

import (
	"bytes"
	"errors"
	"sort"
)

var RedactionMarker = []byte("[REDACTED]")

// StreamingRedactor removes exact secret values before a caller persists or
// classifies command output. It retains only the smallest suffix that may be
// the beginning of a match, so matches spanning arbitrary capture chunks are
// handled without retaining the complete output.
type StreamingRedactor struct {
	values        [][]byte
	maximum       int
	pending       []byte
	redactedBytes uint64
	closed        bool
}

func NewStreamingRedactor(values [][]byte) (*StreamingRedactor, error) {
	if len(values) == 0 {
		return nil, errors.New("at least one redaction value is required")
	}
	seen := make(map[string]struct{}, len(values))
	owned := make([][]byte, 0, len(values))
	for _, value := range values {
		if len(value) == 0 {
			return nil, errors.New("redaction values must be non-empty")
		}
		key := string(value)
		if _, duplicate := seen[key]; duplicate {
			continue
		}
		seen[key] = struct{}{}
		owned = append(owned, append([]byte(nil), value...))
	}
	sort.Slice(owned, func(i, j int) bool {
		if len(owned[i]) != len(owned[j]) {
			return len(owned[i]) > len(owned[j])
		}
		return bytes.Compare(owned[i], owned[j]) < 0
	})
	return &StreamingRedactor{values: owned, maximum: len(owned[0])}, nil
}

func (redactor *StreamingRedactor) Push(chunk []byte) []byte {
	if redactor == nil || redactor.closed || len(chunk) == 0 {
		return nil
	}
	redactor.pending = append(redactor.pending, chunk...)
	return redactor.drain(false)
}

func (redactor *StreamingRedactor) Close() []byte {
	if redactor == nil || redactor.closed {
		return nil
	}
	redactor.closed = true
	result := redactor.drain(true)
	for _, value := range redactor.values {
		clear(value)
	}
	redactor.values = nil
	return result
}

func (redactor *StreamingRedactor) RedactedBytes() uint64 {
	if redactor == nil {
		return 0
	}
	return redactor.redactedBytes
}

func (redactor *StreamingRedactor) drain(final bool) []byte {
	limit := len(redactor.pending)
	if !final {
		limit -= redactor.maximum - 1
		if limit <= 0 {
			return nil
		}
	}
	result := make([]byte, 0, limit)
	consumed := 0
	for consumed < len(redactor.pending) && (final || consumed < limit) {
		match := redactor.match(redactor.pending[consumed:])
		if match != nil {
			result = append(result, RedactionMarker...)
			redactor.redactedBytes += uint64(len(match))
			consumed += len(match)
			continue
		}
		result = append(result, redactor.pending[consumed])
		consumed++
	}
	copy(redactor.pending, redactor.pending[consumed:])
	redactor.pending = redactor.pending[:len(redactor.pending)-consumed]
	if final {
		clear(redactor.pending)
		redactor.pending = nil
	}
	return result
}

func (redactor *StreamingRedactor) match(candidate []byte) []byte {
	for _, value := range redactor.values {
		if len(candidate) >= len(value) && bytes.Equal(candidate[:len(value)], value) {
			return value
		}
	}
	return nil
}
