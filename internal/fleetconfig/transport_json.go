package fleetconfig

import (
	"bytes"
	"encoding/json"
	"io"
	"slices"
	"unicode/utf8"
)

// decodePlanEnvelope reads only the fixed transport grammar, not domain JSON.
// A padded base64 field may exceed the domain parser's general text bound.
// No domain bound is relaxed: decoded bytes still go through the normal Codec.
// Exact field tokens and required-field sets close duplicate/case-folded keys;
// fixed nesting closes depth; shared surrogate validation closes lossy decoding.
func decodePlanEnvelope(raw []byte) (PlanRequest, error) {
	request, _, err := decodeEnvelope(raw, nil)
	return request, err
}

// decodeEnvelope adds only the named closed string members, each a bounded
// general string; every other member remains an error exactly as for plan.
func decodeEnvelope(raw []byte, extra []string) (PlanRequest, map[string]string, error) {
	if !boundsAvailable() {
		return PlanRequest{}, nil, failure("unavailable")
	}
	if uint64(len(raw)) > fleetBounds.TransportBytes || !utf8.Valid(raw) || !validSurrogates(raw) {
		return PlanRequest{}, nil, invalid()
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if !transportDelimiter(decoder, '{') {
		return PlanRequest{}, nil, invalid()
	}
	request := PlanRequest{}
	values := map[string]string{}
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return PlanRequest{}, nil, invalid()
		}
		seen[key] = true
		switch key {
		case "root":
			file, err := decodeTransportFile(decoder)
			if err != nil {
				return PlanRequest{}, nil, err
			}
			request.Root = file
		case "files":
			if !transportDelimiter(decoder, '[') {
				return PlanRequest{}, nil, invalid()
			}
			request.Files = []TransportFile{}
			for decoder.More() {
				if uint64(len(request.Files)) >= fleetBounds.ResourceFiles {
					return PlanRequest{}, nil, invalid()
				}
				file, err := decodeTransportFile(decoder)
				if err != nil {
					return PlanRequest{}, nil, err
				}
				request.Files = append(request.Files, file)
			}
			if !transportDelimiter(decoder, ']') {
				return PlanRequest{}, nil, invalid()
			}
		default:
			if !slices.Contains(extra, key) {
				return PlanRequest{}, nil, invalid()
			}
			token, err := decoder.Token()
			value, ok := token.(string)
			if err != nil || !ok {
				return PlanRequest{}, nil, invalid()
			}
			if _, err := text(value, int(fleetBounds.GeneralStringUTF8Bytes)); err != nil { // #nosec G115 -- limits authorities reject values at or above MaxInt64.
				return PlanRequest{}, nil, invalid()
			}
			values[key] = value
		}
	}
	if !seen["root"] || !seen["files"] || !transportDelimiter(decoder, '}') {
		return PlanRequest{}, nil, invalid()
	}
	for _, key := range extra {
		if !seen[key] {
			return PlanRequest{}, nil, invalid()
		}
	}
	if _, err := decoder.Token(); err != io.EOF {
		return PlanRequest{}, nil, invalid()
	}
	return request, values, nil
}
func decodeTransportFile(decoder *json.Decoder) (TransportFile, error) {
	if !transportDelimiter(decoder, '{') {
		return TransportFile{}, invalid()
	}
	file := TransportFile{}
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return TransportFile{}, invalid()
		}
		seen[key] = true
		token, err = decoder.Token()
		value, ok := token.(string)
		if err != nil || !ok {
			return TransportFile{}, invalid()
		}
		switch key {
		case "path":
			if _, err := text(value, int(fleetBounds.GeneralStringUTF8Bytes)); err != nil { // #nosec G115 -- limits authorities reject values at or above MaxInt64.
				return TransportFile{}, invalid()
			}
			file.Path = value
		case "contentBase64":
			if len(value) > fleetBounds.FileBase64Bytes() {
				return TransportFile{}, invalid()
			}
			file.ContentBase64 = value
		default:
			return TransportFile{}, invalid()
		}
	}
	if !seen["path"] || !seen["contentBase64"] || !transportDelimiter(decoder, '}') {
		return TransportFile{}, invalid()
	}
	return file, nil
}
func transportDelimiter(decoder *json.Decoder, want json.Delim) bool {
	token, err := decoder.Token()
	delimiter, ok := token.(json.Delim)
	return err == nil && ok && delimiter == want
}
