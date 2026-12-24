// Package builderread assembles the configuration-builder reads (BMC-0181.01
// backend gaps A2, A3 and A4) from existing MDM storage. Every read is
// identifier-, token- and key-path-shaped: no configured payload value, asset
// content or credential leaves this package. Authority stays with the caller,
// which runs these functions inside its own read-only, fleet.read transaction.
package builderread

import (
	"bytes"
	"encoding/json"
	"errors"
	"sort"
	"strings"
)

// MaximumChanges bounds one revision diff. A payload is already bounded by the
// declaration save route; the bound keeps a pathological pair from producing an
// unbounded response.
const MaximumChanges = 2048

// Change is one differing key path between two revisions of one declaration.
// Only the path and the JSON kinds on each side are reported, never a value:
// configured values stay behind the document route's fresh native Owner
// authority. Keys holds the wire keys from the payload root; Path joins them
// with "." the way the builder catalogue names fields (a wire key may itself
// contain a dot, so Keys is the unambiguous form).
type Change struct {
	Path     string   `json:"path"`
	Keys     []string `json:"keys"`
	Change   string   `json:"change"`
	FromKind *string  `json:"fromKind"`
	ToKind   *string  `json:"toKind"`
}

var errInvalidPayload = errors.New("declaration payload is not a JSON object")

// DiffPayloads compares two declaration payload objects. Objects are walked key
// by key; any other value (arrays included) is compared whole, so an array
// change is reported once at the array's own path. Results sort by path, then
// keys, and stop at MaximumChanges with truncated set.
func DiffPayloads(from, to []byte) (changes []Change, truncated bool, err error) {
	left, okLeft := decodeObject(from)
	right, okRight := decodeObject(to)
	if !okLeft || !okRight {
		return nil, false, errInvalidPayload
	}
	changes = []Change{}
	diffObjects(nil, left, right, &changes)
	sort.Slice(changes, func(i, j int) bool {
		if changes[i].Path != changes[j].Path {
			return changes[i].Path < changes[j].Path
		}
		return strings.Join(changes[i].Keys, "\x00") < strings.Join(changes[j].Keys, "\x00")
	})
	if len(changes) > MaximumChanges {
		return changes[:MaximumChanges], true, nil
	}
	return changes, false, nil
}

func decodeObject(raw []byte) (map[string]json.RawMessage, bool) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value map[string]json.RawMessage
	if err := decoder.Decode(&value); err != nil || value == nil {
		return nil, false
	}
	if decoder.More() {
		return nil, false
	}
	return value, true
}

func diffObjects(prefix []string, left, right map[string]json.RawMessage, changes *[]Change) {
	seen := map[string]struct{}{}
	for key := range left {
		seen[key] = struct{}{}
	}
	for key := range right {
		seen[key] = struct{}{}
	}
	// Sorted keys make a truncated diff a stable prefix, not a random subset.
	for _, key := range sortedKeys(seen) {
		// A pathological pair must not grow without bound: one change past the
		// maximum is enough to report truncation.
		if len(*changes) > MaximumChanges {
			return
		}
		path := append(append([]string{}, prefix...), key)
		leftValue, inLeft := left[key]
		rightValue, inRight := right[key]
		switch {
		case !inLeft:
			kind := jsonKind(rightValue)
			*changes = append(*changes, Change{Path: strings.Join(path, "."), Keys: path, Change: "added", ToKind: &kind})
		case !inRight:
			kind := jsonKind(leftValue)
			*changes = append(*changes, Change{Path: strings.Join(path, "."), Keys: path, Change: "removed", FromKind: &kind})
		default:
			leftKind, rightKind := jsonKind(leftValue), jsonKind(rightValue)
			if leftKind == "object" && rightKind == "object" {
				leftObject, okLeft := decodeObject(leftValue)
				rightObject, okRight := decodeObject(rightValue)
				if okLeft && okRight {
					diffObjects(path, leftObject, rightObject, changes)
					continue
				}
			}
			if !equalJSON(leftValue, rightValue) {
				*changes = append(*changes, Change{Path: strings.Join(path, "."), Keys: path, Change: "changed", FromKind: &leftKind, ToKind: &rightKind})
			}
		}
	}
}

func jsonKind(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "null"
	}
	switch trimmed[0] {
	case '{':
		return "object"
	case '[':
		return "array"
	case '"':
		return "string"
	case 't', 'f':
		return "boolean"
	case 'n':
		return "null"
	default:
		return "number"
	}
}

// equalJSON compares two values semantically: object key order and
// whitespace never count as a change; numbers compare by their literal.
func equalJSON(left, right json.RawMessage) bool {
	canonical := func(raw json.RawMessage) (any, bool) {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		var value any
		if err := decoder.Decode(&value); err != nil {
			return nil, false
		}
		return value, true
	}
	a, okA := canonical(left)
	b, okB := canonical(right)
	if !okA || !okB {
		return bytes.Equal(bytes.TrimSpace(left), bytes.TrimSpace(right))
	}
	encodedA, errA := json.Marshal(a)
	encodedB, errB := json.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(encodedA, encodedB)
}
