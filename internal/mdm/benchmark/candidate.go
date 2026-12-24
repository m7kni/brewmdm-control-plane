package benchmark

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

// CandidateFormat is the projected-record boundary: the only shape upstream
// facts cross into BrewMDM in.
const CandidateFormat = "brewmdm.macos-security-benchmark.source.v1"

// Candidate is the closed projection of the allowed upstream facts. It is
// built from an explicit allowlist of fields, never by removing known bad
// keys from a copy of an upstream file, so it holds no titles, descriptions,
// references, check or fix bodies, payload values or other text.
type Candidate struct {
	Format   string            `json:"format"`
	Source   Source            `json:"source"`
	Baseline CandidateBaseline `json:"baseline"`
	Rules    []CandidateRule   `json:"rules"`
}

// CandidateBaseline is the selected baseline file's allowed facts: the exact
// pinned file stem, platform.os, platform.version as a version string, and
// the literal in-scope rule IDs found in profile[].rules[]. Section labels
// and ordering are not facts.
type CandidateBaseline struct {
	ID      string   `json:"id"`
	OS      string   `json:"os"`
	Version string   `json:"version"`
	Rules   []string `json:"rules"`
}

// CandidateRule is one rule file's allowed facts: its top-level id, its path
// and Git blob ID at the pinned commit, and CheckID, which is the same id as
// a locator when platforms.macOS.enforcement_info.check is present and is
// absent otherwise. The check body itself is never read.
type CandidateRule struct {
	ID      string  `json:"id"`
	Path    string  `json:"path"`
	Blob    string  `json:"blob"`
	CheckID *string `json:"checkId,omitempty"`
}

// DecodeCandidate reads one projected record. It refuses invalid UTF-8, a
// duplicated object key, an unknown field and any byte after the record,
// without echoing any of the input in the refusal.
func DecodeCandidate(raw []byte) (Candidate, error) {
	if !utf8.Valid(raw) || duplicateKeys(raw) {
		return Candidate{}, refuse(RefusedCandidateEncoding)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var candidate Candidate
	if err := decoder.Decode(&candidate); err != nil {
		return Candidate{}, refuse(RefusedCandidateEncoding)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return Candidate{}, refuse(RefusedCandidateEncoding)
	}
	if candidate.Format != CandidateFormat {
		return Candidate{}, refuse(RefusedCandidateFormat)
	}
	return candidate, nil
}

// duplicateKeys reports whether any JSON object in raw names a key twice, or
// whether raw is not a readable JSON value. encoding/json would otherwise
// keep the last duplicate silently.
func duplicateKeys(raw []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	type frame struct {
		object  bool
		keyNext bool
		seen    map[string]bool
	}
	var stack []*frame
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return false
		}
		if err != nil {
			return true
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if delimiter, ok := token.(json.Delim); ok {
			switch delimiter {
			case '{':
				if top != nil && top.object {
					top.keyNext = true
				}
				stack = append(stack, &frame{object: true, keyNext: true, seen: map[string]bool{}})
			case '[':
				if top != nil && top.object {
					top.keyNext = true
				}
				stack = append(stack, &frame{})
			default:
				stack = stack[:len(stack)-1]
			}
			continue
		}
		if top == nil || !top.object {
			continue
		}
		if top.keyNext {
			key, _ := token.(string)
			if top.seen[key] {
				return true
			}
			top.seen[key] = true
			top.keyNext = false
			continue
		}
		top.keyNext = true
	}
}
