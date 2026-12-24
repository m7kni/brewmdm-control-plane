package availabilityindex

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
)

// Statements is the derived intermediate a generator reads as ephemeral input: the per-cell
// outcome of an upstream feed that has already been verified elsewhere. It is not an upstream
// document and carries no URL, digest-to-object mapping or artifact field. A cell left out is
// unknown. Several inputs, for example one per feed, merge by identity.
type Statements struct {
	Entries []StatementEntry `json:"entries"`
}

// StatementEntry is one identity with its stated cells ("bottle", "no-bottle", "hard-refused").
type StatementEntry struct {
	Kind     Kind              `json:"kind"`
	Identity string            `json:"identity"`
	Cells    map[string]Status `json:"cells"`
}

// ParseStatements strictly decodes one input and converts it to entries.
func ParseStatements(raw []byte, limits Limits) ([]Entry, error) {
	if err := rejectDuplicateKeys(raw); err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var doc Statements
	if err := decoder.Decode(&doc); err != nil {
		return nil, invalid("statements: %v", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, invalid("data after the statements document")
	}
	entries := make([]Entry, 0, len(doc.Entries))
	for _, s := range doc.Entries {
		entry := Entry{Kind: s.Kind, Identity: s.Identity}
		for name, status := range s.Cells {
			cell, ok := CellFromName(name)
			if !ok {
				return nil, invalid("%s %s: unknown cell %q", s.Kind, s.Identity, name)
			}
			bit := uint8(1) << cell
			entry.KnownMask |= bit
			switch status {
			case StatusBottle:
				entry.BottleMask |= bit
			case StatusHardRefused:
				entry.HardRefusedMask |= bit
			case StatusNoBottle:
			default:
				return nil, invalid("%s %s: status %q is not a stated status", s.Kind, s.Identity, status)
			}
		}
		if err := validateEntry(entry, limits); err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

// MergeEntries unions the cells of identical identities across inputs. Two inputs stating the
// same cell for one identity is a conflict, even when they agree; so is a duplicate in one input.
func MergeEntries(limits Limits, lists ...[]Entry) ([]Entry, error) {
	merged := map[[2]string]Entry{}
	for _, list := range lists {
		seen := map[[2]string]bool{}
		for _, e := range list {
			key := [2]string{string(e.Kind), e.Identity}
			if seen[key] {
				return nil, invalid("duplicate identity %s %s in one input", e.Kind, e.Identity)
			}
			seen[key] = true
			if have, ok := merged[key]; ok {
				if have.KnownMask&e.KnownMask != 0 {
					return nil, invalid("conflicting statements for %s %s", e.Kind, e.Identity)
				}
				e = Entry{Kind: e.Kind, Identity: e.Identity, KnownMask: have.KnownMask | e.KnownMask,
					BottleMask: have.BottleMask | e.BottleMask, HardRefusedMask: have.HardRefusedMask | e.HardRefusedMask}
			}
			if err := validateEntry(e, limits); err != nil {
				return nil, fmt.Errorf("merge: %w", err)
			}
			merged[key] = e
		}
	}
	out := make([]Entry, 0, len(merged))
	for _, e := range merged {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return entryLess(out[i], out[j]) })
	return out, nil
}

// statementFields are the exact schema field names. encoding/json matches struct fields
// case-insensitively, so a case variant would decode as the field and could shadow or duplicate
// it; any other unknown key is refused by DisallowUnknownFields.
var statementFields = []string{"entries", "kind", "identity", "cells"}

// rejectDuplicateKeys walks the token stream and refuses a repeated key in any object at any
// depth: encoding/json would silently keep the last value and drop a statement.
func rejectDuplicateKeys(raw []byte) error {
	type container struct {
		object bool
		tokens int
		keys   map[string]bool
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	var stack []*container
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return invalid("statements: %v", err)
		}
		delim, isDelim := token.(json.Delim)
		if isDelim && (delim == '}' || delim == ']') {
			stack = stack[:len(stack)-1]
			continue
		}
		if n := len(stack); n > 0 {
			top := stack[n-1]
			if top.object && top.tokens%2 == 0 {
				key, _ := token.(string)
				for _, field := range statementFields {
					if key != field && strings.EqualFold(key, field) {
						return invalid("statements: key %q must be spelt %q", key, field)
					}
				}
				if top.keys[key] {
					return invalid("statements: duplicate object key %q", key)
				}
				top.keys[key] = true
			}
			top.tokens++
		}
		if isDelim {
			stack = append(stack, &container{object: delim == '{', keys: map[string]bool{}})
		}
	}
}
