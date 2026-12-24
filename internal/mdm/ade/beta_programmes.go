package ade

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"
)

const betaProgrammeOperation ADEOperation = "fetch-beta-programmes"

// BetaProgrammeDisabled is Apple's explicit organisation-level beta opt-out.
// An unclassified HTTP 403 does not carry this meaning.
const betaProgrammeDisabled ADEErrorCode = "APPLE_SEED_FOR_IT_TURNED_OFF"

// BetaProgrammesDisabled distinguishes the documented opt-out from a failed
// session, expired credential or other response without a usable snapshot.
func BetaProgrammesDisabled(err error) bool {
	var e *ADEError
	return errors.As(err, &e) && e != nil && e.Operation == betaProgrammeOperation && e.HTTPStatus == http.StatusForbidden && e.Code == betaProgrammeDisabled
}

// BetaProgrammeScope is the non-secret provider identity within an ADE binding.
// Apple supplies no separate period identifier; use the exact programme title
// and normalised OS. A title change is withdrawal plus a new programme.
type BetaProgrammeScope struct {
	OS            string
	SeedingPeriod string
}

// BetaProgramme carries sensitive material for custody, not ordinary reads.
type BetaProgramme struct {
	scope BetaProgrammeScope
	token []byte
}

func (BetaProgramme) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "[ADE beta programme redacted]")
}

// Scope returns the catalogue metadata, not the token.
func (p BetaProgramme) Scope() BetaProgrammeScope { return p.scope }

// WithToken passes temporary material to the custody writer. The callback
// must not retain the slice or include it in a returned error.
func (p BetaProgramme) WithToken(use func([]byte) error) error {
	// Clear also invalidates copies of a value sharing the zeroed buffer.
	if len(p.token) == 0 || p.token[0] == 0 || use == nil {
		return failure(betaProgrammeOperation, "credential-unavailable", 0)
	}
	token := bytes.Clone(p.token)
	defer clear(token)
	return use(token)
}

// Clear wipes the owned buffer. Do not retain copies of the material.
func (p *BetaProgramme) Clear() {
	clear(p.token)
	*p = BetaProgramme{}
}

func clearBetaProgrammes(programmes []BetaProgramme) {
	for i := range programmes {
		programmes[i].Clear()
	}
}

// FetchBetaProgrammes retrieves one authoritative snapshot over the existing
// ADE session. The exact bound credential is checked under the client lock:
// a caller cannot label a concurrent rebind's response as its own. The caller
// clears each returned programme after sealing or comparing its material.
func (c *Client) FetchBetaProgrammes(ctx context.Context, expected CredentialCoordinates) ([]BetaProgramme, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cache.coordinates != expected || expected.Reference == "" || expected.Version == "" {
		return nil, failure(betaProgrammeOperation, "credential-version-mismatch", 0)
	}
	raw, err := c.request(ctx, betaProgrammeOperation, http.MethodGet, "/os-beta-enrollment/tokens", nil)
	defer clear(raw)
	if err != nil {
		return nil, err
	}
	return parseBetaProgrammes(raw)
}

func parseBetaProgrammes(raw []byte) ([]BetaProgramme, error) {
	invalid := failure(betaProgrammeOperation, "invalid-response", 0)
	document, err := object(raw)
	defer clearJSONFields(document)
	var entries []json.RawMessage
	defer func() {
		for _, entry := range entries {
			clear(entry)
		}
	}()
	if err != nil || !utf8.Valid(raw) || json.Unmarshal(document["betaEnrollmentTokens"], &entries) != nil || entries == nil {
		return nil, invalid
	}
	programmes := make([]BetaProgramme, 0, len(entries))
	seen := make(map[BetaProgrammeScope]bool, len(entries))
	for _, entry := range entries {
		programme, ok := parseBetaProgramme(entry)
		if !ok || seen[programme.scope] {
			programme.Clear()
			clearBetaProgrammes(programmes)
			return nil, invalid
		}
		seen[programme.scope] = true
		programmes = append(programmes, programme)
	}
	return programmes, nil
}

func clearJSONFields(fields map[string]json.RawMessage) {
	for _, value := range fields {
		clear(value)
	}
}

func parseBetaProgramme(entry json.RawMessage) (BetaProgramme, bool) {
	fields, err := object(entry)
	defer clearJSONFields(fields)
	var os, title, token string
	if err != nil || json.Unmarshal(fields["os"], &os) != nil || json.Unmarshal(fields["title"], &title) != nil ||
		json.Unmarshal(fields["token"], &token) != nil || title == "" || strings.TrimSpace(title) != title || strings.ContainsFunc(title, unicode.IsControl) ||
		!printable(token, maxResponseBytes) || strings.TrimSpace(token) != token {
		return BetaProgramme{}, false
	}
	switch os {
	case "OSX":
		os = "macOS" // Apple's SeedBuildToken schema uses this older name.
	case "macOS", "iOS", "tvOS", "watchOS", "visionOS", "homePodOS":
	default:
		// Unrecognised platform data is not a complete, authoritative catalogue.
		return BetaProgramme{}, false
	}
	return BetaProgramme{scope: BetaProgrammeScope{OS: os, SeedingPeriod: title}, token: []byte(token)}, true
}
