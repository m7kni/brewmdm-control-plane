// Package actorname projects current, explicitly sourced names only within an authorized device read.
package actorname

import (
	"context"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

// Fixed reasons Refusal returns. They name a class, never a value, so a report
// built from them cannot carry the refused text.
const (
	ReasonEmpty       = "empty"
	ReasonTooLong     = "over the length bound"
	ReasonInvalidUTF8 = "not valid UTF-8"
	ReasonPadded      = "leading or trailing whitespace"
	ReasonControl     = "control character"
	ReasonInvisible   = "invisible or bidirectional format character"
	maxRunes          = 200
)

// Invisible reports whether char is a Unicode format character, default-ignorable
// code point, or line or paragraph separator.
func Invisible(char rune) bool {
	// Unicode derives Default_Ignorable_Code_Point from Cf, Variation_Selector
	// and Other_Default_Ignorable_Code_Point with exclusions. The excluded
	// characters in Cf are still format characters, so keep all of Cf here.
	return unicode.In(char, unicode.Cf, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point, unicode.Zl, unicode.Zp)
}

// Refusal returns why name may not be stored as an actor display name, or ""
// when it may: valid UTF-8 of 1 to 200 characters, not padded with whitespace,
// with no control characters and no Invisible character.
func Refusal(name string) string {
	switch {
	case !utf8.ValidString(name):
		return ReasonInvalidUTF8
	case strings.TrimSpace(name) != name:
		return ReasonPadded
	case name == "":
		return ReasonEmpty
	case utf8.RuneCountInString(name) > maxRunes:
		return ReasonTooLong
	}
	for _, char := range name {
		switch {
		case unicode.IsControl(char):
			return ReasonControl
		case Invisible(char):
			return ReasonInvisible
		}
	}
	return ""
}

// Valid permits only bounded, trimmed, valid text without control, invisible or
// bidirectional format characters. A name typed into the console must satisfy
// it as is; a name from an identity provider goes through FromIdentityProvider
// first.
func Valid(name *string) bool {
	return name == nil || Refusal(*name) == ""
}

// FromIdentityProvider prepares optional display text received from a provider.
// It removes Invisible characters, trims any remaining padding if stripping
// changed the text, and treats an empty result as absent. It leaves bad UTF-8
// and otherwise unchanged text to the caller's validation.
func FromIdentityProvider(name *string) *string {
	if name == nil {
		return nil
	}
	if !utf8.ValidString(*name) {
		return name
	}
	stripped := strings.Map(func(char rune) rune {
		if Invisible(char) {
			return -1
		}
		return char
	}, *name)
	if stripped == *name {
		return &stripped
	}
	if stripped = strings.TrimSpace(stripped); stripped == "" {
		return nil
	}
	return &stripped
}

// Resolve never treats free-form legacy attribution as a person or derives a name from a login.
func Resolve(ctx context.Context, tx pgx.Tx, actor *string) (*string, error) {
	if actor == nil {
		return nil, nil
	}
	id, err := canonicalid.Read(*actor)
	if err != nil {
		return nil, nil
	}
	var name *string
	err = tx.QueryRow(ctx, `SELECT display_name FROM users WHERE id=$1 AND display_name_source IN ('scim', 'owner-maintained')`, id).Scan(&name)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return name, err
}
