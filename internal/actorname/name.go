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
	ReasonEmpty        = "empty"
	ReasonTooLong      = "over the length bound"
	ReasonInvalidUTF8  = "not valid UTF-8"
	ReasonPadded       = "leading or trailing whitespace"
	ReasonControl      = "control character"
	ReasonInvisible    = "invisible or bidirectional format character"
	maxRunes           = 200
	bidiEmbeddingFirst = 0x202a
	bidiEmbeddingLast  = 0x202e
	bidiIsolateFirst   = 0x2066
	bidiIsolateLast    = 0x2069
	lineSeparator      = 0x2028
	paragraphSeparator = 0x2029
	leftToRightMark    = 0x200e
	rightToLeftMark    = 0x200f
	arabicLetterMark   = 0x061c
	zeroWidthSpace     = 0x200b
	zeroWidthNonJoiner = 0x200c
	zeroWidthJoiner    = 0x200d
	wordJoiner         = 0x2060
	byteOrderMark      = 0xfeff
)

// Invisible reports whether char is an invisible or bidirectional format
// character that can make two different names look alike: the bidirectional
// embedding, override and isolate characters (U+202A-202E, U+2066-2069), the
// line and paragraph separators (U+2028, U+2029), the direction marks LRM, RLM
// and ALM (U+200E, U+200F, U+061C), the zero-width characters (U+200B, U+200C,
// U+200D, U+2060) and the byte order mark (U+FEFF).
func Invisible(char rune) bool {
	switch {
	case char >= bidiEmbeddingFirst && char <= bidiEmbeddingLast, char >= bidiIsolateFirst && char <= bidiIsolateLast:
		return true
	}
	switch char {
	case lineSeparator, paragraphSeparator, leftToRightMark, rightToLeftMark, arabicLetterMark,
		zeroWidthSpace, zeroWidthNonJoiner, zeroWidthJoiner, wordJoiner, byteOrderMark:
		return true
	}
	return false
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

// FromIdentityProvider prepares a display name received from an identity
// provider (SCIM). It removes every Invisible character instead of refusing the
// user, so a provider that decorates names still provisions. When stripping
// changed the name, the result is also trimmed of the whitespace it left at the
// edges (an invisible character next to padding, or direction marks wrapped
// around a name with spaces inside), and a name that is empty after that is
// absent: the user is accepted with no stored name, exactly as when the provider
// sends none. A name stripping did not change is left alone, so plain padding,
// control characters, bad UTF-8 and an empty string are still refused by Valid.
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
