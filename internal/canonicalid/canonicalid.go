// Package canonicalid holds the check for the identifiers BrewMDM issues and
// accepts: a UUID in its lowercase, hyphenated, 36-character form, and not all
// zero.
//
// No record of ours has the all-zero identifier. It is the Go zero value and
// several queries use it to mean "none", so a caller that accepted it would read
// an unset value as a real one.
//
// Exceptions live beside the rule or say why they do not use it:
//   - ValidPayloadUUID, below, for UUIDs that Apple profiles carry.
//   - crypto.ParseRecordIdentity also requires an RFC 9562 version and variant,
//     because the value is bound into encrypted records.
//   - mdm/profiles reads the PayloadUUID of a profile in any letter case, and
//     normaliseUUID and the profile list witness accept all zero, as above.
//   - externaldevicemetadata reads identifiers a directory service issued. It
//     normalises their spelling and accepts all zero, so that a placeholder
//     from that service does not fail a whole sync.
//   - mdm/checkin takes a watch pairing security token in any letter case.
//     The token is Apple's; all zero is still refused.
package canonicalid

import (
	"errors"

	"github.com/google/uuid"
)

// Parse returns the identifier value names, or false when value is not one.
func Parse(value string) (uuid.UUID, bool) {
	id, ok := parse(value)
	if !ok || id == uuid.Nil {
		return uuid.Nil, false
	}
	return id, true
}

// Valid reports whether value is an identifier.
func Valid(value string) bool {
	_, ok := Parse(value)
	return ok
}

// ParseOr is Parse for a caller that reports refusal as its own error.
func ParseOr(value string, refusal error) (uuid.UUID, error) {
	id, ok := Parse(value)
	if !ok {
		return uuid.Nil, refusal
	}
	return id, nil
}

// ErrNotID is what Read returns for a value that is not an identifier.
var ErrNotID = errors.New("not a canonical non-zero UUID")

// Read is Parse for a caller that carries an error on, or checks several values
// together.
func Read(value string) (uuid.UUID, error) { return ParseOr(value, ErrNotID) }

// ValidPayloadUUID reports whether value is a canonical UUID, all zero included.
// It is for the PayloadUUID of a configuration profile. Whoever wrote the
// profile chose it, profile upload accepts all zero, and a device reports the
// UUIDs of profiles BrewMDM did not install. Refusing one would hide the whole
// profile list of that device.
func ValidPayloadUUID(value string) bool {
	_, ok := parse(value)
	return ok
}

func parse(value string) (uuid.UUID, bool) {
	id, err := uuid.Parse(value)
	if err != nil || id.String() != value {
		return uuid.Nil, false
	}
	return id, true
}
