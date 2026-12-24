// Package authenticatemessage validates raw ADE device identity claims.
// It grants no signer, lineage, serial correspondence or lifecycle authority.
package authenticatemessage

import (
	"bytes"
	"errors"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkinlimits"
)

// ErrInvalid deliberately contains no request bytes, field values or parser errors.
var ErrInvalid = errors.New("invalid Authenticate message")

// Identity contains only the raw message's validated device identity claims.
// SerialNumber is nil ONLY for an absent key. A present empty or malformed
// serial causes Decode to fail, never to return an absent observation.
// Callers must still compare a present serial with immutable lineage provenance
// and check any pre-existing observed serial before authorizing mutations.
type Identity struct {
	UDID         string
	SerialNumber *string
}

type scalar struct {
	kind string
	text string
}

// Decode accepts XML or binary plist bytes under the SAME ceiling as check-in
// ingress. It requires exactly Authenticate and a plain device UDID exactly
// equal to expectedUDID (the caller's claimed lineage UDID), with no trimming or
// case folding. Success is syntax/correspondence validation, not authentication.
// Unknown Apple extension fields are validated as plist values, then discarded.
func Decode(body []byte, expectedUDID string) (Identity, error) {
	return decodeIdentity(body, expectedUDID, "Authenticate")
}

// DecodeTokenUpdate checks the signed device identity for refusal reporting.
// It supplies no token or authority to activate a device.
func DecodeTokenUpdate(body []byte, expectedUDID string) (Identity, error) {
	return decodeIdentity(body, expectedUDID, "TokenUpdate")
}

func decodeIdentity(body []byte, expectedUDID, messageType string) (Identity, error) {
	if len(body) == 0 || len(body) > checkinlimits.MaximumMessageBytes() || !exactIdentifier(expectedUDID) {
		return Identity{}, ErrInvalid
	}
	var fields map[string]scalar
	var err error
	if bytes.HasPrefix(body, []byte("bplist")) {
		fields, err = decodeBinary(body)
	} else {
		fields, err = decodeXML(body)
	}
	if err != nil {
		return Identity{}, ErrInvalid
	}
	if fields["MessageType"] != (scalar{kind: "string", text: messageType}) {
		return Identity{}, ErrInvalid
	}
	udid := fields["UDID"]
	if udid.kind != "string" || udid.text != expectedUDID {
		return Identity{}, ErrInvalid
	}
	for _, key := range []string{"EnrollmentID", "EnrollmentUserID", "UserID", "UserShortName", "UserLongName"} {
		if _, present := fields[key]; present {
			return Identity{}, ErrInvalid
		}
	}
	result := Identity{UDID: udid.text}
	if serial, present := fields["SerialNumber"]; present {
		if serial.kind != "string" || !exactIdentifier(serial.text) {
			return Identity{}, ErrInvalid
		}
		result.SerialNumber = &serial.text
	}
	return result, nil
}

// Same exact printable, non-whitespace ASCII claim syntax used by the frozen
// bridge. No new per-string numeric policy is introduced; ingress bounds bytes.
func exactIdentifier(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '!' || s[i] > '~' {
			return false
		}
	}
	return true
}
