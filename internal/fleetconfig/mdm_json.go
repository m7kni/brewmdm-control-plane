package fleetconfig

import (
	"strings"
	"unicode/utf8"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

// jsonShape selects exact identities and code requirements in fleet resources.
// The typed decoders close the wire shapes; the resource envelope binds
// exact fields to their kinds.
type jsonShape uint8

const (
	jsonGeneral jsonShape = iota
	jsonResource
	jsonEditorSpec
	jsonPPPCServices
	jsonPPPCService
	jsonPPPCEntries
	jsonPPPCEntry
	jsonEditorIdentity
	jsonPPPCRequirement
	jsonStoredPPPC
	jsonStoredServices
	jsonUploadedProfileSpec
	jsonProfileContent
)

func (s jsonShape) member(key string) jsonShape {
	switch {
	case s == jsonResource && key == "spec":
		return jsonEditorSpec
	case (s == jsonEditorSpec || s == jsonUploadedProfileSpec) && key == "mobileconfig":
		// The resource envelope reads every spec as jsonEditorSpec; the
		// resource check binds this member to the MDMProfile kind.
		return jsonProfileContent
	case s == jsonEditorSpec && key == "pppc":
		return jsonPPPCServices
	case s == jsonPPPCService && key == "entries":
		return jsonPPPCEntries
	case s == jsonEditorSpec && (key == "profileIdentifier" || key == "payloadIdentifier"),
		s == jsonPPPCEntry && (key == "Identifier" || key == "AEReceiverIdentifier"):
		return jsonEditorIdentity
	case s == jsonPPPCEntry && (key == "CodeRequirement" || key == "AEReceiverCodeRequirement"):
		return jsonPPPCRequirement
	case s == jsonStoredPPPC && key == "Services":
		return jsonStoredServices
	case s == jsonStoredServices:
		return jsonPPPCEntries // Dynamic Apple service name; checked by validPPPCServices.
	default:
		return jsonGeneral
	}
}

func (s jsonShape) element() jsonShape {
	switch s {
	case jsonPPPCServices:
		return jsonPPPCService
	case jsonPPPCEntries:
		return jsonPPPCEntry
	default:
		return jsonGeneral
	}
}

// standardBase64Rune reports whether r is in the RFC 4648 standard alphabet or
// is padding.
func standardBase64Rune(r rune) bool {
	return r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '+' || r == '/' || r == '='
}

func (s jsonShape) stringValue(value string) (string, error) {
	maximum := int(fleetBounds.GeneralStringUTF8Bytes) // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	switch s {
	case jsonProfileContent:
		// Standard base64 of one exported profile. The resource byte bound
		// is the only size limit; the kind's validator decodes it.
		if uint64(len(value)) > fleetBounds.ResourceBytes || strings.ContainsFunc(value, func(r rune) bool { return !standardBase64Rune(r) }) {
			return "", invalid()
		}
		return value, nil
	case jsonEditorIdentity:
		// The editor and PPPC keys compare exact strings. Use the existing
		// text guard only for validation, and also bound the bytes we keep.
		if _, err := text(value, maximum); err != nil || len(value) > maximum {
			return "", invalid()
		}
		return value, nil
	case jsonPPPCRequirement:
		// Fleet backs up both expressions under the same byte ceiling. The
		// serving editor still applies its own validation to each field.
		var err error
		maximum, err = adminapi.PPPCCodeRequirementUTF8BytesV1()
		if err != nil {
			return "", failure("unavailable")
		}
	default:
		return text(value, maximum)
	}
	// This is an opaque code-signing expression, not display text. Preserve
	// the original code points (including legal XML whitespace) and bound bytes
	// before any normalisation. The plist editor already refuses non-XML text.
	if len(value) > maximum || !utf8.ValidString(value) || strings.ContainsFunc(value, func(r rune) bool {
		return r < ' ' && r != '\t' && r != '\n' && r != '\r' || r == '\ufffe' || r == '\uffff'
	}) {
		return "", invalid()
	}
	return value, nil
}
