package profiles

import (
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
)

// Saved revisions and ordinary reader downloads exclude credential values,
// opaque data, embedded declarations and enrolment material. Only verified
// device dispatches have a separate admin policy in sentProfile.downloadable.
var credentialPayloadTypes = map[string]bool{
	"com.apple.mdm":             true,
	"com.apple.security.pkcs12": true,
	"com.apple.security.scep":   true,
	// ClientIdentifier is a single-use issuance code, not a key named like a credential.
	"com.apple.security.acme": true,
}

// credentialCheckedSource reports whether a delivery's profile is served on the
// credential-key rule alone: an upload (which also covers custom preferences),
// a FileVault editor save, or a compiled layer profile other than the privacy
// one, which keeps its stricter closed-shape check. The delivery and the stored
// profile must agree on the source, so reusing another origin's bytes never
// takes that origin's provenance.
func credentialCheckedSource(deliverySource, storedSource, identifier string) bool {
	if deliverySource != storedSource {
		return false
	}
	switch storedSource {
	case "raw_upload", "editor_filevault":
		return true
	case "layer_compiled":
		return identifier != LayerPPPCProfileIdentifier
	}
	return false
}

// downloadableRawProfile reports whether an uploaded profile is a plain
// unsigned profile with the stored identifier and no credential fields.
func downloadableRawProfile(raw []byte, identifier string) bool {
	profile, err := parseDownloadProfilePlist(raw)
	if err != nil || profile.identifier != identifier || len(profile.payloads) == 0 {
		return false
	}
	return !envelopeHoldsCredential(profile) && !payloadsHoldCredential(profile.payloads)
}

func envelopeHoldsCredential(profile profileContainer) bool {
	for key, value := range profile.topLevel {
		if key != "PayloadContent" && (unexportableMember("Configuration", key, value) || holdsCredential(value, "Configuration")) {
			return true
		}
	}
	return false
}

func payloadsHoldCredential(payloads []profilePayload) bool {
	for _, payload := range payloads {
		if holdsCredential(payload.value, payload.payloadType) {
			return true
		}
	}
	return false
}

// holdsCredential applies the audit export's key-name and payload-path masking
// rules (internal/auditexport/sensitive_key_rules.json), so one list decides
// what counts as a credential. Opaque members cannot be inspected that way.
// A nested dictionary inherits its payload's type unless it names its own.
func holdsCredential(value plistValue, payloadType string) bool {
	switch value.kind {
	case "dict":
		if own, ok := value.dict["PayloadType"]; ok && own.kind == "string" {
			payloadType = own.text
		}
		if credentialPayloadTypes[strings.ToLower(payloadType)] {
			return true
		}
		for key, item := range value.dict {
			// Only the closed Apple privacy policy choices are not credentials.
			if key == "Authorization" && item.kind == "string" && payloadType == privacyPayloadType && generatedPPPCValueAllowed(key, item.text) {
				continue
			}
			if unexportableMember(payloadType, key, item) || holdsCredential(item, payloadType) {
				return true
			}
		}
	case "array":
		for _, item := range value.array {
			if holdsCredential(item, payloadType) {
				return true
			}
		}
	case "data":
		// The only permitted binary member is the editor's bound public escrow
		// certificate, which its caller verifies and removes from this scan.
		return true
	}
	return false
}

func unexportableMember(payloadType, key string, value plistValue) bool {
	return auditexport.SensitivePath(payloadType, key) || auditexport.SensitiveInline(payloadType, key) ||
		auditexport.SensitiveMember(key, jsonKind(value)) || strings.EqualFold(key, "EncryptedPayloadContent")
}

func jsonKind(value plistValue) string {
	switch value.kind {
	case "true", "false":
		return auditexport.KindBoolean
	case "integer", "real":
		return auditexport.KindNumber
	case "array":
		return auditexport.KindArray
	case "dict":
		return auditexport.KindObject
	}
	return auditexport.KindString
}
