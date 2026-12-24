package tap

import (
	"encoding/base64"

	"github.com/m7kni/brewmdm-control-plane/internal/tapremote"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func validTapName(value string) bool {
	taps := []string{value}
	empty := []string{}
	payload := protocol.EffectivePolicyPayloadV2{
		SchemaRevision: "brewmdm.effective-policy/v2",
		Formulae:       protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open, Allowed: empty, Required: empty, Prohibited: empty},
		Casks:          protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open, Allowed: empty, Required: empty, Prohibited: empty},
		AllowedTaps:    &taps,
	}
	_, err := protocol.CanonicalizeEffectivePolicyPayloadV2(payload)
	return err == nil
}

// canonicalPublicGitRemote is the shared public tap remote contract.
func canonicalPublicGitRemote(raw string) (string, bool) { return tapremote.Canonical(raw) }

func encodeDigest(value []byte) string { return base64.RawURLEncoding.EncodeToString(value) }

func decodeDigest(value string) ([]byte, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || uint64(len(decoded)) != protocol.OperationCommandDigestBytes || encodeDigest(decoded) != value {
		return nil, ErrInvalid
	}
	return decoded, nil
}
