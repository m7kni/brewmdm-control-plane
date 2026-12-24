package brewconfiguration

import (
	"bytes"
	"slices"

	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// VerifyAttestationsSetting is the opt-in Homebrew setting that asks brew to
// verify bottle attestations. It requires at least v2.
const VerifyAttestationsSetting = "HOMEBREW_VERIFY_ATTESTATIONS"

// Attestation posture values. The control plane only ever knows what was
// configured; it never observes a verification, so no value says "verified".
const (
	AttestationsConfigured    = "configured"
	AttestationsNotConfigured = "not configured"
	AttestationsUnknown       = "unknown"
)

func hasVerifyAttestations(settings []protocol.BrewConfigurationSettingV1) bool {
	return slices.ContainsFunc(settings, func(s protocol.BrewConfigurationSettingV1) bool { return s.Name == VerifyAttestationsSetting })
}

// Document preserves the version and optional proxy in history and device reports.
type Document struct {
	HashRevision string                                `json:"hashRevision"`
	Revision     uint64                                `json:"revision"`
	IssuedAt     string                                `json:"issuedAt"`
	Settings     []protocol.BrewConfigurationSettingV1 `json:"settings"`
	Proxy        *protocol.BrewConfigurationProxyV3    `json:"proxy,omitempty"`
}

// EncodeDocument selects the oldest version that can carry the configuration.
func EncodeDocument(document Document) ([]byte, error) {
	if document.Proxy != nil {
		raw, err := protocol.EncodeBrewConfigurationV3(protocol.BrewConfigurationV3{HashRevision: protocol.BrewConfigurationV3HashRevision, Revision: document.Revision, IssuedAt: document.IssuedAt, Settings: document.Settings, Proxy: *document.Proxy})
		if err != nil || document.Revision == 0 || !publicProxy(*document.Proxy) {
			return nil, ErrInvalidInput
		}
		return raw, nil
	}
	if hasVerifyAttestations(document.Settings) {
		return protocol.EncodeBrewConfigurationV2(protocol.BrewConfigurationV2{HashRevision: protocol.BrewConfigurationV2HashRevision, Revision: document.Revision, IssuedAt: document.IssuedAt, Settings: document.Settings})
	}
	return protocol.EncodeBrewConfigurationV1(protocol.BrewConfigurationV1{HashRevision: protocol.BrewConfigurationV1HashRevision, Revision: document.Revision, IssuedAt: document.IssuedAt, Settings: document.Settings})
}

// DecodeDocument validates stored and reported bytes. Like the Mac reader,
// require exact v3 bytes so a receipt always identifies the delivered document.
func DecodeDocument(raw []byte) (Document, error) {
	if v, err := protocol.DecodeBrewConfigurationV1(raw); err == nil {
		return Document{HashRevision: v.HashRevision, Revision: v.Revision, IssuedAt: v.IssuedAt, Settings: v.Settings}, nil
	}
	if v, err := protocol.DecodeBrewConfigurationV2(raw); err == nil {
		return Document{HashRevision: v.HashRevision, Revision: v.Revision, IssuedAt: v.IssuedAt, Settings: v.Settings}, nil
	}
	v, err := protocol.DecodeBrewConfigurationV3(raw)
	if err != nil {
		return Document{}, err
	}
	d := Document{HashRevision: v.HashRevision, Revision: v.Revision, IssuedAt: v.IssuedAt, Settings: v.Settings, Proxy: &v.Proxy}
	canonical, err := EncodeDocument(d)
	if err != nil || !bytes.Equal(canonical, raw) {
		return Document{}, ErrInvalidInput
	}
	return d, nil
}

// AttestationPosture reports whether an effective document configures the
// attestation setting. It is configuration only, never a verification result.
func AttestationPosture(effective *Document) string {
	if effective == nil {
		return AttestationsUnknown
	}
	for _, s := range effective.Settings {
		if s.Name == VerifyAttestationsSetting {
			if on, ok := s.Value.(bool); ok && on {
				return AttestationsConfigured
			}
		}
	}
	return AttestationsNotConfigured
}
