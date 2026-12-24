package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"

	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-control-plane/internal/policyname"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type readerProjectionV1 struct {
	digest           [sha256.Size]byte
	upgradeSafety    bool
	versionCeilings  bool
	managedScripts   bool
	attributeScripts bool
	// The v9 and v11 envelopes share local-write and lock terms. Preserve
	// the exact authenticated set for the selected codec, never a union.
	v9Capabilities []string
	// The v10 envelope alone carries an evaluated group lock, for one exact set.
	groupCapabilities []string
	// The v12 envelope carries scripts, tap trust and an evaluated group lock
	// together, for one exact set.
	combinedCapabilities []string
}

func newReaderProjectionV1(set []string) (readerProjectionV1, error) {
	var reader readerProjectionV1
	var digest string
	var err error
	switch {
	case deviceauthv2.ValidLinuxFormulaReaderSetV11(set):
		// Keep all four terms in the cache identity. Ordinary v2–v4
		// envelopes carry safety, ceilings and the device lock assignment.
		digest, err = deviceauthv2.ReaderCapabilitySetDigestV11(set)
	case deviceauthv2.ValidCombinedReaderSetV10(set):
		digest, err = deviceauthv2.ReaderCapabilitySetDigestV10(set)
		reader.combinedCapabilities = slices.Clone(set)
	case deviceauthv2.ValidScriptReaderSetV9(set):
		digest, err = deviceauthv2.ReaderCapabilitySetDigestV9(set)
		reader.attributeScripts = true
		reader.v9Capabilities = slices.Clone(set)
	case deviceauthv2.ValidGroupProjectionReaderSetV8(set):
		digest, err = deviceauthv2.ReaderCapabilitySetDigestV8(set)
		reader.groupCapabilities = slices.Clone(set)
	case slices.Contains(set, deviceauthv2.LocalHomebrewWritesReaderCapabilityV1):
		if slices.Contains(set, deviceauthv2.ManagedTapTrustReaderCapabilityV1) {
			return reader, ErrPolicyUnavailable // No combined tap-trust projection.
		}
		digest, err = deviceauthv2.ReaderCapabilitySetDigestV6(set)
		reader.v9Capabilities = slices.Clone(set)
	case slices.Contains(set, protocol.VisibilityCapabilityV1):
		if !deviceauthority.AdmitsVersionLockReaderSet(set) {
			return reader, ErrPolicyUnavailable
		}
		// Authentication retains the full set. This reader cannot say whether a
		// group lock was evaluated, so only the ordinary terms participate in
		// effective cache identity.
		set = set[:len(set)-1]
		digest, err = deviceauthv2.ReaderCapabilitySetDigestV4(set)
	default:
		digest, err = deviceauthv2.ReaderCapabilitySetDigestV4(set)
	}
	if err != nil || len(digest) != hex.EncodedLen(len(reader.digest)) {
		return reader, ErrPolicyUnavailable
	}
	n, err := hex.Decode(reader.digest[:], []byte(digest))
	if err != nil || n != len(reader.digest) {
		return readerProjectionV1{}, ErrPolicyUnavailable
	}
	reader.upgradeSafety = slices.Contains(set, deviceauthv2.UpgradeSafetyReaderCapabilityV1)
	reader.versionCeilings = slices.Contains(set, deviceauthv2.VersionCeilingsEnforcementCapabilityV1)
	reader.managedScripts = slices.Contains(set, deviceauthv2.ManagedScriptsReaderCapabilityV2)
	return reader, nil
}

func projectEffectivePayloadV2(baseline policydb.PolicyBaseline, reader readerProjectionV1) (protocol.EffectivePolicyPayloadV2, []byte, error) {
	var payload protocol.EffectivePolicyPayloadV2
	if err := json.Unmarshal(baseline.CanonicalPayload, &payload); err != nil {
		return protocol.EffectivePolicyPayloadV2{}, nil, ErrPolicyUnavailable
	}
	canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV2(payload)
	if err != nil || !bytes.Equal(canonical, baseline.CanonicalPayload) {
		return protocol.EffectivePolicyPayloadV2{}, nil, ErrPolicyUnavailable
	}
	digest := sha256.Sum256(canonical)
	if !bytes.Equal(digest[:], baseline.CanonicalPayloadDigest) {
		return protocol.EffectivePolicyPayloadV2{}, nil, ErrPolicyUnavailable
	}
	// A baseline stored under other names is read under the names Homebrew
	// reports. Every other baseline keeps its bytes, so nothing is signed again.
	payload, renamed := policyname.Stored(payload)
	if withhold := !reader.upgradeSafety && payload.UpgradeSafety != nil; renamed || withhold {
		if withhold {
			payload.UpgradeSafety = nil
		}
		canonical, err = protocol.CanonicalizeEffectivePolicyPayloadV2(payload)
		if err != nil {
			return protocol.EffectivePolicyPayloadV2{}, nil, ErrPolicyUnavailable
		}
	}
	return payload, canonical, nil
}
