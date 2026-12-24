package upgradesafety

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	runtime "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// A Mac whose policy arrives as v10 (group version locks), v11 (expiring
// scripts) or v12 (both, with tap trust) binds its upgrade-safety entry as a v9 one does.
func TestSignedUpgradeSafetyEntryReadsReaderPolicies(t *testing.T) {
	const instance, device = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	open := runtime.EffectivePolicySectionV2{Admission: runtime.EffectivePolicyAdmissionV2Open, Allowed: []string{}, Required: []string{}, Prohibited: []string{}}
	safety := &runtime.EffectivePolicyBundleV2UpgradeSafety{
		QuietHours: runtime.EffectivePolicyBundleV2UpgradeSafetyQuietHours{StartMinute: 60, EndMinute: 120, TimeZone: "Europe/London"},
		Packages: []runtime.EffectivePolicyBundleV2UpgradeSafetyPackage{{
			Package:       runtime.EffectivePolicyBundleV2PackageReference{Kind: runtime.EffectivePolicyBundleV2PackageReferenceKindFormula, Identity: "homebrew/core/hello"},
			TargetVersion: "2.12.3", UpgradeRequirementID: "33333333-3333-4333-8333-333333333333",
			BlockingBehavior:  runtime.EffectivePolicyBundleV2UpgradeSafetyPackageBlockingBehaviorDefer,
			BlockingProcesses: []runtime.EffectivePolicyBundleV2UpgradeSafetyBlockingProcess{{Kind: "bundle-identifier", Value: "com.example.Hello"}},
		}},
	}
	raw := make([]byte, 64)
	raw[31], raw[63] = 1, 1
	signatures := []runtime.EffectivePolicySignatureV2{{Epoch: 1, Signature: base64.RawURLEncoding.EncodeToString(raw)}}
	digest := func(value []byte) string {
		sum := sha256.Sum256(value)
		return base64.RawURLEncoding.EncodeToString(sum[:])
	}
	local, reader, lock := deviceauthv2.LocalHomebrewWritesReaderCapabilityV1, deviceauthv2.UpgradeSafetyReaderCapabilityV1, runtime.VisibilityCapabilityV1
	for _, test := range []struct {
		name  string
		build func() (transport, signed []byte, err error)
	}{
		{"v10", func() ([]byte, []byte, error) {
			caps := []string{local, reader, deviceauthv2.VersionLockProjectionReaderCapabilityV1, lock}
			payload := runtime.EffectivePolicyPayloadV10{SchemaRevision: runtime.EffectivePolicyPayloadSchemaRevisionV10, Formulae: open, Casks: open, UpgradeSafety: safety, VersionLockProjection: runtime.VersionLockProjectionNoneV10}
			canonical, err := runtime.CanonicalizeEffectivePolicyPayloadV10(payload)
			if err != nil {
				return nil, nil, err
			}
			bundle := runtime.EffectivePolicyBundleV10{
				SchemaID: runtime.EffectivePolicySchemaIDV10, ProtocolVersion: runtime.EffectivePolicyProtocolVersionV10, InstanceID: instance, DeviceID: device,
				BaselineRevision: 1, EffectiveRevision: 2, SigningKeyEpoch: 1, IssuedAt: 1, Payload: payload,
				CanonicalPayloadSHA256: digest(canonical), CanonicalPayloadLength: uint64(len(canonical)), Signatures: signatures,
			}
			signed, err := runtime.BuildEffectivePolicySignedBytesV10(bundle, caps)
			if err != nil {
				return nil, nil, err
			}
			transport, err := runtime.EncodeEffectivePolicyTransportV10(bundle, caps)
			return transport, signed, err
		}},
		{"v11", func() ([]byte, []byte, error) {
			caps := []string{local, deviceauthv2.ManagedScriptsReaderCapabilityV3, reader, deviceauthv2.VersionCeilingsEnforcementCapabilityV1, lock}
			payload := runtime.EffectivePolicyPayloadV11{SchemaRevision: runtime.EffectivePolicyPayloadSchemaRevisionV11, Formulae: open, Casks: open, UpgradeSafety: safety}
			canonical, err := runtime.CanonicalizeEffectivePolicyPayloadV11(payload)
			if err != nil {
				return nil, nil, err
			}
			bundle := runtime.EffectivePolicyBundleV11{
				SchemaID: runtime.EffectivePolicySchemaIDV11, ProtocolVersion: runtime.EffectivePolicyProtocolVersionV11, InstanceID: instance, DeviceID: device,
				BaselineRevision: 1, EffectiveRevision: 2, SigningKeyEpoch: 1, IssuedAt: 1, Payload: payload,
				CanonicalPayloadSHA256: digest(canonical), CanonicalPayloadLength: uint64(len(canonical)), Signatures: signatures,
			}
			signed, err := runtime.BuildEffectivePolicySignedBytesV11(bundle, caps)
			if err != nil {
				return nil, nil, err
			}
			transport, err := runtime.EncodeEffectivePolicyTransportV11(bundle, caps)
			return transport, signed, err
		}},
		{"v12", func() ([]byte, []byte, error) {
			caps := []string{local, deviceauthv2.ManagedScriptsReaderCapabilityV3, deviceauthv2.ManagedTapTrustReaderCapabilityV3, reader, deviceauthv2.VersionCeilingsEnforcementCapabilityV1, deviceauthv2.VersionLockProjectionReaderCapabilityV1, lock}
			payload := runtime.EffectivePolicyPayloadV12{
				SchemaRevision: runtime.EffectivePolicyPayloadSchemaRevisionV12, Formulae: open, Casks: open, UpgradeSafety: safety,
				TapTrust: []runtime.TapTrustEntryV1{}, VersionLockProjection: runtime.VersionLockProjectionNoneV10,
			}
			canonical, err := runtime.CanonicalizeEffectivePolicyPayloadV12(payload)
			if err != nil {
				return nil, nil, err
			}
			bundle := runtime.EffectivePolicyBundleV12{
				SchemaID: runtime.EffectivePolicySchemaIDV12, ProtocolVersion: runtime.EffectivePolicyProtocolVersionV12, InstanceID: instance, DeviceID: device,
				BaselineRevision: 1, EffectiveRevision: 2, SigningKeyEpoch: 1, IssuedAt: 1, Payload: payload,
				CanonicalPayloadSHA256: digest(canonical), CanonicalPayloadLength: uint64(len(canonical)), Signatures: signatures,
			}
			signed, err := runtime.BuildEffectivePolicySignedBytesV12(bundle, caps)
			if err != nil {
				return nil, nil, err
			}
			transport, err := runtime.EncodeEffectivePolicyTransportV12(bundle, caps)
			return transport, signed, err
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			transport, signed, err := test.build()
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := json.Marshal(signatures)
			if err != nil {
				t.Fatal(err)
			}
			envelope := digest(append(signed, encoded...))
			target := runtime.HomebrewPackageReferenceV1{Kind: runtime.HomebrewPackageKindV1Formula, Identity: "homebrew/core/hello"}
			if entry, ok := signedUpgradeSafetyEntry(transport, instance, device, 2, envelope, target); !ok || entry.TargetVersion != "2.12.3" {
				t.Fatalf("%s entry = %+v, %t", test.name, entry, ok)
			}
			if _, ok := signedUpgradeSafetyEntry(transport, instance, device, 3, envelope, target); ok {
				t.Fatal("a policy for another revision bound the offer")
			}
			if _, ok := signedUpgradeSafetyEntry(transport, instance, device, 2, digest(transport), target); ok {
				t.Fatal("a policy with another envelope digest bound the offer")
			}
		})
	}
}
