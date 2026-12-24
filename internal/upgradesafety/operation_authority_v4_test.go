package upgradesafety

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"

	runtime "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// A policy that also carries version ceilings is delivered as v4; its
// upgradeSafety entry binds an offer as a v2 or v3 one does.
func TestSignedUpgradeSafetyEntryReadsAV4Policy(t *testing.T) {
	const instance, device = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	open := runtime.EffectivePolicySectionV2{Admission: runtime.EffectivePolicyAdmissionV2Open, Allowed: []string{}, Required: []string{}, Prohibited: []string{}}
	reference := runtime.EffectivePolicyBundleV2PackageReference{Kind: runtime.EffectivePolicyBundleV2PackageReferenceKindFormula, Identity: "homebrew/core/hello"}
	payload := runtime.EffectivePolicyPayloadV4{
		SchemaRevision: "brewmdm.effective-policy/v4", Formulae: open, Casks: open,
		UpgradeSafety: &runtime.EffectivePolicyBundleV2UpgradeSafety{
			QuietHours: runtime.EffectivePolicyBundleV2UpgradeSafetyQuietHours{StartMinute: 60, EndMinute: 120, TimeZone: "Europe/London"},
			Packages: []runtime.EffectivePolicyBundleV2UpgradeSafetyPackage{{
				Package: reference, TargetVersion: "2.12.3", UpgradeRequirementID: "33333333-3333-4333-8333-333333333333",
				BlockingBehavior:  runtime.EffectivePolicyBundleV2UpgradeSafetyPackageBlockingBehaviorDefer,
				BlockingProcesses: []runtime.EffectivePolicyBundleV2UpgradeSafetyBlockingProcess{{Kind: "bundle-identifier", Value: "com.example.Hello"}},
			}},
		},
		VersionCeilings: []runtime.VersionCeilingV1{{Package: reference, MaximumVersion: "2.12.3"}},
	}
	canonical, err := runtime.CanonicalizeEffectivePolicyPayloadV4(payload)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(canonical)
	signature := make([]byte, 64)
	signature[31], signature[63] = 1, 1
	transport, err := json.Marshal(runtime.EffectivePolicyBundleV4{
		SchemaID: runtime.EffectivePolicySchemaIDV4, ProtocolVersion: 4, InstanceID: instance, DeviceID: device,
		BaselineRevision: 1, EffectiveRevision: 2, SigningKeyEpoch: 1, IssuedAt: 1, Payload: payload,
		CanonicalPayloadSHA256: base64.RawURLEncoding.EncodeToString(digest[:]), CanonicalPayloadLength: uint64(len(canonical)),
		Signatures: []runtime.EffectivePolicySignatureV2{{Epoch: 1, Signature: base64.RawURLEncoding.EncodeToString(signature)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	target := runtime.HomebrewPackageReferenceV1{Kind: runtime.HomebrewPackageKindV1Formula, Identity: "homebrew/core/hello"}
	entry, ok := signedUpgradeSafetyEntry(transport, instance, device, 2, "", target)
	if !ok || entry.TargetVersion != "2.12.3" {
		t.Fatalf("v4 entry = %+v, %t", entry, ok)
	}
	if _, ok := signedUpgradeSafetyEntry(transport, instance, device, 3, "", target); ok {
		t.Fatal("a v4 policy for another revision bound the offer")
	}
}
