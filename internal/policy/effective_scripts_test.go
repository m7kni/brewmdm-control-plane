package policy

import (
	"encoding/hex"
	"testing"

	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

func TestReaderProjectionAcceptsManagedScriptsReaderV2(t *testing.T) {
	reader, err := newReaderProjectionV1([]string{deviceauthv2.ManagedScriptsReaderCapabilityV2, deviceauthv2.UpgradeSafetyReaderCapabilityV1})
	if err != nil {
		t.Fatalf("managed-scripts-reader/v2 projection failed: %v", err)
	}
	if !reader.managedScripts || !reader.upgradeSafety || reader.versionCeilings {
		t.Fatalf("reader flags = %+v, want managedScripts & upgradeSafety", reader)
	}
	// Existing V2 capability sets keep the exact same cache digest.
	legacyV2, err := newReaderProjectionV1([]string{deviceauthv2.UpgradeSafetyReaderCapabilityV1})
	if err != nil {
		t.Fatal(err)
	}
	wantHex, err := deviceauthv2.ReaderCapabilitySetDigestV2([]string{deviceauthv2.UpgradeSafetyReaderCapabilityV1})
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(legacyV2.digest[:]); got != wantHex {
		t.Fatalf("v2 digest = %s, want %s", got, wantHex)
	}
}
