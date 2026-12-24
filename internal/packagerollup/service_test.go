package packagerollup

import (
	"errors"
	"testing"
)

// This facts payload is the formula entry for homebrew/core/vector from
// brewmdm-protocol/vectors/valid/homebrew-inventory-v1.json. It deliberately
// has both direct and dependency-installed versions, as real observations do.
const protocolVectorMixedFormulaFacts = `{"installed":[{"installedOnRequest":false,"version":"é"},{"installedOnRequest":true,"version":"quote\\\"backslash\\\\slash/"},{"installedOnRequest":false,"version":"é"},{"installedOnRequest":true,"version":""},{"installedOnRequest":false,"version":"𐀀"}],"kegOnly":false,"license":"Apache-2.0 OR MIT","linkedVersion":"é","outdated":false,"pinned":true}`

func TestClassifyFormulaInstallationUsesProtocolVectorMixedVersions(t *testing.T) {
	classification, err := classifyFormulaInstallation([]byte(protocolVectorMixedFormulaFacts))
	if err != nil {
		t.Fatalf("classify protocol vector facts: %v", err)
	}
	if classification != InstallationExplicit {
		t.Fatalf("classification = %q, want %q when any installed version was requested", classification, InstallationExplicit)
	}

	transitiveFacts := []byte(`{"installed":[{"installedOnRequest":false,"version":"1.0"}],"outdated":false}`)
	classification, err = classifyFormulaInstallation(transitiveFacts)
	if err != nil {
		t.Fatalf("classify transitive facts: %v", err)
	}
	if classification != InstallationTransitive {
		t.Fatalf("classification = %q, want %q when every installed version is a dependency", classification, InstallationTransitive)
	}
}

func TestClassifyFormulaInstallationRejectsAbsentOrMalformedInstalledFacts(t *testing.T) {
	for _, raw := range [][]byte{[]byte(`{"installed":[]}`), []byte(`{"installed":`)} {
		if _, err := classifyFormulaInstallation(raw); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("classifyFormulaInstallation(%s) = %v, want ErrUnavailable", raw, err)
		}
	}
}

func TestTrimPackageOverflowMarksTruncated(t *testing.T) {
	items := []Package{{Identity: "a"}, {Identity: "b"}, {Identity: "c"}}
	truncated := trimPackageOverflow(&items, 2)
	if !truncated || len(items) != 2 || items[1].Identity != "b" {
		t.Fatalf("trim package overflow = (%v, %#v), want truncated first two items", truncated, items)
	}
}

func TestTrimDeviceOverflowMarksTruncated(t *testing.T) {
	items := []Device{{DeviceName: "a"}, {DeviceName: "b"}, {DeviceName: "c"}}
	truncated := trimDeviceOverflow(&items, 2)
	if !truncated || len(items) != 2 || items[1].DeviceName != "b" {
		t.Fatalf("trim device overflow = (%v, %#v), want truncated first two items", truncated, items)
	}
}
