package appconfig

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/configvariable"
)

func fixedRefusal(err error) bool {
	return err == ErrInvalid //nolint:errorlint // A wrapper could disclose the rejected configuration.
}

func TestDictionaryPreservesXMLAndTemplates(t *testing.T) {
	t.Parallel()
	const dict = `<dict><key>schedule</key><array><dict><key>nested</key><array><true/><false/><integer>-2</integer><real>1.25</real><date>2026-12-19T12:00:00Z</date><data>AQID</data><string>{{device_name}} &amp; {{custom_attribute:example}}</string></array></dict></array></dict>`
	const plist = `<plist version="1.0">` + dict + `</plist>`
	const document = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
` + plist
	for _, input := range []string{document, plist, dict} {
		got, err := dictionary(input, uint64(len(document)))
		if err != nil || string(got) != plist {
			t.Fatal("dictionary changed or refused")
		}
	}
	if _, err := dictionary(dict, uint64(len(plist)-1)); !fixedRefusal(err) {
		t.Fatal("normalisation exceeded the size limit")
	}
	if _, err := dictionary(document, uint64(len(document)-1)); !fixedRefusal(err) {
		t.Fatal("input exceeded the size limit")
	}
}

func TestDictionaryDeclarationGrammar(t *testing.T) {
	t.Parallel()
	const plist = `<plist version="1.0"><dict><key>label</key><string>  {{device_name}} &amp; text  </string></dict></plist>`
	for _, prefix := range []string{`<?xml version="1.0"?>`, `<?xml version = '1.0' encoding='utf-8' standalone="yes"?>`, `<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">`} {
		if got, err := dictionary(prefix+plist, 1024); err != nil || string(got) != plist {
			t.Fatal("valid declaration rejected or dictionary bytes changed")
		}
	}
	for _, prefix := range []string{`<?xml?>`, `<?xml nonsense?>`, `<?xml version="1.0" trailing?>`, `<?xml version="1.0" version="1.0"?>`, `<?xml version="1.0" standalone="no" encoding="UTF-8"?>`, `<!DOCTYPE plist nonsense>`, `<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd" suffix>`} {
		if got, err := dictionary(prefix+plist, 1024); !fixedRefusal(err) || got != nil {
			t.Error("malformed declaration was not refused without values")
		}
	}
}

func TestDictionaryDoctypeSourceOffsets(t *testing.T) {
	t.Parallel()
	const prefix = "\ufeff<?xml version='1.0'?>\r\n<!--plist-->\n<!DOCTYPE\tplist\r\n"
	const systemID = `'https://www.apple.com/DTDs/PropertyList-1.0.dtd'`
	const plist = `<plist version="1.0"><dict><key>label</key><string>  {{device_name}}  </string></dict></plist>`
	for _, external := range []string{"SYSTEM\t" + systemID, `PUBLIC '-//Apple Computer//DTD PLIST 1.0//EN' ` + systemID} {
		input := prefix + external + "\r\n>\n" + plist
		if got, err := dictionary(input, uint64(len(input))); err != nil || string(got) != plist {
			t.Fatal("BOM or XML whitespace shifted the declaration or dictionary")
		}
	}
	for _, external := range []string{"SYSTEM<!--comment-->" + systemID, "SYSTEM\u00a0" + systemID, `SYSTEM 'https://example.test/other.dtd'`, "SYSTEM " + systemID + " []"} {
		input := prefix + external + ">" + plist
		if got, err := dictionary(input, uint64(len(input))); !fixedRefusal(err) || got != nil {
			t.Error("unsupported doctype was not refused without values")
		}
	}
}

func TestDictionarySettingsTemplateDepth(t *testing.T) {
	t.Parallel()
	const prefix = `<plist version="1.0"><dict><key>CommandUUID</key><string>fixture</string><key>Command</key><dict><key>RequestType</key><string>Settings</string><key>Settings</key><array><dict><key>Item</key><string>ApplicationConfiguration</string><key>Identifier</key><string>com.example.app</string><key>Configuration</key>`
	const suffix = `</dict></array></dict></dict></plist>`
	// Four enclosing values, the configuration dictionary, then the arrays and one string.
	// Verify the boundary against the delivery hook independently of authoring.
	for _, arrays := range []int{58, 59} {
		dict := `<dict><key>nested</key>` + strings.Repeat(`<array>`, arrays) + `<string>{{device_name}}</string>` + strings.Repeat(`</array>`, arrays) + `</dict>`
		wire := []byte(prefix + dict + suffix)
		out, changed, err := configvariable.ExpandManagedAppConfigCommand("Settings", wire, 65536, func(string) (string, error) { return "expanded", nil })
		fits := arrays == 58
		if fits && (err != nil || !changed || !bytes.Contains(out, []byte(`<string>expanded</string>`))) || !fits && !errors.Is(err, configvariable.ErrUnresolved) {
			t.Fatal("fixture no longer straddles the Settings parser limit")
		}
		wrapped := `<plist version="1.0">` + dict + `</plist>`
		for _, input := range []string{dict, wrapped} {
			got, err := dictionary(input, 65536)
			if fits && (err != nil || string(got) != wrapped) || !fits && (!fixedRefusal(err) || got != nil) {
				t.Error("authoring depth disagrees with Settings delivery")
			}
		}
	}
}

func TestDictionaryRejectsMalformedPlistsWithoutValues(t *testing.T) {
	t.Parallel()
	for _, input := range []string{
		``, `bplist00`, `<plist/>`, `<plist version="2.0"><dict/></plist>`, `<array/>`, `<dict/><dict/>`, `<dict/>text`,
		`<dict><key>fixture-value</key></dict>`, `<dict><key>K</key><true/><key>K</key><false/></dict>`,
		`<dict><key>K</key><integer>1.5</integer></dict>`, `<dict><key>K</key><real>NaN</real></dict>`,
		`<dict><key>K</key><date>fixture-value</date></dict>`, `<dict><key>K</key><data>?</data></dict>`,
		`<dict><key>K</key><string><dict/></string></dict>`, `<dict><key>K</key><true>no</true></dict>`,
		`<dict><key>K</key><unknown/></dict>`, `<!DOCTYPE plist [<!ENTITY a "fixture-value">]><plist><dict/></plist>`,
	} {
		if raw, err := dictionary(input, 1024); !fixedRefusal(err) || raw != nil {
			t.Fatal("invalid plist did not return a fixed refusal")
		}
	}
}
