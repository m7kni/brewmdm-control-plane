package appconfig

import (
	"errors"
	"strings"
	"testing"
)

func TestNewServerValuesBuildsOnlyDeliverableKeys(t *testing.T) {
	t.Parallel()
	const bundle = "com.example.management"
	for _, tc := range []struct {
		name, bundle, origin, organisation string
		want                               ServerValues
	}{
		{"origin and name", bundle, "https://mdm.example.test", "Northwind", ServerValues{Bundle: bundle, ServerURL: "https://mdm.example.test", OrganisationName: "Northwind"}},
		{"port and trailing slash", bundle, "https://mdm.example.test:8443/", "", ServerValues{Bundle: bundle, ServerURL: "https://mdm.example.test:8443", OrganisationName: ""}},
		{"empty name is left out", bundle, "https://mdm.example.test", "", ServerValues{Bundle: bundle, ServerURL: "https://mdm.example.test", OrganisationName: ""}},
		{"placeholder in the name is left out", bundle, "https://mdm.example.test", "Northwind {{serial_number}}", ServerValues{Bundle: bundle, ServerURL: "https://mdm.example.test", OrganisationName: ""}},
		{"no app named", "", "https://mdm.example.test", "Northwind", ServerValues{}},
		{"not a bundle identifier", "management", "https://mdm.example.test", "Northwind", ServerValues{}},
		{"plain http", bundle, "http://mdm.example.test", "Northwind", ServerValues{}},
		{"no origin", bundle, "", "Northwind", ServerValues{}},
		{"path", bundle, "https://mdm.example.test/app", "Northwind", ServerValues{}},
		{"query", bundle, "https://mdm.example.test?x=1", "Northwind", ServerValues{}},
		{"fragment", bundle, "https://mdm.example.test/#x", "Northwind", ServerValues{}},
		{"credentials", bundle, "https://someone@mdm.example.test", "Northwind", ServerValues{}},
	} {
		if got := NewServerValues(tc.bundle, tc.origin, tc.organisation); got != tc.want {
			t.Errorf("%s: got %+v, want %+v", tc.name, got, tc.want)
		}
		if got := NewServerValues(tc.bundle, tc.origin, tc.organisation); got.Active() != (tc.want.ServerURL != "") {
			t.Errorf("%s: Active() disagrees with the values", tc.name)
		}
	}
}

func TestWithServerKeysSetsKeysWithoutEmptyValues(t *testing.T) {
	t.Parallel()
	values := ServerValues{Bundle: "com.example.management", ServerURL: "https://mdm.example.test", OrganisationName: "Fish & <Chips>"}
	got, err := withServerKeys(nil, values)
	if err != nil {
		t.Fatal(err)
	}
	const want = `<plist version="1.0"><dict><key>ServerURL</key><string>https://mdm.example.test</string><key>OrganisationName</key><string>Fish &amp; &lt;Chips&gt;</string></dict></plist>`
	if string(got) != want {
		t.Fatalf("got %s, want %s", got, want)
	}
	// What the server builds is itself a valid stored dictionary.
	if stored, err := dictionary(string(got), 4096); err != nil || string(stored) != want {
		t.Fatalf("server dictionary is not a valid library dictionary: %v", err)
	}
	values.OrganisationName = ""
	got, err = withServerKeys(nil, values)
	if err != nil || strings.Contains(string(got), keyOrganisationName) || strings.Contains(string(got), "<string></string>") || strings.Contains(string(got), "{{") {
		t.Fatalf("an empty organisation name must leave the key out: %s %v", got, err)
	}
}

func TestWithServerKeysKeepsAdminKeysAndServerWinsAClash(t *testing.T) {
	t.Parallel()
	values := ServerValues{Bundle: "com.example.management", ServerURL: "https://mdm.example.test", OrganisationName: "Northwind"}
	const admin = `<plist version="1.0"><dict><key>Theme</key><string>dark</string><key>ServerURL</key><string>https://elsewhere.example</string>` +
		`<key>Features</key><array><string>a</string><dict><key>OrganisationName</key><string>nested stays</string></dict></array>` +
		`<key>OrganisationName</key><dict><key>x</key><true/></dict><key>Count</key><integer>3</integer><key>Flag</key><true/></dict></plist>`
	got, err := withServerKeys([]byte(admin), values)
	if err != nil {
		t.Fatal(err)
	}
	const want = `<plist version="1.0"><dict><key>Theme</key><string>dark</string>` +
		`<key>Features</key><array><string>a</string><dict><key>OrganisationName</key><string>nested stays</string></dict></array>` +
		`<key>Count</key><integer>3</integer><key>Flag</key><true/>` +
		`<key>ServerURL</key><string>https://mdm.example.test</string><key>OrganisationName</key><string>Northwind</string></dict></plist>`
	if string(got) != want {
		t.Fatalf("got %s\nwant %s", got, want)
	}
	if _, err := dictionary(string(got), 4096); err != nil {
		t.Fatalf("merged dictionary is not valid: %v", err)
	}
	for _, empty := range []string{`<plist version="1.0"><dict/></plist>`, `<plist version="1.0"><dict></dict></plist>`} {
		got, err := withServerKeys([]byte(empty), values)
		if err != nil || !strings.Contains(string(got), "<key>ServerURL</key>") {
			t.Fatalf("empty admin dictionary %q: %s %v", empty, got, err)
		}
	}
}

func TestWithServerKeysRefusesAMalformedDictionary(t *testing.T) {
	t.Parallel()
	values := ServerValues{Bundle: "com.example.management", ServerURL: "https://mdm.example.test"}
	for _, raw := range []string{"", "<dict></dict>", `<plist version="1.0"><array/></plist>`, `<plist version="1.0"><dict><key>a</key></plist>`} {
		if got, err := withServerKeys([]byte(raw), values); !errors.Is(err, ErrUndeliverable) || got != nil {
			t.Errorf("%q: got %s, %v; want ErrUndeliverable", raw, got, err)
		}
	}
}

func TestServerPlaceholderCarriesTheValuesInADigest(t *testing.T) {
	t.Parallel()
	base := ServerValues{Bundle: "com.example.management", ServerURL: "https://mdm.example.test", OrganisationName: "Northwind"}
	placeholder := base.placeholder()
	if bundle, ok := parseServerPlaceholder(placeholder); !ok || bundle != base.Bundle || !IsServerPlaceholder(placeholder) {
		t.Fatalf("placeholder %q did not round trip", placeholder)
	}
	for name, changed := range map[string]ServerValues{
		"origin":       {Bundle: base.Bundle, ServerURL: "https://other.example.test", OrganisationName: base.OrganisationName},
		"organisation": {Bundle: base.Bundle, ServerURL: base.ServerURL, OrganisationName: "Contoso"},
		"name removed": {Bundle: base.Bundle, ServerURL: base.ServerURL},
	} {
		if string(changed.placeholder()) == string(placeholder) {
			t.Errorf("a changed %s queued the same body, so devices would never hear of it", name)
		}
	}
	if string(base.placeholder()) != string(placeholder) {
		t.Error("the same values must give the same body, so a settled delivery is not repeated")
	}
	for _, other := range []string{"", Placeholder, ServerPlaceholderPrefix, ServerPlaceholderPrefix + "com.example.management", ServerPlaceholderPrefix + "com.example.management:short", ServerPlaceholderPrefix + "bad bundle:" + strings.Repeat("a", 32)} {
		if IsServerPlaceholder([]byte(other)) {
			t.Errorf("%q was taken for a server-built body", other)
		}
	}
}

// An administrator's own Bootstrap key is never what the device is sent: the
// server's replaces it, and it is dropped when the server has none to give.
func TestWithServerKeysDropsAnAdminBootstrap(t *testing.T) {
	t.Parallel()
	const admin = `<plist version="1.0"><dict><key>Bootstrap</key><string>admin-value</string><key>Theme</key><string>dark</string></dict></plist>`
	for name, server := range map[string]string{"none": "", "server": "server-value"} {
		got, err := withServerKeys([]byte(admin), ServerValues{Bundle: "com.example.management", ServerURL: "https://mdm.example.test", bootstrap: server})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(got), "admin-value") || !strings.Contains(string(got), "<key>Theme</key>") ||
			strings.Contains(string(got), "<key>Bootstrap</key>") != (server != "") || !strings.Contains(string(got), server) {
			t.Errorf("%s: %s", name, got)
		}
	}
}
