package titles

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

// The shipped file parses and its teams are the approved publishers.
func TestShippedTitlesNameTheirPublisherTeams(t *testing.T) {
	shipped, err := Shipped()
	if err != nil {
		t.Fatal(err)
	}
	if len(shipped) == 0 {
		t.Fatal("no shipped titles")
	}
	teams, err := PublisherTeams()
	if err != nil {
		t.Fatal(err)
	}
	for _, title := range shipped {
		if !teams[title.PublisherTeamID] {
			t.Fatalf("team of %s is not approved", title.ID)
		}
	}
	if teams["ABCDE12345"] {
		t.Fatal("a team no title names is approved")
	}
}

func TestDefinitionsRequireReviewedEligibility(t *testing.T) {
	const valid = `{"formatVersion":1,"titles":[{"id":"a","displayName":"A","installerIdentifier":"com.example.a","publisherTeamId":"ABCDE12345","targetBundleIdentifier":"com.example.a","targetVersionField":"CFBundleShortVersionString","platform":"macOS","eligibilitySource":"verified-installer"}]}`
	if _, err := parse([]byte(valid)); err != nil {
		t.Fatalf("parse rejected a reviewed macOS title with verified-installer eligibility: %v", err)
	}
	for name, raw := range map[string]string{
		"missing platform":           strings.Replace(valid, `,"platform":"macOS"`, "", 1),
		"unsupported platform":       strings.Replace(valid, `"macOS"`, `"iOS"`, 1),
		"missing eligibility source": strings.Replace(valid, `,"eligibilitySource":"verified-installer"`, "", 1),
		"unreviewed source":          strings.Replace(valid, `"verified-installer"`, `"discovery-feed"`, 1),
		"title-wide minimum":         strings.Replace(valid, `"platform":"macOS"`, `"platform":"macOS","minimumOSVersion":"15.0"`, 1),
	} {
		if _, err := parse([]byte(raw)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: parse = %v, want ErrInvalid", name, err)
		}
	}
}

func TestShippedTitlesKeepEligibilityOffTheExistingCatalogueWire(t *testing.T) {
	shipped, err := Shipped()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(shipped[0])
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]json.RawMessage
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	for name := range wire {
		if strings.EqualFold(name, "platform") || strings.EqualFold(name, "eligibilitySource") {
			t.Errorf("%s escaped into the existing catalogue response before its schema changed", name)
		}
	}
}

// A title may name the vendor archive its package ships in: the inner member,
// where the archive comes from and the architectures it carries.
func TestDefinitionsAcceptAndRefuseAnArchiveSource(t *testing.T) {
	base := `{"formatVersion":1,"titles":[{"id":"a","displayName":"A","installerIdentifier":"com.example.a","publisherTeamId":"ABCDE12345","targetBundleIdentifier":"com.example.a","targetVersionField":"CFBundleShortVersionString","platform":"macOS","eligibilitySource":"verified-installer","archive":ARCHIVE}]}`
	with := func(archive string) string { return strings.Replace(base, "ARCHIVE", archive, 1) }
	public := `{"format":"zip","member":"A.pkg","entitlement":"public","sourceUrl":"https://example.com/a/A.zip","architectures":["arm64","x86_64"]}`
	supplied := `{"format":"zip","member":"A.pkg","entitlement":"customer-supplied","architectures":["arm64"]}`
	for name, raw := range map[string]string{"public": with(public), "customer-supplied": with(supplied)} {
		titles, err := parse([]byte(raw))
		if err != nil || len(titles) != 1 || titles[0].Archive == nil || titles[0].Archive.Member != "A.pkg" {
			t.Errorf("%s: parse = %+v, %v; want the archive recorded", name, titles, err)
		}
	}
	for name, raw := range map[string]string{
		"format":                  with(strings.Replace(public, `"zip"`, `"dmg"`, 1)),
		"member with a folder":    with(strings.Replace(public, "A.pkg", "dir/A.pkg", 1)),
		"member not a package":    with(strings.Replace(public, "A.pkg", "A.dmg", 1)),
		"entitlement":             with(strings.Replace(public, "public", "free", 1)),
		"public without a source": with(strings.Replace(public, `"sourceUrl":"https://example.com/a/A.zip",`, "", 1)),
		"public with a plain URL": with(strings.Replace(public, "https://", "http://", 1)),
		"supplied with a source":  with(strings.Replace(supplied, `"entitlement"`, `"sourceUrl":"https://example.com/a/A.zip","entitlement"`, 1)),
		"no architectures":        with(strings.Replace(public, `["arm64","x86_64"]`, "[]", 1)),
		"unknown architecture":    with(strings.Replace(public, "x86_64", "ppc", 1)),
		"repeated architecture":   with(strings.Replace(public, "x86_64", "arm64", 1)),
		"unknown archive field":   with(strings.Replace(public, `"format"`, `"extra":1,"format"`, 1)),
	} {
		if _, err := parse([]byte(raw)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: parse = %v, want ErrInvalid", name, err)
		}
	}
}

// A definitions file that breaks its contract is refused whole.
func TestDefinitionsRefuseABrokenFile(t *testing.T) {
	valid := `{"formatVersion":1,"titles":[{"id":"a","displayName":"A","installerIdentifier":"com.example.a","publisherTeamId":"ABCDE12345","targetBundleIdentifier":"com.example.a","targetVersionField":"CFBundleShortVersionString","platform":"macOS","eligibilitySource":"verified-installer"}]}`
	if _, err := parse([]byte(valid)); err != nil {
		t.Fatalf("valid file refused: %v", err)
	}
	second := `,{"id":"b","displayName":"B","installerIdentifier":"com.example.b","publisherTeamId":"ABCDE12345","targetBundleIdentifier":"com.example.b","targetVersionField":"CFBundleVersion","platform":"macOS","eligibilitySource":"verified-installer"}`
	for name, raw := range map[string]string{
		"unknown field":         strings.Replace(valid, `"id":"a"`, `"id":"a","extra":1`, 1),
		"lower-case team":       strings.Replace(valid, "ABCDE12345", "abcde12345", 1),
		"unknown version field": strings.Replace(valid, "CFBundleShortVersionString", "Version", 1),
		"duplicate installer":   strings.Replace(valid, "]}", strings.Replace(second, "com.example.b\",\"publisherTeamId", "com.example.a\",\"publisherTeamId", 1)+"]}", 1),
		"duplicate bundle":      strings.Replace(valid, "]}", strings.Replace(second, "com.example.b\",\"targetVersionField", "com.example.a\",\"targetVersionField", 1)+"]}", 1),
		"unsorted":              strings.Replace(strings.Replace(valid, "]}", second+"]}", 1), `"id":"a"`, `"id":"c"`, 1),
		"format version":        strings.Replace(valid, `"formatVersion":1`, `"formatVersion":2`, 1),
		"no titles":             `{"formatVersion":1,"titles":[]}`,
	} {
		if _, err := parse([]byte(raw)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: parse = %v, want ErrInvalid", name, err)
		}
	}
}

// The shipped set is the maintained catalogue (#1580): at least fifteen
// distinct titles, each source reviewed as an HTTPS pair that only ever
// selects a stable universal installer, with its update owner recorded.
func TestShippedTitlesFormAMaintainedSetOfAtLeastFifteen(t *testing.T) {
	shipped, err := Shipped()
	if err != nil {
		t.Fatal(err)
	}
	if len(shipped) < 15 {
		t.Fatalf("shipped %d titles, want at least 15", len(shipped))
	}
	names, sourced := map[string]bool{}, 0
	for _, title := range shipped {
		if names[title.DisplayName] {
			t.Errorf("%s repeats display name %q", title.ID, title.DisplayName)
		}
		names[title.DisplayName] = true
		if title.Platform != "macOS" || title.EligibilitySource != "verified-installer" {
			t.Errorf("%s platform = %q and eligibility source = %q; want macOS and verified-installer", title.ID, title.Platform, title.EligibilitySource)
		}
		source := title.ReleaseSource
		if source == nil {
			continue
		}
		sourced++
		if !strings.HasPrefix(source.DiscoveryURL, "https://") || !strings.HasPrefix(source.InstallerURL, "https://") ||
			source.Token == "" || source.Channel != "stable" ||
			!slices.Equal(source.Architectures, []string{"arm64", "x86_64"}) || !slices.Contains([]string{"vendor", "native"}, source.UpdateOwner) {
			t.Errorf("%s has an unreviewed release source shape: %+v", title.ID, *source)
		}
	}
	if sourced < 13 {
		t.Errorf("%d titles carry a release source, want at least 13", sourced)
	}
}

// The vendor renamed its release package in 2.7.0, so the older name answers
// every current import with a 404.
func TestPrivilegesImportsTheVendorsCurrentPackageName(t *testing.T) {
	shipped, err := Shipped()
	if err != nil {
		t.Fatal(err)
	}
	const want = "https://github.com/SAP/macOS-enterprise-privileges/releases/download/{version}/SAPCorp_Privileges_{version}.pkg"
	for _, title := range shipped {
		if title.ID != "sap-privileges" {
			continue
		}
		if title.ReleaseSource == nil || title.ReleaseSource.InstallerURL != want {
			t.Fatalf("release source = %+v, want installer %q", title.ReleaseSource, want)
		}
		return
	}
	t.Fatal("the sap-privileges title is not shipped")
}

// One demanded title ships in a vendor ZIP whose public source is recorded
// beside the exact inner package (#1709).
func TestAShippedTitleNamesItsPublicVendorArchive(t *testing.T) {
	shipped, err := Shipped()
	if err != nil {
		t.Fatal(err)
	}
	for _, title := range shipped {
		if title.Archive != nil && title.Archive.Entitlement == EntitlementPublic && strings.HasSuffix(title.Archive.Member, ".pkg") {
			return
		}
	}
	t.Fatal("no shipped title names a public vendor ZIP and its inner package")
}
