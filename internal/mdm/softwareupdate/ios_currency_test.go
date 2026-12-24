package softwareupdate

import (
	"os"
	"testing"
	"time"
)

func TestIOSCurrencyFloorIsTheNewestReleasePostedBeforeTheDelayForTheHardware(t *testing.T) {
	raw, err := os.ReadFile("testdata/gdmf-pmv-20260930.json")
	if err != nil {
		t.Fatal(err)
	}
	ios, err := ParseIOSCatalogue(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, release := range ios.Releases {
		if release.OSFamily != "iOS" {
			t.Fatalf("iOS catalogue holds a %s release", release.OSFamily)
		}
	}
	// The macOS reading of the same document is unchanged.
	mac, err := ParseCatalogue(raw)
	if err != nil || len(mac.Releases) == 0 {
		t.Fatalf("macOS catalogue: %v", err)
	}
	for _, release := range mac.Releases {
		if release.OSFamily != "macOS" {
			t.Fatalf("macOS catalogue holds a %s release", release.OSFamily)
		}
	}
	now := time.Date(2026, 9, 30, 15, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name    string
		product string
		delay   int
		want    string
	}{
		{"no delay", "iPhone15,2", 0, "27.0.1"},
		{"a week", "iPhone15,2", 7, "27.0"},
		{"twenty days", "iPhone15,2", 20, "26.6.2"},
		{"older hardware has its own line", "iPad7,1", 0, "17.7.11"},
		{"nothing posted that long ago", "iPhone15,2", 200, ""},
		{"hardware no release supports", "iPhone99,1", 0, ""},
		{"unknown hardware", "", 0, ""},
		{"negative delay", "iPhone15,2", -1, ""},
	} {
		floor, ok := IOSCurrencyFloor(ios, test.product, test.delay, now)
		if floor != test.want || ok != (test.want != "") {
			t.Errorf("%s: floor = %q %v, want %q", test.name, floor, ok, test.want)
		}
	}
	// The macOS catalogue never yields an iOS floor.
	if floor, ok := IOSCurrencyFloor(mac, "iPhone15,2", 0, now); ok {
		t.Fatalf("macOS catalogue gave an iOS floor %q", floor)
	}
}

func TestVersionAtLeastRefusesAnUnreadableVersion(t *testing.T) {
	for _, test := range []struct {
		version, floor string
		want, err      bool
	}{
		{"27.0.1", "27.0", true, false},
		{"27.0", "27.0", true, false},
		{"26.7.1", "27.0", false, false},
		{"27", "26.6.2", true, false},
		{"twenty-seven", "27.0", false, true},
	} {
		got, err := VersionAtLeast(test.version, test.floor)
		if got != test.want || (err != nil) != test.err {
			t.Errorf("%s >= %s: %v %v", test.version, test.floor, got, err)
		}
	}
}

// A release Apple has stopped offering is no floor: the same rule the
// enforce-latest reads apply (posted on or before today, expiring after it).
// With every release past its expiry there is no floor at all, never a stale
// one.
func TestIOSCurrencyFloorIgnoresReleasesPastTheirExpiry(t *testing.T) {
	source := func(set, posted, expires string) ReleaseSource {
		return ReleaseSource{SourceSet: set, PostingDate: posted, ExpirationDate: expires, SupportedDevices: []string{"iPhone15,2"}}
	}
	catalogue := Catalogue{ParserVersion: 1, Releases: []Release{
		{OSFamily: "iOS", ProductVersion: "26.7.1", Build: "A", Sources: []ReleaseSource{source("public", "2026-08-01", "2026-12-01")}},
		{OSFamily: "iOS", ProductVersion: "27.0.1", Build: "B", Sources: []ReleaseSource{source("public", "2026-09-01", "2026-11-01")}},
	}}
	for _, test := range []struct {
		name string
		now  time.Time
		want string
	}{
		{"both offered", time.Date(2026, 10, 15, 3, 0, 0, 0, time.UTC), "27.0.1"},
		{"newest expires on the day", time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), "26.7.1"},
		{"newest expired", time.Date(2026, 11, 20, 23, 59, 0, 0, time.UTC), "26.7.1"},
		{"all expired", time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), ""},
	} {
		floor, ok := IOSCurrencyFloor(catalogue, "iPhone15,2", 0, test.now)
		if floor != test.want || ok != (test.want != "") {
			t.Errorf("%s: floor = %q %v, want %q", test.name, floor, ok, test.want)
		}
	}
	// An unreadable expiry is no evidence of availability.
	broken := Catalogue{ParserVersion: 1, Releases: []Release{{OSFamily: "iOS", ProductVersion: "27.0.1", Build: "B", Sources: []ReleaseSource{source("public", "2026-09-01", "soon")}}}}
	if floor, ok := IOSCurrencyFloor(broken, "iPhone15,2", 0, time.Date(2026, 10, 15, 0, 0, 0, 0, time.UTC)); ok {
		t.Fatalf("unreadable expiry gave floor %q", floor)
	}
}
