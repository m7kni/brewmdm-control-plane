package softwareupdate

import (
	"os"
	"testing"
	"time"
)

// The macOS floor applies the iOS rule to the macOS releases: the newest
// ordinary public or managed release for the Mac's software-update device
// identifier, posted at least the delay before today and not expired.
func TestMacCurrencyFloorIsTheNewestReleasePostedBeforeTheDelayForTheHardware(t *testing.T) {
	raw, err := os.ReadFile("testdata/gdmf-pmv-20260930.json")
	if err != nil {
		t.Fatal(err)
	}
	mac, err := ParseCatalogue(raw)
	if err != nil {
		t.Fatal(err)
	}
	ios, err := ParseIOSCatalogue(raw)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 9, 30, 15, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name     string
		deviceID string
		delay    int
		want     string
	}{
		{"no delay", "J274AP", 0, "27.0.1"},
		{"a week", "J274AP", 7, "27.0"},
		{"twenty days", "J274AP", 20, "26.6.2"},
		{"older hardware has its own line", "J132AP", 0, "15.8.1"},
		{"nothing posted that long ago", "J274AP", 400, ""},
		{"hardware no release supports", "J999AP", 0, ""},
		{"no hardware identifier", "", 0, ""},
		{"negative delay", "J274AP", -1, ""},
	} {
		floor, ok := MacCurrencyFloor(mac, test.deviceID, test.delay, now)
		if floor != test.want || ok != (test.want != "") {
			t.Errorf("%s: floor = %q %v, want %q", test.name, floor, ok, test.want)
		}
	}
	// The iOS catalogue never yields a macOS floor, and the macOS catalogue
	// never yields an iOS one.
	if floor, ok := MacCurrencyFloor(ios, "J274AP", 0, now); ok {
		t.Fatalf("iOS catalogue gave a macOS floor %q", floor)
	}
	if floor, ok := IOSCurrencyFloor(mac, "J274AP", 0, now); ok {
		t.Fatalf("macOS catalogue gave an iOS floor %q", floor)
	}
	if _, ok := MacCurrencyFloor(Catalogue{}, "J274AP", 0, now); ok {
		t.Fatal("an unparsed catalogue gave a floor")
	}
	if _, ok := MacCurrencyFloor(mac, "J274AP", 0, time.Time{}); ok {
		t.Fatal("no clock gave a floor")
	}
}

// Only public and managed sources count: a background security improvement
// or a supplemental release is never the floor, and a source past its expiry
// is not offered.
func TestMacCurrencyFloorCountsOnlyOfferedOrdinaryReleases(t *testing.T) {
	source := func(set, posted, expires string) ReleaseSource {
		return ReleaseSource{SourceSet: set, PostingDate: posted, ExpirationDate: expires, SupportedDevices: []string{"J274AP"}}
	}
	extra := "(a)"
	prerequisite := "25A100"
	catalogue := Catalogue{ParserVersion: 1, Releases: []Release{
		{OSFamily: "macOS", ProductVersion: "26.7.1", Build: "A", Sources: []ReleaseSource{source("managed", "2026-08-01", "2026-12-01")}},
		{OSFamily: "macOS", ProductVersion: "27.0.1", Build: "B", Sources: []ReleaseSource{source("public", "2026-09-01", "2026-11-01")}},
		{OSFamily: "macOS", ProductVersion: "27.0.2", Build: "C", Sources: []ReleaseSource{source("background-security-improvement", "2026-09-02", "2026-12-01")}},
		{OSFamily: "macOS", ProductVersion: "27.0.3", Build: "D", ProductVersionExtra: &extra, Sources: []ReleaseSource{source("public", "2026-09-03", "2026-12-01")}},
		{OSFamily: "macOS", ProductVersion: "27.0.4", Build: "E", PrerequisiteBuild: &prerequisite, Sources: []ReleaseSource{source("public", "2026-09-04", "2026-12-01")}},
	}}
	for _, test := range []struct {
		name string
		now  time.Time
		want string
	}{
		{"both offered", time.Date(2026, 10, 15, 3, 0, 0, 0, time.UTC), "27.0.1"},
		{"newest expires on the day", time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), "26.7.1"},
		{"all expired", time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), ""},
	} {
		floor, ok := MacCurrencyFloor(catalogue, "J274AP", 0, test.now)
		if floor != test.want || ok != (test.want != "") {
			t.Errorf("%s: floor = %q %v, want %q", test.name, floor, ok, test.want)
		}
	}
}
