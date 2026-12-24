package softwareupdate

import (
	"testing"
)

func TestResolveLatestIOSUsesOnlyReleasesOfferedToEachModel(t *testing.T) {
	now := utcDay("2026-10-01")
	source := func(model, expires string) []ReleaseSource {
		return []ReleaseSource{{SourceSet: "public", PostingDate: "2026-09-28", ExpirationDate: expires, SupportedDevices: []string{model}}}
	}
	catalogue := Catalogue{ParserVersion: 1, Releases: []Release{
		{OSFamily: "macOS", ProductVersion: "99.0", Build: "99A100", Sources: source("iPhone99,1", "2026-12-01")},
		{OSFamily: "iOS", ProductVersion: "28.0", Build: "28A100", Sources: source("iPhone99,1", "2026-12-01")},
		{OSFamily: "iOS", ProductVersion: "27.0.1", Build: "27A101", Sources: source("iPad99,1", "2026-12-01")},
		{OSFamily: "iOS", ProductVersion: "29.0", Build: "29A100", Sources: source("iPad99,1", "2026-10-01")},
	}}
	out, err := ResolveLatestRoles(catalogue, now, []RoleLatestInput{{
		Role: "ios", Intent: LatestIntent{DelayDays: 2, DeadlineTime: "17:00:00"}, IntentSetAt: now, StoredGroups: []LatestGroupRecord{},
		Devices: []LatestDevice{{ID: "phone", Hardware: "iPhone99,1"}, {ID: "tablet", Hardware: "iPad99,1"}, {ID: "unlisted", Hardware: "iPad98,1"}},
	}})
	if err != nil || len(out) != 1 || out[0].Error != "" {
		t.Fatalf("resolve iPhone and iPad cohort: %+v (%v)", out, err)
	}
	want := map[string]string{"phone": "28.0", "tablet": "27.0.1"}
	for _, group := range out[0].Groups {
		if len(group.DeviceIDs) != 1 || group.Resolution.Effective == nil {
			t.Fatalf("group has no single model target: %+v", group)
		}
		device := group.DeviceIDs[0]
		target := group.Resolution.Effective
		if target.ProductVersion != want[device] || target.Deadline != "2026-10-03T17:00:00" {
			t.Fatalf("unexpected target for %s: %+v", device, target)
		}
		delete(want, device)
	}
	if held := out[0].HeldDevices; len(want) != 0 || len(held) != 1 || held[0].DeviceID != "unlisted" || held[0].Reason != HeldHardwareUnlisted {
		t.Fatalf("missing targets %v or wrong held devices: %+v", want, held)
	}
}
