package softwareupdate

import "testing"

func TestPreviewShowsTheResolvedEnforceLatestTarget(t *testing.T) {
	// A cohort with no device resolves nothing, so each cohort has one that can run 27.0.1.
	in := previewInput(t,
		DeviceInput{ID: "laptop-1", Name: "L1", Role: "laptop", Facts: updateFacts("26.6.2", "25G83", "J274AP")},
		DeviceInput{ID: "server-1", Name: "S1", Role: "server", Facts: updateFacts("26.6.2", "25G83", "J274AP")},
	)
	in.Now = utcDay("2026-09-30")
	// Intents set today: each cohort's deadline is ahead and fixed, so it resolves.
	in.Latest = []RoleLatestInput{{Role: "server", Intent: serverIntent, IntentSetAt: in.Now}, {Role: "laptop", Intent: laptopIntent, IntentSetAt: in.Now}}
	preview := BuildPreview(in)
	if len(preview.Latest) != 2 || preview.Latest[0].Role != "laptop" || preview.Latest[1].Role != "server" {
		t.Fatalf("latest = %+v", preview.Latest)
	}
	laptop, server := preview.Latest[0].Resolution, preview.Latest[1].Resolution
	requireEffective(t, laptop, LatestResolved, "27.0.1", "2026-10-01T17:00:00")
	requireEffective(t, server, LatestResolved, "27.0.1", "2026-10-10T03:00:00")
	if laptop.Effective.PostingDate != "2026-09-28" || laptop.Effective.DelayDays != 1 || server.Effective.PostingDate != "2026-09-28" || server.Effective.DelayDays != 10 || !preview.Complete {
		t.Fatalf("source release date or delay missing: %+v %+v complete=%v", laptop.Effective, server.Effective, preview.Complete)
	}

	// A catalogue that is not current resolves nothing: each cohort says why and names no target,
	// because the role's stored prior is one hardware-blind target and its devices may not run it.
	prior := &ResolvedUpdate{ProductVersion: "27.0", Builds: []string{"26A428"}, PostingDate: "2026-09-14", AnchorDate: "2026-09-14", DelayDays: 1, Deadline: "2026-09-15T17:00:00"}
	stale := in
	stale.CatalogueCurrent = no()
	stale.Latest = []RoleLatestInput{{Role: "laptop", Intent: laptopIntent, IntentSetAt: longAgo, Prior: prior}}
	shown := BuildPreview(stale).Latest
	if len(shown) != 1 || shown[0].Resolution.State != LatestUnresolved || shown[0].Resolution.Reason == "" || shown[0].Resolution.Effective != nil || shown[0].Resolution.Candidate != nil {
		t.Fatalf("a non-current catalogue was resolved: %+v", shown)
	}
	none := in
	none.Catalogue = nil
	if shown = BuildPreview(none).Latest; len(shown) != 2 || shown[0].Resolution.State != LatestUnresolved {
		t.Fatalf("a missing catalogue was resolved: %+v", shown)
	}

	// One cohort's unusable intent is shown on it and makes the preview incomplete.
	broken := in
	broken.Latest = []RoleLatestInput{{Role: "laptop", Intent: LatestIntent{DelayDays: 91, DeadlineTime: "17:00:00"}, IntentSetAt: longAgo}, {Role: "server", Intent: serverIntent, IntentSetAt: longAgo}}
	got := BuildPreview(broken)
	if got.Complete || got.Latest[0].Error == "" || got.Latest[1].Error != "" || got.Latest[1].Resolution.State != LatestResolved {
		t.Fatalf("an unresolvable intent: %+v", got)
	}
	dup := in
	dup.Latest = []RoleLatestInput{{Role: "laptop", Intent: laptopIntent, IntentSetAt: longAgo}, {Role: "laptop", Intent: serverIntent, IntentSetAt: longAgo}}
	if got = BuildPreview(dup); got.Complete || len(got.Latest) != 0 {
		t.Fatalf("a duplicate cohort was shown as complete: %+v", got)
	}
	if none := BuildPreview(previewInput(t)); none.Latest == nil || len(none.Latest) != 0 {
		t.Fatalf("latest = %#v, want an empty list", none.Latest)
	}
}
