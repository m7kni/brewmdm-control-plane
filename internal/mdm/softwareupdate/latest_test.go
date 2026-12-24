package softwareupdate

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
)

func utcDay(value string) time.Time {
	parsed, err := time.Parse("2006-01-02", value)
	if err != nil {
		panic(err)
	}
	return parsed.Add(15*time.Hour + 30*time.Minute)
}

// latestRelease builds an ordinary macOS release with one public source.
func ordinaryRelease(version, build, posting string) Release {
	return Release{OSFamily: "macOS", ProductVersion: version, Build: build, Sources: []ReleaseSource{{SourceSet: "public", PostingDate: posting, ExpirationDate: "2027-12-31", SupportedDevices: []string{"J700AP"}}}}
}
func catalogueOf(releases ...Release) Catalogue {
	return Catalogue{ParserVersion: 1, Releases: releases}
}

var laptopIntent = LatestIntent{DelayDays: 1, DeadlineTime: "17:00:00", MajorUpgrades: MajorUpgradesInclude}
var serverIntent = LatestIntent{DelayDays: 10, DeadlineTime: "03:00:00", MajorUpgrades: MajorUpgradesInclude}

// longAgo is an intent set before every release in these catalogues.
var longAgo = utcDay("2026-01-01")

func resolve(t *testing.T, in LatestResolveInput) LatestResolution {
	t.Helper()
	if in.IntentSetAt.IsZero() {
		in.IntentSetAt = longAgo
	}
	got, err := ResolveLatest(in)
	if err != nil {
		t.Fatalf("ResolveLatest() error = %v", err)
	}
	return got
}
func requireEffective(t *testing.T, got LatestResolution, state LatestState, version, deadline string) {
	t.Helper()
	if got.State != state || got.Effective == nil || got.Effective.ProductVersion != version || got.Effective.Deadline != deadline {
		t.Fatalf("resolution = state %q (%s) effective %+v, want %q %s %s", got.State, got.Reason, got.Effective, state, version, deadline)
	}
}

func TestResolveLatestTargetsTheNewestReleaseImmediately(t *testing.T) {
	catalogue := catalogueOf(ordinaryRelease("27.0", "26A428", "2026-09-14"), ordinaryRelease("27.0.1", "26A434", "2026-09-28"))
	// Posted today: the newest release is the target at once; the delay only
	// sets the deadline (posting date + N days, at the stated time).
	got := resolve(t, LatestResolveInput{Intent: laptopIntent, Catalogue: catalogue, Now: utcDay("2026-09-28")})
	requireEffective(t, got, LatestResolved, "27.0.1", "2026-09-29T17:00:00")
	if e := got.Effective; e.ReleaseAgeDays != 0 || e.DelayDays != 1 || e.PostingDate != "2026-09-28" || e.AnchorDate != "2026-09-28" || got.Hold != nil {
		t.Fatalf("evidence = %+v", e)
	}
	// A server cohort gets the same target with its own, later deadline.
	got = resolve(t, LatestResolveInput{Intent: serverIntent, Catalogue: catalogue, Now: utcDay("2026-09-28")})
	requireEffective(t, got, LatestResolved, "27.0.1", "2026-10-08T03:00:00")
}

// A resolved deadline is never one that has already passed on any device clock.
func TestResolveLatestNeverResolvesADeadlineInThePast(t *testing.T) {
	catalogue := catalogueOf(ordinaryRelease("27.0.1", "26A434", "2026-09-28"))
	old := catalogueOf(ordinaryRelease("27.0.1", "26A434", "2026-08-20"))
	for _, tc := range []struct {
		name      string
		catalogue Catalogue
		intent    LatestIntent
		setAt     time.Time
		now       time.Time
		anchor    string
		deadline  string
	}{
		{"first intent on a 40-day-old release counts from the day it is set", old, laptopIntent, utcDay("2026-09-29"), utcDay("2026-09-29"), "2026-09-29", "2026-09-30T17:00:00"},
		// 10:00Z is 20:00 at UTC+10: a 17:00 deadline on the posting date + 1 has already passed there.
		{"resolved late on a UTC+10 device clock", catalogue, laptopIntent, longAgo, utcDay("2026-09-29").Add(-5*time.Hour - 30*time.Minute), "2026-09-29", "2026-09-30T17:00:00"},
		{"poller outage resolves days after the deadline", catalogue, laptopIntent, longAgo, utcDay("2026-10-12"), "2026-10-12", "2026-10-13T17:00:00"},
		{"a zero delay resolved after the time of day moves to a future day", catalogue, LatestIntent{DelayDays: 0, DeadlineTime: "03:00:00", MajorUpgrades: MajorUpgradesInclude}, longAgo, utcDay("2026-09-28"), "2026-09-28", "2026-09-30T03:00:00"},
		{"still ahead keeps the posting-date anchor", catalogue, laptopIntent, longAgo, utcDay("2026-09-28"), "2026-09-28", "2026-09-29T17:00:00"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := resolve(t, LatestResolveInput{Intent: tc.intent, Catalogue: tc.catalogue, Now: tc.now, IntentSetAt: tc.setAt})
			requireEffective(t, got, LatestResolved, "27.0.1", tc.deadline)
			if got.Effective.AnchorDate != tc.anchor {
				t.Fatalf("anchor = %s, want %s", got.Effective.AnchorDate, tc.anchor)
			}
		})
	}
	// Across times of day, delays and clocks no new target is ever behind the horizon.
	for _, tod := range []string{"00:00:00", "03:00:00", "12:00:00", "17:00:00", "23:59:59"} {
		for delay := 0; delay <= 3; delay++ {
			for hour := 0; hour < 24; hour += 5 {
				now := utcDay("2026-10-01").Add(time.Duration(hour-15) * time.Hour)
				got := resolve(t, LatestResolveInput{Intent: LatestIntent{DelayDays: delay, DeadlineTime: tod, MajorUpgrades: MajorUpgradesInclude}, Catalogue: catalogue, Now: now})
				if got.Effective.Deadline <= latestHorizon(now) {
					t.Fatalf("delay %d at %s resolved %s at %s, behind %s", delay, tod, got.Effective.Deadline, now, latestHorizon(now))
				}
			}
		}
	}
}

func TestResolveLatestPendingAndRetainedWhenNothingQualifies(t *testing.T) {
	supplemental := ordinaryRelease("27.1", "26B771400a", "2026-08-01")
	extra, prerequisite := "(a)", "26B100"
	supplemental.ProductVersionExtra, supplemental.PrerequisiteBuild = &extra, &prerequisite
	none := catalogueOf(supplemental)
	got := resolve(t, LatestResolveInput{Intent: laptopIntent, Catalogue: none, Now: utcDay("2026-10-07")})
	if got.State != LatestPending || got.Effective != nil || got.Candidate != nil {
		t.Fatalf("nothing qualifies = %+v", got)
	}
	prior := &ResolvedUpdate{ProductVersion: "27.0", Builds: []string{"26A428"}, PostingDate: "2026-09-14", AnchorDate: "2026-09-14", DelayDays: 1, Deadline: "2026-09-15T17:00:00"}
	got = resolve(t, LatestResolveInput{Intent: laptopIntent, Catalogue: none, Now: utcDay("2026-10-07"), Prior: prior})
	if got.State != LatestRetained || !sameUpdate(got.Effective, prior) {
		t.Fatalf("prior not kept: %+v", got)
	}
}

func TestResolveLatestNewReleaseAfterResolutionRetargetsAtOnce(t *testing.T) {
	first := catalogueOf(ordinaryRelease("27.0", "26A428", "2026-09-14"))
	resolved := resolve(t, LatestResolveInput{Intent: laptopIntent, Catalogue: first, Now: utcDay("2026-09-14")})
	requireEffective(t, resolved, LatestResolved, "27.0", "2026-09-15T17:00:00")
	prior := resolved.Effective

	next := catalogueOf(ordinaryRelease("27.0", "26A428", "2026-09-14"), ordinaryRelease("27.0.1", "26A434", "2026-09-28"))
	// Before it is posted the existing target and deadline stand.
	same := resolve(t, LatestResolveInput{Intent: laptopIntent, Catalogue: next, Now: utcDay("2026-09-27"), Prior: prior})
	requireEffective(t, same, LatestResolved, "27.0", "2026-09-15T17:00:00")
	// The day it is posted it is the target: a different OS version, a retarget and not an extension.
	moved := resolve(t, LatestResolveInput{Intent: laptopIntent, Catalogue: next, Now: utcDay("2026-09-28"), Prior: prior})
	requireEffective(t, moved, LatestResolved, "27.0.1", "2026-09-29T17:00:00")
	if moved.Hold != nil {
		t.Fatalf("a retarget was treated as an extension: %+v", moved.Hold)
	}
}

func TestResolveLatestRefusesToExtendAnExistingDeadline(t *testing.T) {
	catalogue := catalogueOf(ordinaryRelease("27.0.1", "26A434", "2026-09-28"))
	pinned := "26A434"
	prior := &ResolvedUpdate{ProductVersion: "27.0.1", Builds: []string{"26A434"}, TargetBuildVersion: &pinned, PostingDate: "2026-09-28", AnchorDate: "2026-09-28", DelayDays: 1, ReleaseAgeDays: 1, Deadline: "2026-09-29T17:00:00"}
	now := utcDay("2026-09-29").Add(-5*time.Hour - 30*time.Minute) // the 29th, 10:00Z: the prior deadline is still ahead in UTC
	// Re-setting the intent with a longer delay restarts the delay from the day it is set.
	longer := LatestIntent{DelayDays: 10, DeadlineTime: "17:00:00", MajorUpgrades: MajorUpgradesInclude}
	setAt := utcDay("2026-09-29")
	exact := LatestHold{Version: "27.0.1", BeforeDeadline: "2026-09-29T17:00:00", AfterDeadline: "2026-10-09T17:00:00"}

	held := resolve(t, LatestResolveInput{Intent: longer, Catalogue: catalogue, Now: now, Prior: prior, IntentSetAt: setAt})
	if held.State != LatestHeld || !sameUpdate(held.Effective, prior) || held.Candidate == nil || held.Candidate.Deadline != exact.AfterDeadline || held.Hold == nil || *held.Hold != exact || held.Acknowledged != nil {
		t.Fatalf("an extension was not held: %+v", held)
	}
	if updateenforcement.Check(latestPtr(prior.enforcement()), latestPtr(held.Candidate.enforcement())) != updateenforcement.Extended {
		t.Fatal("hold disagrees with updateenforcement.Check")
	}

	acknowledge := func(hold LatestHold, reason string) *LatestAcknowledgement {
		return &LatestAcknowledgement{LatestHold: hold, Reason: reason}
	}
	wrongAfter, wrongBefore, wrongVersion := exact, exact, exact
	wrongAfter.AfterDeadline = "2026-10-10T17:00:00"
	wrongBefore.BeforeDeadline = "2026-09-28T17:00:00"
	wrongVersion.Version = "27.0"
	for name, ack := range map[string]*LatestAcknowledgement{
		"wrong after deadline":  acknowledge(wrongAfter, "approved"),
		"wrong before deadline": acknowledge(wrongBefore, "approved"),
		"wrong version":         acknowledge(wrongVersion, "approved"),
		"blank reason":          acknowledge(exact, "  \t"),
		"reason over the bound": acknowledge(exact, strings.Repeat("r", 1<<20)),
	} {
		t.Run("refused with "+name, func(t *testing.T) {
			got := resolve(t, LatestResolveInput{Intent: longer, Catalogue: catalogue, Now: now, Prior: prior, IntentSetAt: setAt, Acknowledgement: ack})
			if got.State != LatestHeld || !sameUpdate(got.Effective, prior) {
				t.Fatalf("an inexact acknowledgement released the hold: %+v", got)
			}
		})
	}
	released := resolve(t, LatestResolveInput{Intent: longer, Catalogue: catalogue, Now: now, Prior: prior, IntentSetAt: setAt, Acknowledgement: acknowledge(exact, "owner approved a longer window")})
	requireEffective(t, released, LatestResolved, "27.0.1", exact.AfterDeadline)
	if released.Acknowledged == nil || *released.Acknowledged != exact {
		t.Fatalf("acknowledged extension not reported: %+v", released)
	}
	// Moving only the time of day later is an extension too.
	later := resolve(t, LatestResolveInput{Intent: LatestIntent{DelayDays: 1, DeadlineTime: "18:00:00", MajorUpgrades: MajorUpgradesInclude}, Catalogue: catalogue, Now: now, Prior: prior})
	if later.State != LatestHeld || later.Hold == nil || later.Hold.AfterDeadline != "2026-09-30T18:00:00" {
		t.Fatalf("a later time of day was not held: %+v", later)
	}
	// An unchanged intent resolves to the very same deadline, and so does one
	// resolved long after that deadline passed: recomputing never moves it.
	unchanged := resolve(t, LatestResolveInput{Intent: laptopIntent, Catalogue: catalogue, Now: now, Prior: prior})
	requireEffective(t, unchanged, LatestResolved, "27.0.1", "2026-09-29T17:00:00")
	afterwards := resolve(t, LatestResolveInput{Intent: laptopIntent, Catalogue: catalogue, Now: utcDay("2026-10-20"), Prior: prior})
	requireEffective(t, afterwards, LatestResolved, "27.0.1", "2026-09-29T17:00:00")
	if afterwards.Hold != nil || afterwards.Effective.AnchorDate != "2026-09-28" {
		t.Fatalf("a past deadline was re-anchored: %+v", afterwards)
	}
	// A shorter deadline that is still ahead is allowed without one; one that is
	// not ahead leaves the existing deadline alone.
	farPrior := *prior
	farPrior.Deadline = "2026-10-11T17:00:00"
	shorter := resolve(t, LatestResolveInput{Intent: LatestIntent{DelayDays: 3, DeadlineTime: "17:00:00", MajorUpgrades: MajorUpgradesInclude}, Catalogue: catalogue, Now: utcDay("2026-10-02"), Prior: &farPrior, IntentSetAt: utcDay("2026-10-02")})
	requireEffective(t, shorter, LatestResolved, "27.0.1", "2026-10-05T17:00:00")
	notAhead := resolve(t, LatestResolveInput{Intent: LatestIntent{DelayDays: 0, DeadlineTime: "17:00:00", MajorUpgrades: MajorUpgradesInclude}, Catalogue: catalogue, Now: utcDay("2026-10-02"), Prior: &farPrior, IntentSetAt: utcDay("2026-10-02")})
	requireEffective(t, notAhead, LatestResolved, "27.0.1", "2026-10-11T17:00:00")
}

func TestResolveLatestNeverTargetsAnOlderVersionThanThePrior(t *testing.T) {
	prior := &ResolvedUpdate{ProductVersion: "27.0.1", Builds: []string{"26A434"}, PostingDate: "2026-09-28", AnchorDate: "2026-09-28", DelayDays: 1, Deadline: "2026-09-29T17:00:00"}
	// 27.0.1 has left the catalogue; only 27.0 qualifies now.
	catalogue := catalogueOf(ordinaryRelease("27.0", "26A428", "2026-09-14"))
	got := resolve(t, LatestResolveInput{Intent: laptopIntent, Catalogue: catalogue, Now: utcDay("2026-10-20"), Prior: prior})
	if got.State != LatestRetained || !sameUpdate(got.Effective, prior) || got.Candidate == nil || got.Candidate.ProductVersion != "27.0" {
		t.Fatalf("a regression to an older release was resolved: %+v", got)
	}
}

func TestResolveLatestMajorUpgrades(t *testing.T) {
	catalogue := catalogueOf(ordinaryRelease("26.7.1", "25G241", "2026-09-28"), ordinaryRelease("26.7.2", "25G300", "2026-10-05"), ordinaryRelease("27.0.1", "26A434", "2026-09-28"))
	now := utcDay("2026-10-06")
	exclude := LatestIntent{DelayDays: 1, DeadlineTime: "17:00:00", MajorUpgrades: MajorUpgradesExclude}
	for _, tc := range []struct {
		name    string
		intent  LatestIntent
		current string
		prior   *ResolvedUpdate
		state   LatestState
		version string
	}{
		{"exclude stays in the device line", exclude, "26.6", nil, LatestResolved, "26.7.2"},
		{"exclude with a bare major is the same", exclude, "26", nil, LatestResolved, "26.7.2"},
		{"the default (unset) crosses to the new major", LatestIntent{DelayDays: 1, DeadlineTime: "17:00:00"}, "26.6", nil, LatestResolved, "27.0.1"},
		{"include crosses to the new major", LatestIntent{DelayDays: 1, DeadlineTime: "17:00:00", MajorUpgrades: MajorUpgradesInclude}, "26.6", nil, LatestResolved, "27.0.1"},
		{"the line can be the new major", exclude, "27.0", nil, LatestResolved, "27.0.1"},
		{"the prior fixes the line when none is supplied", exclude, "", &ResolvedUpdate{ProductVersion: "26.7.1", Builds: []string{"25G241"}, PostingDate: "2026-09-28", AnchorDate: "2026-09-28", DelayDays: 1, Deadline: "2026-09-29T17:00:00"}, LatestResolved, "26.7.2"},
		{"no line and no prior resolves nothing", exclude, "", nil, LatestPending, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := resolve(t, LatestResolveInput{Intent: tc.intent, Catalogue: catalogue, Now: now, CurrentMajor: tc.current, Prior: tc.prior})
			if got.State != tc.state || (tc.version != "" && (got.Effective == nil || got.Effective.ProductVersion != tc.version)) || (tc.version == "" && got.Effective != nil) {
				t.Fatalf("got %q %s %+v, want %q %q", got.State, got.Reason, got.Effective, tc.state, tc.version)
			}
		})
	}
	if _, err := ResolveLatest(LatestResolveInput{Intent: exclude, Catalogue: catalogue, Now: now, IntentSetAt: longAgo, CurrentMajor: "twenty-six"}); !errors.Is(err, ErrLatestMajorInvalid) {
		t.Fatalf("invalid current major: %v", err)
	}
}

func TestResolveLatestCatalogueSelection(t *testing.T) {
	supplemental := ordinaryRelease("27.1", "26B771400a", "2026-08-01")
	extra := "(a)"
	prerequisite := "26B100"
	supplemental.ProductVersionExtra, supplemental.PrerequisiteBuild = &extra, &prerequisite
	expired := ordinaryRelease("27.3", "26D1", "2026-01-01")
	expired.Sources[0].ExpirationDate = "2026-09-01"
	future := ordinaryRelease("27.4", "26E1", "2026-12-01")
	backgroundOnly := ordinaryRelease("27.5", "26F1", "2026-08-01")
	backgroundOnly.Sources[0].SourceSet = "background-security-improvement"
	managed := ordinaryRelease("27.2", "26C1", "2026-08-01")
	managed.Sources[0].SourceSet = "managed"
	ios := ordinaryRelease("99.0", "99A1", "2026-08-01")
	ios.OSFamily = "iOS"
	catalogue := catalogueOf(supplemental, expired, future, backgroundOnly, ios, managed)
	got := resolve(t, LatestResolveInput{Intent: laptopIntent, Catalogue: catalogue, Now: utcDay("2026-10-01")})
	requireEffective(t, got, LatestResolved, "27.2", "2026-10-02T17:00:00")

	// One version, two builds and two postings: the earliest posting dates it and
	// the build is left unpinned because pinning one would exclude the sibling.
	sibling := catalogueOf(ordinaryRelease("27.0.1", "26A5434", "2026-10-05"), ordinaryRelease("27.0.1", "26A434", "2026-09-28"))
	got = resolve(t, LatestResolveInput{Intent: laptopIntent, Catalogue: sibling, Now: utcDay("2026-10-06")})
	if got.Effective == nil || got.Effective.PostingDate != "2026-09-28" || got.Effective.TargetBuildVersion != nil || !reflect.DeepEqual(got.Effective.Builds, []string{"26A434", "26A5434"}) {
		t.Fatalf("sibling builds = %+v", got.Effective)
	}
	// One build in two source sets is dated by the earlier posting.
	both := ordinaryRelease("27.0", "26A428", "2026-09-14")
	both.Sources = append(both.Sources, ReleaseSource{SourceSet: "managed", PostingDate: "2026-09-10", ExpirationDate: "2027-12-31", SupportedDevices: []string{"J700AP"}})
	got = resolve(t, LatestResolveInput{Intent: laptopIntent, Catalogue: catalogueOf(both), Now: utcDay("2026-10-06")})
	if got.Effective == nil || got.Effective.PostingDate != "2026-09-10" {
		t.Fatalf("two sources = %+v", got.Effective)
	}
	// A single build is pinned, and the payload round-trips through the shared parser.
	single := resolve(t, LatestResolveInput{Intent: laptopIntent, Catalogue: catalogueOf(ordinaryRelease("27.0.1", "26A434", "2026-09-28")), Now: utcDay("2026-10-06")})
	if single.Effective.TargetBuildVersion == nil || *single.Effective.TargetBuildVersion != "26A434" {
		t.Fatalf("single build not pinned: %+v", single.Effective)
	}
	for _, update := range []*ResolvedUpdate{single.Effective, got.Effective} {
		payload, err := update.Payload()
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := updateenforcement.Parse(payload)
		if err != nil || parsed.TargetOSVersion != update.ProductVersion || parsed.TargetLocalDateTime != update.Deadline || (parsed.TargetBuildVersion == nil) != (update.TargetBuildVersion == nil) {
			t.Fatalf("payload %s parsed as %+v (%v)", payload, parsed, err)
		}
	}
}

func TestResolveLatestRecordedCatalogue(t *testing.T) {
	raw, err := os.ReadFile("testdata/gdmf-pmv-20260930.json")
	if err != nil {
		t.Fatal(err)
	}
	catalogue, err := ParseCatalogue(raw)
	if err != nil {
		t.Fatal(err)
	}
	before := catalogue
	laptop := resolve(t, LatestResolveInput{Intent: laptopIntent, Catalogue: catalogue, Now: utcDay("2026-09-30")})
	// Posted 09-28 + 1 day is already behind some device clocks on the 30th: counted from the resolution day.
	requireEffective(t, laptop, LatestResolved, "27.0.1", "2026-10-01T17:00:00")
	if laptop.Effective.ReleaseAgeDays != 2 || laptop.Effective.PostingDate != "2026-09-28" || laptop.Effective.TargetBuildVersion != nil || len(laptop.Effective.Builds) != 2 {
		t.Fatalf("laptop evidence = %+v", laptop.Effective)
	}
	server := resolve(t, LatestResolveInput{Intent: serverIntent, Catalogue: catalogue, Now: utcDay("2026-09-30")})
	requireEffective(t, server, LatestResolved, "27.0.1", "2026-10-08T03:00:00")
	if again := resolve(t, LatestResolveInput{Intent: serverIntent, Catalogue: catalogue, Now: utcDay("2026-09-30")}); !reflect.DeepEqual(again, server) || !reflect.DeepEqual(before, catalogue) {
		t.Fatal("resolution is not a pure function of its inputs")
	}
}

func TestResolveLatestRolesAreIndependentAndNeverConflict(t *testing.T) {
	catalogue := catalogueOf(ordinaryRelease("27.0", "26A428", "2026-09-14"), ordinaryRelease("27.0.1", "26A434", "2026-09-28"))
	inputs := []RoleLatestInput{{Role: "server", Intent: serverIntent, IntentSetAt: longAgo}, {Role: "laptop", Intent: laptopIntent, IntentSetAt: longAgo}}

	got, err := ResolveLatestRoles(catalogue, utcDay("2026-09-28"), inputs)
	if err != nil || len(got) != 2 || got[0].Role != "laptop" || got[1].Role != "server" {
		t.Fatalf("roles = %+v (%v)", got, err)
	}
	// One OS version, two deadlines: no device is in both cohorts.
	requireEffective(t, got[0].Resolution, LatestResolved, "27.0.1", "2026-09-29T17:00:00")
	requireEffective(t, got[1].Resolution, LatestResolved, "27.0.1", "2026-10-08T03:00:00")
	priors := map[string]*ResolvedUpdate{"laptop": got[0].Resolution.Effective, "server": got[1].Resolution.Effective}

	// A hold on one cohort leaves the other untouched, and its acknowledgement
	// cannot be spent on the other cohort.
	longer := LatestIntent{DelayDays: 5, DeadlineTime: "17:00:00", MajorUpgrades: MajorUpgradesInclude}
	hold := LatestHold{Version: "27.0.1", BeforeDeadline: "2026-09-29T17:00:00", AfterDeadline: "2026-10-03T17:00:00"}
	inputs = []RoleLatestInput{
		{Role: "laptop", Intent: longer, IntentSetAt: utcDay("2026-09-28"), Prior: priors["laptop"]},
		{Role: "server", Intent: serverIntent, IntentSetAt: longAgo, Prior: priors["server"], Acknowledgement: &LatestAcknowledgement{LatestHold: hold, Reason: "approved"}},
	}
	got, err = ResolveLatestRoles(catalogue, utcDay("2026-09-28"), inputs)
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Resolution.State != LatestHeld || !sameUpdate(got[0].Resolution.Effective, priors["laptop"]) || got[1].Resolution.State != LatestResolved || got[1].Resolution.Acknowledged != nil {
		t.Fatalf("cohorts were not independent: laptop=%+v server=%+v", got[0].Resolution, got[1].Resolution)
	}

	// One cohort's invalid intent is reported on that cohort alone.
	inputs = []RoleLatestInput{{Role: "laptop", Intent: LatestIntent{DelayDays: 91, DeadlineTime: "17:00:00"}, IntentSetAt: longAgo, Prior: priors["laptop"]}, {Role: "server", Intent: serverIntent, IntentSetAt: longAgo}}
	got, err = ResolveLatestRoles(catalogue, utcDay("2026-09-28"), inputs)
	if err != nil || got[0].Error == "" || got[0].Resolution.State != LatestUnresolved || !sameUpdate(got[0].Resolution.Effective, priors["laptop"]) || got[1].Error != "" || got[1].Resolution.State != LatestResolved {
		t.Fatalf("one cohort's error leaked: %+v (%v)", got, err)
	}

	for name, bad := range map[string][]RoleLatestInput{
		"duplicate cohort": {{Role: "laptop", Intent: laptopIntent}, {Role: "laptop", Intent: serverIntent}},
		"unknown cohort":   {{Role: "kiosk", Intent: laptopIntent}},
	} {
		if _, err := ResolveLatestRoles(catalogue, utcDay("2026-10-08"), bad); err == nil || (!errors.Is(err, ErrLatestDuplicateRole) && !errors.Is(err, ErrLatestUnknownRole)) {
			t.Fatalf("%s accepted: %v", name, err)
		}
	}
}

func TestLatestIntentValidationUsesTheLimitsFile(t *testing.T) {
	limits, err := adminapi.LimitsV1()
	if err != nil || limits.SoftwareUpdateLatestMaximumDelayDays != 90 {
		t.Fatalf("limits = %+v (%v)", limits, err)
	}
	for _, intent := range []LatestIntent{{0, "00:00:00", ""}, {90, "23:59:59", MajorUpgradesInclude}, {1, "17:00:00", MajorUpgradesExclude}} {
		if err := intent.Validate(); err != nil {
			t.Fatalf("%+v rejected: %v", intent, err)
		}
	}
	for _, intent := range []LatestIntent{{-1, "17:00:00", ""}, {91, "17:00:00", ""}, {1, "", ""}, {1, "24:00:00", ""}, {1, "17:00", ""}, {1, "5pm", ""}, {1, "17:00:00Z", ""}, {1, "17:60:00", ""}, {1, "17:00:00", "always"}} {
		if err := intent.Validate(); !errors.Is(err, ErrLatestIntentInvalid) {
			t.Fatalf("%+v accepted: %v", intent, err)
		}
	}
	catalogue := catalogueOf(ordinaryRelease("27.0", "26A428", "2026-09-14"))
	base := LatestResolveInput{Intent: laptopIntent, Catalogue: catalogue, Now: utcDay("2026-10-01"), IntentSetAt: longAgo}
	bad := base
	bad.Intent = LatestIntent{DelayDays: 91, DeadlineTime: "17:00:00"}
	if _, err := ResolveLatest(bad); !errors.Is(err, ErrLatestIntentInvalid) {
		t.Fatalf("out-of-bound intent resolved: %v", err)
	}
	bad = base
	bad.Catalogue = Catalogue{}
	if _, err := ResolveLatest(bad); !errors.Is(err, ErrLatestCatalogue) {
		t.Fatalf("empty catalogue context: %v", err)
	}
	bad = base
	bad.Now = time.Time{}
	if _, err := ResolveLatest(bad); !errors.Is(err, ErrLatestCatalogue) {
		t.Fatalf("missing clock: %v", err)
	}
	bad = base
	bad.IntentSetAt = time.Time{}
	if _, err := ResolveLatest(bad); !errors.Is(err, ErrLatestCatalogue) {
		t.Fatalf("missing intent date: %v", err)
	}
	bad = base
	bad.Prior = &ResolvedUpdate{ProductVersion: "twenty-seven", Deadline: "2026-09-29T17:00:00"}
	if _, err := ResolveLatest(bad); !errors.Is(err, ErrLatestPriorUnreadable) {
		t.Fatalf("unreadable prior: %v", err)
	}
}

func sameUpdate(a, b *ResolvedUpdate) bool {
	return a != nil && b != nil && reflect.DeepEqual(*a, *b)
}
func latestPtr[T any](value T) *T { return &value }

// BMC-0440: an unset mode follows new majors (include); an explicit mode is kept.
func TestLatestIntentMajorUpgradesDefaultsToInclude(t *testing.T) {
	if got := (LatestIntent{DelayDays: 1, DeadlineTime: "17:00:00"}).Normalized().MajorUpgrades; got != MajorUpgradesInclude {
		t.Fatalf("unset mode normalized to %q, want %q", got, MajorUpgradesInclude)
	}
	for _, mode := range []string{MajorUpgradesExclude, MajorUpgradesInclude} {
		if got := (LatestIntent{DelayDays: 1, DeadlineTime: "17:00:00", MajorUpgrades: mode}).Normalized().MajorUpgrades; got != mode {
			t.Fatalf("explicit %q normalized to %q", mode, got)
		}
	}
}
