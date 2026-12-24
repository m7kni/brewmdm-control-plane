package versionceiling

import (
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-protocol/go/packageversion"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func ceiling(kind, identity, maximum string) protocol.VersionCeilingV1 {
	return protocol.VersionCeilingV1{Package: protocol.EffectivePolicyBundleV2PackageReference{Kind: protocol.EffectivePolicyBundleV2PackageReferenceKind(kind), Identity: identity}, MaximumVersion: maximum}
}

func TestNormalizeSortsAndRefusesWhatCannotBeSigned(t *testing.T) {
	authored := []protocol.VersionCeilingV1{ceiling("formula", "homebrew/core/wget", "1.24.5_1"), ceiling("cask", "homebrew/cask/firefox", "120.0"), ceiling("formula", "homebrew/core/git", "2.40")}
	original := slices.Clone(authored)
	got, err := Normalize(authored)
	want := []protocol.VersionCeilingV1{authored[1], authored[2], authored[0]}
	if err != nil || !slices.Equal(got, want) || !slices.Equal(authored, original) {
		t.Fatalf("Normalize() = %v, %v", got, err)
	}
	if empty, err := Normalize([]protocol.VersionCeilingV1{}); err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("empty set = %v, %v", empty, err)
	}
	refused := map[string][]protocol.VersionCeilingV1{
		"duplicate":             {ceiling("formula", "homebrew/core/git", "2.40"), ceiling("formula", "homebrew/core/git", "2.41")},
		"unknown kind":          {ceiling("tap", "homebrew/core/git", "2.40")},
		"unqualified identity":  {ceiling("formula", "git", "2.40")},
		"floating version":      {ceiling("cask", "homebrew/cask/firefox", "latest")},
		"nonnumeric version":    {ceiling("formula", "homebrew/core/git", "2.40-rc1")},
		"cask comma version":    {ceiling("cask", "homebrew/cask/firefox", "1.2,3")},
		"cask formula revision": {ceiling("cask", "homebrew/cask/firefox", "1.2_1")},
		"empty version":         {ceiling("formula", "homebrew/core/git", "")},
	}
	tooMany := []protocol.VersionCeilingV1{}
	for i := uint64(0); i <= packageversion.VersionCeilingsEntriesV1; i++ {
		tooMany = append(tooMany, ceiling("formula", "homebrew/core/p"+strconv.FormatUint(i, 10), "1"))
	}
	refused["too many"] = tooMany
	for name, values := range refused {
		if _, err := Normalize(values); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: error = %v, want ErrInvalid", name, err)
		}
	}
	if _, err := Normalize(tooMany[:packageversion.VersionCeilingsEntriesV1]); err != nil {
		t.Errorf("the protocol maximum was refused: %v", err)
	}
}

// Homebrew reports example/homebrew-tools/widget as example/tools/widget.
func TestNormalizeNamesPackagesAsHomebrewReportsThem(t *testing.T) {
	got, err := Normalize([]protocol.VersionCeilingV1{ceiling("formula", "example/homebrew-tools/widget", "2.0")})
	if err != nil || !slices.Equal(got, []protocol.VersionCeilingV1{ceiling("formula", "example/tools/widget", "2.0")}) {
		t.Errorf("Normalize() = %v, %v, want example/tools/widget", got, err)
	}
	if _, err := Normalize([]protocol.VersionCeilingV1{ceiling("formula", "example/homebrew-tools/widget", "2.0"), ceiling("formula", "example/tools/widget", "3.0")}); !errors.Is(err, ErrInvalid) {
		t.Errorf("one package under two names: error = %v, want ErrInvalid", err)
	}
	if got := qualifiedIdentity("formula", "example/homebrew-tools/widget"); got != "example/tools/widget" {
		t.Errorf("an operation on %s would not meet its ceiling", got)
	}
}

func TestOnlyAProvenObservationIsAdmitted(t *testing.T) {
	for _, test := range []struct {
		name     string
		observed observation
		want     bool
	}{
		{"nothing observed", observation{}, false},
		{"available below", observation{exact: []string{"1.9"}}, true},
		{"available equal by value", observation{exact: []string{"2.0"}}, true},
		{"available above", observation{exact: []string{"2.0.1"}}, false},
		{"byte order is not version order", observation{exact: []string{"10"}}, false},
		{"revision above", observation{exact: []string{"2_1"}}, false},
		{"available incomparable", observation{exact: []string{"1.9-rc1"}}, false},
		{"available floating", observation{exact: []string{"latest"}}, false},
		{"one of two sources above", observation{exact: []string{"1.9", "2.1"}}, false},
		{"one of two sources incomparable", observation{exact: []string{"1.9", "HEAD"}}, false},
		{"up to date within", observation{installed: true, versions: []string{"1.0", "2"}}, true},
		{"up to date above", observation{installed: true, versions: []string{"2.1"}}, false},
		{"up to date incomparable", observation{installed: true, versions: []string{"2a"}}, false},
		{"outdated with no reported target", observation{installed: true, outdated: true, versions: []string{"1.0"}}, false},
		{"self-updating with no reported target", observation{installed: true, selfUpdating: true, versions: []string{"1.0"}}, false},
		{"catalogue below", observation{stable: []string{"1.9"}}, true},
		{"catalogue equal may carry a revision", observation{stable: []string{"2"}}, false},
		{"catalogue above", observation{stable: []string{"2.1"}}, false},
		{"catalogue incomparable", observation{stable: []string{"HEAD"}}, false},
		{"complete version within beside an equal catalogue", observation{exact: []string{"2"}, stable: []string{"2"}}, true},
		{"complete version within beside a newer catalogue", observation{exact: []string{"2"}, stable: []string{"2.1"}}, false},
		{"complete version above beside an older catalogue", observation{exact: []string{"2_1"}, stable: []string{"1.9"}}, false},
		{"up to date within beside an equal catalogue", observation{installed: true, versions: []string{"2"}, stable: []string{"2"}}, true},
	} {
		if got := test.observed.admittedBy("formula", "2", false); got != test.want {
			t.Errorf("%s: admitted = %t, want %t", test.name, got, test.want)
		}
	}
	// A ceiling's own revision does not make an equal catalogue version provable.
	for maximum, want := range map[string]bool{"2_3": false, "2": false, "2.0.0_9": false, "2.0.1": true, "3_0": true} {
		if got := (observation{stable: []string{"2"}}).admittedBy("formula", maximum, false); got != want {
			t.Errorf("catalogue 2 under %s: admitted = %t, want %t", maximum, got, want)
		}
	}
	// A greedy cask upgrade needs a reported newest version.
	current := observation{installed: true, versions: []string{"1.0"}}
	if current.admittedBy("cask", "2", true) || !current.admittedBy("cask", "2", false) {
		t.Error("an installed cask version was read as the newest one")
	}
	current.exact = []string{"1.5"}
	if !current.admittedBy("cask", "2", true) {
		t.Error("a reported newest cask version was not admitted")
	}
}

func TestOnlyTheSkipPolicyTrustsTheOutdatedRead(t *testing.T) {
	include, skip := protocol.HomebrewCaskUpgradePolicyV1IncludeSelfUpdating, protocol.HomebrewCaskUpgradePolicyV1SkipSelfUpdating
	if !greedyCaskUpgrade("cask", nil) || !greedyCaskUpgrade("cask", &include) || greedyCaskUpgrade("cask", &skip) || greedyCaskUpgrade("formula", nil) {
		t.Error("the wrong upgrades trust the non-greedy outdated read")
	}
}

func TestSummaryKeepsEvidenceClassesApart(t *testing.T) {
	ids := []uuid.UUID{uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()}
	pkg := Package{Kind: "formula", Identity: "homebrew/core/git"}
	observations := map[observationKey]readObservation{
		{ids[0], pkg}: {observation: observation{installed: true, outdated: true, versions: []string{"2.40"}, exact: []string{"2.42"}}},
		{ids[1], pkg}: {observation: observation{installed: true, outdated: true, versions: []string{"2.40"}, exact: []string{"2.9"}}},
		{ids[2], pkg}: {observation: observation{installed: true, versions: []string{"2.41"}}},
		{ids[3], pkg}: {observation: observation{installed: true, outdated: true, versions: []string{"2.x"}, exact: []string{"HEAD-abc"}}},
		{ids[4], pkg}: {catalogued: true, observation: observation{stable: []string{"2.43"}}},
		// 2.40 without its revision may be above the ceiling.
		{ids[5], pkg}: {observation: observation{installed: true, outdated: true, versions: []string{"2.39"}, stable: []string{"2.40"}}},
	}
	scope := policyScope{kind: "fleet", revision: 7}
	for index, id := range ids {
		scope.devices = append(scope.devices, scopeDevice{id: id, advertisedSupport: index < 2})
	}
	item, truncated := summarize(scope, ceiling("formula", "homebrew/core/git", "2.40"), observations, 10)
	if truncated || item.Devices != (DeviceCounts{Covered: 7, AdvertisedSupport: 2, Installed: 5, HeldBack: 1, Unproven: 2, AboveCeiling: 1, InstallAboveCeiling: 1}) {
		t.Fatalf("counts = %+v truncated=%t", item.Devices, truncated)
	}
	want := []InstalledVersion{{"2.40", "within", 2}, {"2.39", "within", 1}, {"2.41", "above", 1}, {"2.x", "incomparable", 1}}
	if !slices.Equal(item.Installed, want) {
		t.Fatalf("installed spread = %+v", item.Installed)
	}
	if item.NewestAvailable.State != "observed" || *item.NewestAvailable.Version != "2.43" || !item.NewestAvailable.RevisionOmitted || item.Scope.PolicyRevision != 7 {
		t.Fatalf("newest = %+v scope = %+v", item.NewestAvailable, item.Scope)
	}
	checkIncomparableReports(t, item.NewestAvailable, true)
	if short, cut := summarize(scope, ceiling("formula", "homebrew/core/git", "2.40"), observations, 2); !cut || len(short.Installed) != 2 {
		t.Fatalf("spread bound = %d truncated=%t", len(short.Installed), cut)
	}
	incomparable := newestAvailable("formula", map[string]bool{"HEAD": true})
	if incomparable.State != "incomparable" || incomparable.Version != nil {
		t.Fatalf("incomparable newest = %+v", incomparable)
	}
	checkIncomparableReports(t, incomparable, true)
	for _, test := range []struct {
		available map[string]bool
		version   string
		omitted   bool
	}{
		{map[string]bool{"2.43": false}, "2.43", true},
		{map[string]bool{"2.43": true}, "2.43", false},
		// Revisions still missing after per-endpoint matching remain unknown.
		{map[string]bool{"2.43": false, "2.43_1": true}, "2.43", true},
		{map[string]bool{"2.43": false, "2.43.0": true}, "2.43", true},
		{map[string]bool{"2.43.0": false, "2.43": true}, "2.43.0", true},
		{map[string]bool{"2.44": false, "2.43": true}, "2.44", true},
		{map[string]bool{"2.43": false, "2.44_1": true}, "2.44_1", false},
	} {
		newest := newestAvailable("formula", test.available)
		if newest.State != "observed" || *newest.Version != test.version || newest.RevisionOmitted != test.omitted {
			t.Errorf("newest of %v = %s, omitted %t", test.available, *newest.Version, newest.RevisionOmitted)
		}
		checkIncomparableReports(t, newest, false)
	}
	absent := newestAvailable("formula", nil)
	if absent.State != "unavailable" || absent.Version != nil {
		t.Fatalf("absent newest = %+v", absent)
	}
	checkIncomparableReports(t, absent, false)
}

func checkIncomparableReports(t *testing.T, newest Newest, want bool) {
	t.Helper()
	wire, err := json.Marshal(newest)
	if err != nil {
		t.Fatal(err)
	}
	var qualifier struct {
		HasIncomparableReports *bool `json:"hasIncomparableReports"`
	}
	if err := json.Unmarshal(wire, &qualifier); err != nil {
		t.Fatal(err)
	}
	if qualifier.HasIncomparableReports == nil || *qualifier.HasIncomparableReports != want {
		t.Errorf("newest available %s: want hasIncomparableReports=%t", wire, want)
	}
}
