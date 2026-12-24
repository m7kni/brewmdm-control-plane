package policy

import (
	"slices"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/taptrust"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// The remote that is signed must be the one the Brewfile or policy names. The
// default may stand in only when it is certain that nothing names another.
func TestSelectTapTrustSignsOnlyASettledRemote(t *testing.T) {
	t.Parallel()
	const (
		tap      = "example/tools"
		written  = "https://git.example/example/tools.git"
		standard = "https://github.com/example/homebrew-tools"
	)
	allowed, fleet := []string{tap}, tapTrustScope{fleet: true}
	// Homebrew reads all three names as the same tap.
	long, both := []string{"example/homebrew-tools"}, []string{"example/homebrew-tools", tap}
	pin := []protocol.TapTrustPairV1{{Identity: tap, Remote: written}}
	files := func(sources ...string) []publishedBrewfile {
		published := []publishedBrewfile{}
		for index, source := range sources {
			published = append(published, publishedBrewfile{contributor: EffectivePolicyExplanationBrewfile{ID: string(rune('a' + index)), Name: "Fixture"}, source: source + "\n"})
		}
		return published
	}
	const (
		bareLine    = `tap "example/tools"`
		writtenLine = `tap "example/tools", "https://git.example/example/tools.git"`
		otherLine   = `tap "example/tools", "https://other.example/example/tools.git"`
		longLine    = `tap "example/homebrew-tools", "https://git.example/example/tools.git"`
		longOther   = `tap "example/homebrew-tools", "https://other.example/example/tools.git"`
	)
	// The fleet pinned the tap after this scoped policy was published.
	latePin := tapTrustScope{fleetTaps: allowed, remoteWithheld: map[string]bool{tap: true}, fleetRemotes: map[string]string{tap: written}}
	for name, tc := range map[string]struct {
		allowed   []string // tap when nil
		terms     []protocol.TapTrustPairV1
		scope     tapTrustScope
		published []publishedBrewfile
		unknown   bool
		remote    string
		refusal   taptrust.Reason
	}{
		"written Brewfile remote":                      {scope: fleet, published: files(writtenLine), remote: written},
		"written Brewfile remote beside a bare line":   {scope: fleet, published: files(bareLine, writtenLine), remote: written},
		"bare Brewfile line":                           {scope: fleet, published: files(bareLine), remote: standard},
		"percent q remote":                             {scope: fleet, published: files(`tap "example/tools", %q(https://git.example/example/tools.git)`), refusal: taptrust.ReasonRemoteUnreadable},
		"percent remote":                               {scope: fleet, published: files(`tap "example/tools", %(https://git.example/example/tools.git)`), refusal: taptrust.ReasonRemoteUnreadable},
		"environment remote":                           {scope: fleet, published: files(`tap "example/tools", ENV.fetch(:X)`), refusal: taptrust.ReasonRemoteUnreadable},
		"unreadable remote beside a policy remote":     {terms: pin, scope: fleet, published: files(`tap "example/tools", ENV.fetch(:X)`), refusal: taptrust.ReasonRemoteUnreadable},
		"policy and Brewfile disagree":                 {terms: pin, scope: fleet, published: files(otherLine), refusal: taptrust.ReasonRemoteConflict},
		"later fleet remote against a scoped Brewfile": {scope: latePin, published: files(otherLine), refusal: taptrust.ReasonRemoteConflict},
		"later fleet remote that the Brewfile names":   {scope: latePin, published: files(writtenLine), remote: written},
		"later fleet remote against a bare line":       {scope: latePin, published: files(bareLine), refusal: taptrust.ReasonRemoteAbsent},
		"later fleet remote against bare policy":       {scope: latePin, refusal: taptrust.ReasonRemoteAbsent},
		"unknown source and bare policy":               {scope: fleet, unknown: true, refusal: taptrust.ReasonRemoteAbsent},
		"unknown source and a bare line":               {scope: fleet, published: files(bareLine), unknown: true, refusal: taptrust.ReasonRemoteAbsent},
		"unparsed source and a bare line":              {scope: fleet, published: files(bareLine, "not a Brewfile"), refusal: taptrust.ReasonRemoteAbsent},
		"unknown source and a written remote":          {scope: fleet, published: files(writtenLine), unknown: true, remote: written},
		"unknown source, a bare line and a policy pin": {terms: pin, scope: fleet, published: files(bareLine), unknown: true, remote: written},
		// One tap under two names still has one remote.
		"long name alone":                             {allowed: long, scope: fleet, remote: standard},
		"linuxbrew name alone":                        {allowed: []string{"example/linuxbrew-tools"}, scope: fleet, remote: standard},
		"long bare line beside a bare policy tap":     {allowed: both, scope: fleet, published: files(`tap "example/homebrew-tools"`), remote: standard},
		"long written line beside a bare policy tap":  {allowed: both, scope: fleet, published: files(longLine), remote: written},
		"mixed-case written line":                     {scope: fleet, published: files(`tap "Example/homebrew-Tools", "https://git.example/example/tools.git"`), remote: written},
		"policy pin against a long line":              {allowed: both, terms: pin, scope: fleet, published: files(longOther), refusal: taptrust.ReasonRemoteConflict},
		"long policy pin against a short line":        {allowed: both, terms: []protocol.TapTrustPairV1{{Identity: long[0], Remote: written}}, scope: fleet, published: files(otherLine), refusal: taptrust.ReasonRemoteConflict},
		"two policy pins under two names":             {allowed: both, terms: []protocol.TapTrustPairV1{{Identity: long[0], Remote: "https://other.example/example/tools.git"}, pin[0]}, scope: fleet, refusal: taptrust.ReasonRemoteConflict},
		"later fleet remote against a long line":      {allowed: long, scope: latePin, published: files(longOther), refusal: taptrust.ReasonRemoteConflict},
		"later fleet remote against a long bare line": {allowed: long, scope: latePin, published: files(`tap "example/homebrew-tools"`), refusal: taptrust.ReasonRemoteAbsent},
		// Ruby reads more from these lines than the parser does.
		"second statement about the tap":         {scope: fleet, published: files(writtenLine + `, trusted: true; ` + otherLine), refusal: taptrust.ReasonRemoteUnreadable},
		"second statement on another tap's line": {scope: fleet, published: files(`tap "example/extras", "https://git.example/example/extras.git", trusted: true; ` + writtenLine), refusal: taptrust.ReasonRemoteAbsent},
		"second statement on a package line":     {scope: fleet, published: files(`brew "wget", link: true; ` + writtenLine), refusal: taptrust.ReasonRemoteAbsent},
		"tap call without a semicolon":           {scope: fleet, published: files(`brew "wget", link: true and ` + writtenLine), refusal: taptrust.ReasonRemoteAbsent},
		"remote in mismatched quotes":            {scope: fleet, published: files(`tap "example/tools", "https://git.example/example/tools.git', trusted: "true"`), refusal: taptrust.ReasonRemoteUnreadable},
		"tap name in mismatched quotes":          {scope: fleet, published: files(`tap "example/tools', trusted: true`), refusal: taptrust.ReasonRemoteUnreadable},
		"semicolon inside a string":              {scope: fleet, published: files(bareLine, `brew "wget", postinstall: "echo \"tap one; two\""`), remote: standard},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			taps := tc.allowed
			if taps == nil {
				taps = allowed
			}
			got, err := selectTapTrust(taps, tc.terms, tc.scope, tc.published, tc.unknown)
			if err != nil {
				t.Fatal(err)
			}
			if tc.refusal != "" {
				if len(got.entries) != 0 || !slices.Equal(got.refusals, []taptrust.Refusal{{Identity: tap, Reason: tc.refusal}}) {
					t.Fatalf("signed %+v, refused %+v, want refusal %s", got.entries, got.refusals, tc.refusal)
				}
				return
			}
			if len(got.refusals) != 0 || len(got.entries) != 1 || got.entries[0].Identity != tap || got.entries[0].Remote != tc.remote {
				t.Fatalf("signed %+v, refused %+v, want %s", got.entries, got.refusals, tc.remote)
			}
		})
	}
}
