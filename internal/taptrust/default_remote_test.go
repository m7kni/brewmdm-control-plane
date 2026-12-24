package taptrust_test

import (
	"reflect"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/taptrust"
)

func TestCanonicalIdentityFollowsHomebrew(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"example/tools":           "example/tools",
		"example/homebrew-tools":  "example/tools",
		"example/linuxbrew-tools": "example/tools",
		"Example/homebrew-Tools":  "example/tools",
		"homebrew-example/tools":  "homebrew-example/tools",
		"example/homebrewtools":   "example/homebrewtools",
		"homebrew/homebrew-cask":  "homebrew/cask",
		"linuxbrew/homebrew-core": "homebrew/core",
		// Homebrew keeps the second prefix here, so the short name would mean
		// another tap.
		"example/homebrew-homebrew-tools": "",
		"example/Homebrew-Tools":          "",
		"example/homebrew-":               "",
		"example":                         "",
		"/tools":                          "",
		"example/tools/extra":             "",
	} {
		got, ok := taptrust.CanonicalIdentity(name)
		if ok != (want != "") || ok && got != want || !ok && got != name {
			t.Errorf("CanonicalIdentity(%q) = %q, %t, want %q", name, got, ok, want)
		}
	}
}

func TestDefaultRemoteFollowsHomebrew(t *testing.T) {
	t.Parallel()
	for identity, want := range map[string]string{
		"example/tools":          "https://github.com/example/homebrew-tools",
		"example/homebrew-tools": "",
		"example/linuxbrew-core": "",
		"Example/tools":          "",
		"example":                "",
		"example/":               "",
		"/tools":                 "",
		"example/tools/extra":    "",
		"example/to ols":         "",
	} {
		got, ok := taptrust.DefaultRemote(identity)
		if got != want || ok != (want != "") {
			t.Errorf("DefaultRemote(%q) = %q, %t, want %q", identity, got, ok, want)
		}
	}
}

func TestDefaultRemoteNeverCompetesWithAnAuthoredRemote(t *testing.T) {
	t.Parallel()
	both := []taptrust.Source{taptrust.SourcePolicy, taptrust.SourceBrewfile}
	held := policy("example/tools", "")
	held.NoDefault = true
	unread := brewfile("example/tools", "")
	unread.Unreadable = true
	bare := brewfile("example/tools", "")
	bare.NoDefault = true
	for name, tc := range map[string]struct {
		candidates []taptrust.Candidate
		entries    []taptrust.Entry
		refusals   []taptrust.Refusal
	}{
		"bare policy tap": {
			candidates: []taptrust.Candidate{policy("example/tools", "")},
			entries:    []taptrust.Entry{{Identity: "example/tools", Remote: "https://github.com/example/homebrew-tools", Sources: []taptrust.Source{taptrust.SourcePolicy}}},
			refusals:   []taptrust.Refusal{},
		},
		"bare Brewfile line takes the policy remote": {
			candidates: []taptrust.Candidate{brewfile("example/tools", ""), policy("example/tools", tools)},
			entries:    []taptrust.Entry{{Identity: "example/tools", Remote: tools, Sources: both}},
			refusals:   []taptrust.Refusal{},
		},
		"two authored remotes still conflict": {
			candidates: []taptrust.Candidate{policy("example/tools", tools), brewfile("example/tools", other), brewfile("example/tools", "")},
			entries:    []taptrust.Entry{},
			refusals:   []taptrust.Refusal{{Identity: "example/tools", Reason: taptrust.ReasonRemoteConflict}},
		},
		"held policy tap": {
			candidates: []taptrust.Candidate{held},
			entries:    []taptrust.Entry{},
			refusals:   []taptrust.Refusal{{Identity: "example/tools", Reason: taptrust.ReasonRemoteAbsent}},
		},
		"held Brewfile line alone": {
			candidates: []taptrust.Candidate{bare},
			entries:    []taptrust.Entry{},
			refusals:   []taptrust.Refusal{{Identity: "example/tools", Reason: taptrust.ReasonRemoteAbsent}},
		},
		"held Brewfile line beside an authored remote": {
			candidates: []taptrust.Candidate{policy("example/tools", tools), bare},
			entries:    []taptrust.Entry{{Identity: "example/tools", Remote: tools, Sources: both}},
			refusals:   []taptrust.Refusal{},
		},
		"unreadable remote alone": {
			candidates: []taptrust.Candidate{unread},
			entries:    []taptrust.Entry{},
			refusals:   []taptrust.Refusal{{Identity: "example/tools", Reason: taptrust.ReasonRemoteUnreadable}},
		},
		"unreadable remote beside an authored one": {
			candidates: []taptrust.Candidate{policy("example/tools", tools), unread},
			entries:    []taptrust.Entry{},
			refusals:   []taptrust.Refusal{{Identity: "example/tools", Reason: taptrust.ReasonRemoteUnreadable}},
		},
		"name Homebrew would read as another tap": {
			candidates: []taptrust.Candidate{policy("example/homebrew-homebrew-tools", tools)},
			entries:    []taptrust.Entry{},
			refusals:   []taptrust.Refusal{{Identity: "example/homebrew-homebrew-tools", Reason: taptrust.ReasonRemoteUnreadable}},
		},
		"official tap": {
			candidates: []taptrust.Candidate{policy("homebrew/core", "")},
			entries:    []taptrust.Entry{},
			refusals:   []taptrust.Refusal{},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			entries, refusals, err := taptrust.Resolve(taptrust.WithDefaultRemotes(tc.candidates))
			if err != nil || !reflect.DeepEqual(entries, tc.entries) || !reflect.DeepEqual(refusals, tc.refusals) {
				t.Fatalf("Resolve() = %#v, %#v, %v", entries, refusals, err)
			}
		})
	}
}
