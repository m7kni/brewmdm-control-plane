package taptrust_test

import (
	"errors"
	"reflect"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/taptrust"
)

const (
	tools = "https://git.example/example/tools.git"
	other = "https://git.example/example/other.git"
)

func policy(identity, remote string) taptrust.Candidate {
	return taptrust.Candidate{Identity: identity, Remote: remote, Source: taptrust.SourcePolicy}
}

func brewfile(identity, remote string) taptrust.Candidate {
	return taptrust.Candidate{Identity: identity, Remote: remote, Source: taptrust.SourceBrewfile}
}

// The first four cases are the resolution group of the protocol's
// managed-tap-trust-decisions-v1 vectors, by id.
func TestResolveFollowsProtocolResolutionVectors(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		candidates []taptrust.Candidate
		entries    []taptrust.Entry
		refusals   []taptrust.Refusal
	}{
		{
			name:       "both-sources-agree",
			candidates: []taptrust.Candidate{policy("example/tools", tools), brewfile("example/tools", tools)},
			entries:    []taptrust.Entry{{Identity: "example/tools", Remote: tools, Sources: []taptrust.Source{taptrust.SourcePolicy, taptrust.SourceBrewfile}}},
			refusals:   []taptrust.Refusal{},
		},
		{
			name:       "policy-entry-remote-absent",
			candidates: []taptrust.Candidate{policy("example/tools", "")},
			entries:    []taptrust.Entry{},
			refusals:   []taptrust.Refusal{{Identity: "example/tools", Reason: taptrust.ReasonRemoteAbsent}},
		},
		{
			name:       "brewfile-entry-remote-absent-despite-policy-remote",
			candidates: []taptrust.Candidate{policy("example/tools", tools), brewfile("example/tools", "")},
			entries:    []taptrust.Entry{},
			refusals:   []taptrust.Refusal{{Identity: "example/tools", Reason: taptrust.ReasonRemoteAbsent}},
		},
		{
			name:       "policy-and-brewfile-disagree",
			candidates: []taptrust.Candidate{policy("example/tools", tools), brewfile("example/tools", other)},
			entries:    []taptrust.Entry{},
			refusals:   []taptrust.Refusal{{Identity: "example/tools", Reason: taptrust.ReasonRemoteConflict}},
		},
		{
			name:       "brewfile only",
			candidates: []taptrust.Candidate{brewfile("example/extras", "https://git.example/example/extras.git")},
			entries:    []taptrust.Entry{{Identity: "example/extras", Remote: "https://git.example/example/extras.git", Sources: []taptrust.Source{taptrust.SourceBrewfile}}},
			refusals:   []taptrust.Refusal{},
		},
		{
			name:       "two Brewfiles naming the same pair coalesce",
			candidates: []taptrust.Candidate{brewfile("example/tools", tools), brewfile("example/tools", tools)},
			entries:    []taptrust.Entry{{Identity: "example/tools", Remote: tools, Sources: []taptrust.Source{taptrust.SourceBrewfile}}},
			refusals:   []taptrust.Refusal{},
		},
		{
			name:       "two Brewfiles disagreeing refuse",
			candidates: []taptrust.Candidate{brewfile("example/tools", tools), brewfile("example/tools", other)},
			entries:    []taptrust.Entry{},
			refusals:   []taptrust.Refusal{{Identity: "example/tools", Reason: taptrust.ReasonRemoteConflict}},
		},
		{
			name:       "remote equality is exact bytes, not URL equivalence",
			candidates: []taptrust.Candidate{policy("example/tools", tools), brewfile("example/tools", "https://git.example/example/tools")},
			entries:    []taptrust.Entry{},
			refusals:   []taptrust.Refusal{{Identity: "example/tools", Reason: taptrust.ReasonRemoteConflict}},
		},
		{
			name:       "a remote outside the public tap remote contract refuses",
			candidates: []taptrust.Candidate{brewfile("example/tools", "git@git.example:example/tools.git"), brewfile("example/web", "http://git.example/example/web.git")},
			entries:    []taptrust.Entry{},
			refusals:   []taptrust.Refusal{{Identity: "example/tools", Reason: taptrust.ReasonRemoteNotPublic}, {Identity: "example/web", Reason: taptrust.ReasonRemoteNotPublic}},
		},
		{
			name:       "official taps supply no entries",
			candidates: []taptrust.Candidate{policy("homebrew/core", ""), brewfile("homebrew/cask", "https://github.com/Homebrew/homebrew-cask")},
			entries:    []taptrust.Entry{},
			refusals:   []taptrust.Refusal{},
		},
		{
			name:       "empty intent is a present empty list",
			candidates: nil,
			entries:    []taptrust.Entry{},
			refusals:   []taptrust.Refusal{},
		},
		{
			name: "entries and refusals sort by bytewise identity",
			candidates: []taptrust.Candidate{
				brewfile("zeta/tools", "https://git.example/zeta/tools.git"),
				policy("alpha/tools", "https://git.example/alpha/tools.git"),
				brewfile("middle/tools", ""),
				brewfile("beta/tools", ""),
			},
			entries: []taptrust.Entry{
				{Identity: "alpha/tools", Remote: "https://git.example/alpha/tools.git", Sources: []taptrust.Source{taptrust.SourcePolicy}},
				{Identity: "zeta/tools", Remote: "https://git.example/zeta/tools.git", Sources: []taptrust.Source{taptrust.SourceBrewfile}},
			},
			refusals: []taptrust.Refusal{{Identity: "beta/tools", Reason: taptrust.ReasonRemoteAbsent}, {Identity: "middle/tools", Reason: taptrust.ReasonRemoteAbsent}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			entries, refusals, err := taptrust.Resolve(tc.candidates)
			if err != nil {
				t.Fatal(err)
			}
			if entries == nil || !reflect.DeepEqual(entries, tc.entries) {
				t.Fatalf("entries = %#v, want %#v", entries, tc.entries)
			}
			if refusals == nil || !reflect.DeepEqual(refusals, tc.refusals) {
				t.Fatalf("refusals = %#v, want %#v", refusals, tc.refusals)
			}
		})
	}
}

func TestResolveRefusesMalformedCandidates(t *testing.T) {
	t.Parallel()
	for _, candidate := range []taptrust.Candidate{
		{Identity: "", Remote: tools, Source: taptrust.SourcePolicy},
		{Identity: "example/tools", Remote: tools, Source: "observed-inventory"},
	} {
		if _, _, err := taptrust.Resolve([]taptrust.Candidate{candidate}); !errors.Is(err, taptrust.ErrInvalidCandidate) {
			t.Fatalf("Resolve(%#v) error = %v", candidate, err)
		}
	}
}
