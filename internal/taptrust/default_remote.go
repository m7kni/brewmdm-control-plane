package taptrust

import (
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/tapremote"
)

// DefaultRemote is the remote Homebrew clones for a tap named without a URL:
// https://github.com/<user>/homebrew-<repository>. It has no value for an
// identity that is not canonical, or for one whose remote falls outside the
// public tap remote contract.
func DefaultRemote(identity string) (string, bool) {
	canonical, ok := CanonicalIdentity(identity)
	if !ok || canonical != identity {
		return "", false
	}
	user, repository, _ := strings.Cut(identity, "/")
	return tapremote.Canonical("https://github.com/" + user + "/homebrew-" + repository)
}

// WithDefaultRemotes gives each entry that names no remote the one it means.
// When another entry for the same tap names a remote, the bare entry means that
// one; the default never competes with an authored remote. Otherwise it means
// the default Homebrew would clone, unless it is marked NoDefault. An entry left
// bare, or marked Unreadable, makes Resolve refuse the tap instead of trusting a
// guess. Two different authored remotes stay a conflict. The input is not
// changed.
func WithDefaultRemotes(candidates []Candidate) []Candidate {
	authored := map[string]string{}
	for _, candidate := range candidates {
		if candidate.Remote != "" {
			authored[candidate.Identity] = candidate.Remote
		}
	}
	filled := make([]Candidate, 0, len(candidates))
	for _, candidate := range candidates {
		if candidate.Remote == "" && !candidate.Unreadable {
			if remote, ok := authored[candidate.Identity]; ok {
				candidate.Remote = remote
			} else if remote, ok := DefaultRemote(candidate.Identity); ok && !candidate.NoDefault {
				candidate.Remote = remote
			}
		}
		filled = append(filled, candidate)
	}
	return filled
}
