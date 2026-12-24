// Package taptrust derives the managed tap trust set that effective policy v8
// carries as tapTrust (protocol: managed tap trust intent and evidence).
//
// Trust comes only from policy tap entries and activated, delivered Brewfile
// tap entries. Each entry names an exact public remote, or takes the one
// Homebrew itself would clone (WithDefaultRemotes). Admission
// (allowedTaps) and operation authority stay separate: nothing here admits a
// tap or authorises a tap operation.
package taptrust

import (
	"errors"
	"sort"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/tapremote"
)

// Source is one wire value of a tapTrust entry's sources list.
type Source string

const (
	SourcePolicy   Source = "allowed-policy"
	SourceBrewfile Source = "delivered-brewfile"
)

// Candidate is one contributing tap entry. Remote is empty when the entry
// names no remote.
type Candidate struct {
	Identity string
	Remote   string
	Source   Source
	// Unreadable marks an entry that may name a remote nobody could read. No
	// other remote may stand in for it, so the tap is refused.
	Unreadable bool
	// NoDefault marks an entry without a remote whose real remote may differ
	// from the default. It can still mean a remote that another entry names.
	NoDefault bool
}

// Entry is one desired trust pair, in the v8 tapTrust shape.
type Entry struct {
	Identity string   `json:"identity"`
	Remote   string   `json:"remote"`
	Sources  []Source `json:"sources"`
}

// Reason says why an identity is left out of desired trust.
type Reason string

const (
	// ReasonRemoteAbsent: a contributing entry names no remote and none could
	// be derived. Inventory and prior trust never fill the gap.
	ReasonRemoteAbsent Reason = "remote-absent"
	// ReasonRemoteUnreadable: a contributing entry may name a remote in a form
	// that is not a plain string.
	ReasonRemoteUnreadable Reason = "remote-unreadable"
	// ReasonRemoteNotPublic: a remote fails the public tap remote contract.
	ReasonRemoteNotPublic Reason = "remote-not-public"
	// ReasonRemoteConflict: two contributing entries name different remotes.
	ReasonRemoteConflict Reason = "remote-conflict"
	// ReasonLimit: the signed policy already carries as many taps as it can.
	ReasonLimit Reason = "limit-reached"
)

// Refusal is an identity a contributing entry named but desired trust omits.
type Refusal struct {
	Identity string
	Reason   Reason
}

// ErrInvalidCandidate refuses a candidate with no identity or an unknown source.
var ErrInvalidCandidate = errors.New("tap trust candidate is invalid")

// CanonicalIdentity returns the one name Homebrew gives a tap. Homebrew drops a
// homebrew- or linuxbrew- prefix from the repository, then lower-cases the
// name, so user/homebrew-tools and user/tools are the same tap. Reduce every tap
// name with it before comparing. It returns the name unchanged and false when no
// name on the wire can mean that tap: Homebrew would strip a second prefix again
// and act on another tap.
func CanonicalIdentity(name string) (string, bool) {
	user, repository, _ := strings.Cut(name, "/")
	repository = trimRepositoryPrefix(repository)
	user, repository = strings.ToLower(user), strings.ToLower(repository)
	if user == "" || repository == "" || strings.Contains(repository, "/") || trimRepositoryPrefix(repository) != repository {
		return name, false
	}
	if (user == "homebrew" || user == "linuxbrew") && (repository == "core" || repository == "homebrew") {
		return "homebrew/core", true
	}
	return user + "/" + repository, true
}

func trimRepositoryPrefix(repository string) string {
	for _, prefix := range []string{"homebrew-", "linuxbrew-"} {
		if rest, ok := strings.CutPrefix(repository, prefix); ok {
			return rest
		}
	}
	return repository
}

// Resolve returns the desired trust set, sorted by bytewise identity with one
// entry per identity, and the identities it refused, sorted the same way.
// Policy and Brewfile entries coalesce only when they name exactly the same
// remote; comparison is byte equality. A name that is not canonical is refused,
// because the Mac would apply its trust to another tap. Official homebrew/ taps
// supply no entries. An empty result is a non-nil empty list: present, empty
// intent withdraws all managed trust.
//
// The tapTrust entry ceiling lives in the protocol tap-trust limits file; the
// signing producer applies it.
func Resolve(candidates []Candidate) ([]Entry, []Refusal, error) {
	type contribution struct {
		remotes    map[string]bool
		absent     bool
		unreadable bool
		sources    map[Source]bool
	}
	byIdentity := map[string]*contribution{}
	for _, candidate := range candidates {
		if candidate.Identity == "" || candidate.Source != SourcePolicy && candidate.Source != SourceBrewfile {
			return nil, nil, ErrInvalidCandidate
		}
		if strings.HasPrefix(candidate.Identity, "homebrew/") {
			continue
		}
		current := byIdentity[candidate.Identity]
		if current == nil {
			current = &contribution{remotes: map[string]bool{}, sources: map[Source]bool{}}
			byIdentity[candidate.Identity] = current
		}
		current.sources[candidate.Source] = true
		canonical, ok := CanonicalIdentity(candidate.Identity)
		switch {
		case candidate.Unreadable || !ok || canonical != candidate.Identity:
			current.unreadable = true
		case candidate.Remote == "":
			current.absent = true
		default:
			current.remotes[candidate.Remote] = true
		}
	}
	identities := make([]string, 0, len(byIdentity))
	for identity := range byIdentity {
		identities = append(identities, identity)
	}
	sort.Strings(identities)
	entries, refusals := []Entry{}, []Refusal{}
	for _, identity := range identities {
		current := byIdentity[identity]
		if current.unreadable {
			refusals = append(refusals, Refusal{Identity: identity, Reason: ReasonRemoteUnreadable})
			continue
		}
		if current.absent {
			refusals = append(refusals, Refusal{Identity: identity, Reason: ReasonRemoteAbsent})
			continue
		}
		var remote string
		public := true
		for value := range current.remotes {
			remote = value
			if _, ok := tapremote.Canonical(value); !ok {
				public = false
			}
		}
		switch {
		case !public:
			refusals = append(refusals, Refusal{Identity: identity, Reason: ReasonRemoteNotPublic})
		case len(current.remotes) != 1:
			refusals = append(refusals, Refusal{Identity: identity, Reason: ReasonRemoteConflict})
		default:
			sources := []Source{}
			for _, source := range []Source{SourcePolicy, SourceBrewfile} {
				if current.sources[source] {
					sources = append(sources, source)
				}
			}
			entries = append(entries, Entry{Identity: identity, Remote: remote, Sources: sources})
		}
	}
	return entries, refusals, nil
}
