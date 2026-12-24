package policy

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
	"github.com/m7kni/brewmdm-control-plane/internal/tapremote"
	"github.com/m7kni/brewmdm-control-plane/internal/taptrust"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// TapTrustTermRefusal is an ErrActivationInvalid that says which authored tap
// remote was refused. Cause is fixed public text and never holds a value.
type TapTrustTermRefusal struct {
	// Parameter is the path in the request, such as tapTrustTerms.2.remote.
	Parameter string
	Cause     string
}

func (*TapTrustTermRefusal) Error() string { return ErrActivationInvalid.Error() }
func (*TapTrustTermRefusal) Unwrap() error { return ErrActivationInvalid }

// WithTapTrustTerms replaces explicit policy remotes. Admission alone supplies
// no remote, and an operator cannot claim a delivered Brewfile as the source.
func (input AuthoringInput) WithTapTrustTerms(terms []protocol.TapTrustPairV1) (AuthoringInput, error) {
	if len(input.canonical) == 0 {
		return AuthoringInput{}, ErrActivationInvalid
	}
	if uint64(len(terms)) > protocol.TapTrustV1MaximumTaps {
		return AuthoringInput{}, &TapTrustTermRefusal{Parameter: "tapTrustTerms", Cause: fmt.Sprintf("Too many tap remotes. A policy can hold %d.", protocol.TapTrustV1MaximumTaps)}
	}
	var allowed []string
	if input.payload.AllowedTaps != nil {
		allowed = canonicalTaps(*input.payload.AllowedTaps)
	}
	entries := make([]protocol.TapTrustEntryV1, 0, len(terms))
	for index, term := range terms {
		refuse := func(field, cause string) (AuthoringInput, error) {
			return AuthoringInput{}, &TapTrustTermRefusal{Parameter: fmt.Sprintf("tapTrustTerms.%d.%s", index, field), Cause: cause}
		}
		tap := canonicalTap(term.Identity)
		entry := protocol.TapTrustEntryV1{Identity: term.Identity, Remote: term.Remote, Sources: []string{protocol.TapTrustV1SourceAllowedPolicy}}
		named := entry
		named.Remote = "https://example.com/tap"
		_, public := tapremote.Canonical(term.Remote)
		switch {
		case strings.HasPrefix(tap, "homebrew/"):
			return refuse("identity", "An official Homebrew tap cannot have its own remote.")
		case !slices.Contains(allowed, tap):
			return refuse("identity", "This tap is not an allowed tap.")
		case protocol.ValidateTapTrustV1([]protocol.TapTrustEntryV1{named}) != nil:
			return refuse("identity", "Give this tap by its lower-case name.")
		case index > 0 && terms[index-1].Identity >= term.Identity:
			return refuse("identity", "List each tap once, in order of name.")
		case !public:
			return refuse("remote", "This is not a public HTTPS Git address. Use a lower-case host name and the repository path, with no user name, port, query or trailing slash.")
		case uint64(len(term.Remote)) > protocol.TapOperationV1GitRemoteURLUTF8Bytes:
			return refuse("remote", fmt.Sprintf("This remote is too long. It can have %d characters.", protocol.TapOperationV1GitRemoteURLUTF8Bytes))
		}
		entries = append(entries, entry)
	}
	if protocol.ValidateTapTrustV1(entries) != nil {
		return AuthoringInput{}, ErrActivationInvalid
	}
	input.tapTrustTerms = append([]protocol.TapTrustPairV1{}, terms...)
	return input, nil
}

// canonicalTap is the name to compare a tap by. A name that Homebrew could not
// be given keeps its own spelling, and taptrust.Resolve refuses it.
func canonicalTap(name string) string {
	identity, _ := taptrust.CanonicalIdentity(name)
	return identity
}

// canonicalTaps returns the canonical name of each tap once, in the given order.
func canonicalTaps(names []string) []string {
	seen, taps := make(map[string]bool, len(names)), make([]string, 0, len(names))
	for _, name := range names {
		if tap := canonicalTap(name); !seen[tap] {
			seen[tap] = true
			taps = append(taps, tap)
		}
	}
	return taps
}

func canonicalPair(pair protocol.TapTrustPairV1) protocol.TapTrustPairV1 {
	return protocol.TapTrustPairV1{Identity: canonicalTap(pair.Identity), Remote: pair.Remote}
}

func canonicalPairs(pairs []protocol.TapTrustPairV1) []protocol.TapTrustPairV1 {
	canonical := make([]protocol.TapTrustPairV1, 0, len(pairs))
	for _, pair := range pairs {
		canonical = append(canonical, canonicalPair(pair))
	}
	return canonical
}

// policyTapTrustTerms reads only the named revision, without falling back to
// another baseline when this selector has no explicit policy remotes. The names
// are as authored, so compare them through canonicalPair.
func policyTapTrustTerms(ctx context.Context, queries *policydb.Queries, revision int64) ([]protocol.TapTrustPairV1, error) {
	rows, err := queries.ListPolicyTapTrustTerms(ctx, revision)
	if err != nil {
		return nil, publishFailure(err)
	}
	terms := make([]protocol.TapTrustPairV1, 0, len(rows))
	for _, row := range rows {
		terms = append(terms, protocol.TapTrustPairV1{Identity: row.TapIdentity, Remote: row.GitRemoteUrl})
	}
	return terms, nil
}

// ReadTapTrustTerms returns the explicit remotes authored in one revision, for
// an editor that must send them back.
func ReadTapTrustTerms(ctx context.Context, tx pgx.Tx, revision int64) ([]protocol.TapTrustPairV1, error) {
	return policyTapTrustTerms(ctx, policydb.New(tx), revision)
}

// selectedTapTrustTerms treats scoped copies as ceilings on inherited fleet
// terms, not independent grants. A new fleet pair must never fill a gap in
// the selected scope or replace a different remote there.
func selectedTapTrustTerms(ctx context.Context, queries *policydb.Queries, selectedRevision, fleetRevision int64) ([]protocol.TapTrustPairV1, error) {
	selected, err := policyTapTrustTerms(ctx, queries, selectedRevision)
	if err != nil || selectedRevision == fleetRevision || len(selected) == 0 {
		return selected, err
	}
	fleet, err := policyTapTrustTerms(ctx, queries, fleetRevision)
	if err != nil {
		return nil, err
	}
	fleet = canonicalPairs(fleet)
	return slices.DeleteFunc(selected, func(pair protocol.TapTrustPairV1) bool {
		return !slices.Contains(fleet, canonicalPair(pair))
	}), nil
}

// Keep sidecars revision-local. A partial edit may retain an explicit fleet
// term only while its tap remains admitted under any name, never from another
// selector, inventory or a previous effective bundle. Explicit [] withdraws
// every term.
func publishTapTrustTerms(ctx context.Context, queries *policydb.Queries, input AuthoringInput, fleetRevision, revision int64) error {
	terms := input.tapTrustTerms
	if terms == nil && fleetRevision > 0 && input.payload.AllowedTaps != nil && len(*input.payload.AllowedTaps) != 0 {
		previous, err := policyTapTrustTerms(ctx, queries, fleetRevision)
		if err != nil {
			return err
		}
		allowed := canonicalTaps(*input.payload.AllowedTaps)
		for _, term := range previous {
			if slices.Contains(allowed, canonicalTap(term.Identity)) {
				terms = append(terms, term)
			}
		}
		if _, err := input.WithTapTrustTerms(terms); err != nil {
			return ErrPolicyUnavailable
		}
	}
	for _, term := range terms {
		if err := queries.InsertPolicyTapTrustTerm(ctx, policydb.InsertPolicyTapTrustTermParams{
			BaselineRevision: revision, TapIdentity: term.Identity, GitRemoteUrl: term.Remote,
		}); err != nil {
			return publishFailure(err)
		}
	}
	return nil
}
