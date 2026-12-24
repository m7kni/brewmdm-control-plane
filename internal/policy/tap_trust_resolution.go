package policy

import (
	"cmp"
	"context"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile/declaration"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile/syntax"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
	"github.com/m7kni/brewmdm-control-plane/internal/taptrust"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// tapTrustSelection is the trust a baseline gives its devices, and why any tap
// it allows is left out. Trust never widens admission: every entry is a tap the
// payload already allows. Taps have their canonical names here, whichever name
// policy or a Brewfile gave them.
type tapTrustSelection struct {
	entries  []protocol.TapTrustEntryV1
	refusals []taptrust.Refusal
	// brewfiles names the published Brewfiles behind each delivered-Brewfile
	// source, by tap identity.
	brewfiles map[string][]EffectivePolicyExplanationBrewfile
}

// resolveTapTrust derives the trusted taps of one selected baseline from its
// policy remotes and the published Brewfiles behind it. The signer and the
// explainer share it, so the console shows what a device is sent. The caller
// holds policy_state, which every publication also takes.
func resolveTapTrust(ctx context.Context, tx pgx.Tx, queries *policydb.Queries, baselineRevision int64, payload protocol.EffectivePolicyPayloadV2) (tapTrustSelection, error) {
	empty := tapTrustSelection{entries: []protocol.TapTrustEntryV1{}, refusals: []taptrust.Refusal{}}
	if payload.AllowedTaps == nil || len(*payload.AllowedTaps) == 0 {
		return empty, nil
	}
	allowed := *payload.AllowedTaps
	var fleetRevision int64
	if err := tx.QueryRow(ctx, `SELECT current_baseline_revision FROM policy_state WHERE singleton`).Scan(&fleetRevision); err != nil {
		return tapTrustSelection{}, ErrPolicyUnavailable
	}
	terms, err := selectedTapTrustTerms(ctx, queries, baselineRevision, fleetRevision)
	if err != nil {
		return tapTrustSelection{}, ErrPolicyUnavailable
	}
	scope, err := loadTapTrustScope(ctx, queries, baselineRevision, fleetRevision, terms)
	if err != nil {
		return tapTrustSelection{}, err
	}
	published, unknown, err := publishedBrewfiles(ctx, tx, baselineRevision)
	if err != nil {
		return tapTrustSelection{}, err
	}
	return selectTapTrust(allowed, terms, scope, published, unknown)
}

// publishedBrewfile is the accepted source of one Brewfile that applies to the
// baseline.
type publishedBrewfile struct {
	contributor EffectivePolicyExplanationBrewfile
	source      string
}

// selectTapTrust settles one remote for each allowed tap, or refuses the tap.
// unknown says that a published Brewfile has no source anybody can read. Such a
// file may name a remote, so no tap then takes the default. One tap may be
// allowed or pinned under more than one name. It gets one entry, and every
// remote that any of its names carries must agree. scope already holds canonical
// names.
func selectTapTrust(allowed []string, terms []protocol.TapTrustPairV1, scope tapTrustScope, published []publishedBrewfile, unknown bool) (tapTrustSelection, error) {
	allowed = canonicalTaps(allowed)
	candidates, brewfiles, unparsed := brewfileTapCandidates(published, allowed)
	unknown = unknown || unparsed
	for index := range candidates {
		candidates[index].NoDefault = unknown || scope.remoteWithheld[candidates[index].Identity]
	}
	remotes := make(map[string][]string, len(terms))
	for _, term := range canonicalPairs(terms) {
		remotes[term.Identity] = append(remotes[term.Identity], term.Remote)
	}
	for _, identity := range allowed {
		authored := remotes[identity]
		if len(authored) == 0 {
			if len(brewfiles[identity]) != 0 {
				// The Brewfile put this tap in the policy. Policy adds nothing.
				continue
			}
			authored = []string{""}
		}
		for _, remote := range authored {
			candidates = append(candidates, taptrust.Candidate{
				Identity: identity, Remote: remote, Source: taptrust.SourcePolicy,
				// Nobody currently vouches for a bare tap that the fleet no longer
				// allows, or whose remote was withheld.
				NoDefault: unknown || scope.remoteWithheld[identity] || !scope.allowedByFleet(identity),
			})
		}
	}
	return boundTapTrust(candidates, brewfiles, scope.fleetRemotes)
}

// boundTapTrust resolves the candidates within the wire limits. fleetRemotes
// are the remotes the fleet policy names now. They add no trust to a scoped
// policy, but a tap that settles on any other remote is a conflict.
func boundTapTrust(candidates []taptrust.Candidate, brewfiles map[string][]EffectivePolicyExplanationBrewfile, fleetRemotes map[string]string) (tapTrustSelection, error) {
	resolved, refusals, err := taptrust.Resolve(taptrust.WithDefaultRemotes(candidates))
	if err != nil {
		return tapTrustSelection{}, ErrPolicyUnavailable
	}
	selection := tapTrustSelection{entries: []protocol.TapTrustEntryV1{}, refusals: refusals, brewfiles: brewfiles}
	for _, entry := range resolved {
		if remote, ok := fleetRemotes[entry.Identity]; ok && remote != entry.Remote {
			selection.refusals = append(selection.refusals, taptrust.Refusal{Identity: entry.Identity, Reason: taptrust.ReasonRemoteConflict})
			continue
		}
		signed := protocol.TapTrustEntryV1{Identity: entry.Identity, Remote: entry.Remote}
		for _, source := range entry.Sources {
			signed.Sources = append(signed.Sources, string(source))
		}
		// One tap the wire cannot carry must not cost the device its policy.
		switch {
		case protocol.ValidateTapTrustV1([]protocol.TapTrustEntryV1{signed}) != nil:
			selection.refusals = append(selection.refusals, taptrust.Refusal{Identity: entry.Identity, Reason: taptrust.ReasonRemoteNotPublic})
		case uint64(len(selection.entries)) == protocol.TapTrustV1MaximumTaps:
			selection.refusals = append(selection.refusals, taptrust.Refusal{Identity: entry.Identity, Reason: taptrust.ReasonLimit})
		default:
			selection.entries = append(selection.entries, signed)
		}
	}
	slices.SortFunc(selection.refusals, func(a, b taptrust.Refusal) int { return cmp.Compare(a.Identity, b.Identity) })
	if protocol.ValidateTapTrustV1(selection.entries) != nil {
		return tapTrustSelection{}, ErrPolicyUnavailable
	}
	return selection, nil
}

// tapTrustScope compares a scoped baseline with the current fleet one. The
// fleet baseline has nothing to compare, so it withholds nothing. Every name in
// it is canonical.
type tapTrustScope struct {
	fleet          bool
	fleetTaps      []string
	remoteWithheld map[string]bool
	// fleetRemotes holds the fleet policy's current remote for each tap it pins.
	// It is empty for a tap pinned to two remotes under two names, which no
	// remote can match.
	fleetRemotes map[string]string
}

func (scope tapTrustScope) allowedByFleet(identity string) bool {
	return scope.fleet || slices.Contains(scope.fleetTaps, identity)
}

// loadTapTrustScope finds the taps whose policy remote the scoped baseline and
// the fleet no longer agree on. The default must not replace either remote.
func loadTapTrustScope(ctx context.Context, queries *policydb.Queries, baselineRevision, fleetRevision int64, selected []protocol.TapTrustPairV1) (tapTrustScope, error) {
	if baselineRevision == fleetRevision {
		return tapTrustScope{fleet: true}, nil
	}
	scope := tapTrustScope{remoteWithheld: map[string]bool{}, fleetRemotes: map[string]string{}}
	selected = canonicalPairs(selected)
	for _, revision := range []int64{baselineRevision, fleetRevision} {
		pairs, err := policyTapTrustTerms(ctx, queries, revision)
		if err != nil {
			return tapTrustScope{}, ErrPolicyUnavailable
		}
		for _, pair := range canonicalPairs(pairs) {
			if revision == fleetRevision {
				remote := pair.Remote
				if pinned, ok := scope.fleetRemotes[pair.Identity]; ok && pinned != remote {
					remote = ""
				}
				scope.fleetRemotes[pair.Identity] = remote
			}
			if !slices.Contains(selected, pair) {
				scope.remoteWithheld[pair.Identity] = true
			}
		}
	}
	fleet, err := queries.GetCurrentPolicyBaseline(ctx, fleetRevision)
	if errors.Is(err, pgx.ErrNoRows) {
		return scope, nil
	}
	if err != nil {
		return tapTrustScope{}, ErrPolicyUnavailable
	}
	payload, _, err := projectEffectivePayloadV2(fleet, readerProjectionV1{})
	if err != nil {
		return tapTrustScope{}, err
	}
	if payload.AllowedTaps != nil {
		scope.fleetTaps = canonicalTaps(*payload.AllowedTaps)
	}
	return scope, nil
}

// publishedBrewfiles reads the published Brewfiles that apply to the baseline:
// every fleet one, and those published to the same group activation or device.
// Drafts supply nothing. It also reports whether any published Brewfile has no
// known source, because such a file may have named a remote that nobody can now
// read.
func publishedBrewfiles(ctx context.Context, tx pgx.Tx, baselineRevision int64) ([]publishedBrewfile, bool, error) {
	var unknown bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM brewfiles b LEFT JOIN (`+declaration.AcceptedRows+`) d ON d.brewfile_id=b.id
		WHERE b.compiled_policy_revision IS NOT NULL AND d.authoritative IS NULL)`).Scan(&unknown); err != nil {
		return nil, false, ErrPolicyUnavailable
	}
	rows, err := tx.Query(ctx, `SELECT b.id,b.name,d.source FROM (`+declaration.AcceptedRows+`) d
		JOIN brewfiles b ON b.id=d.brewfile_id
		LEFT JOIN policy_scoped_activations a ON a.baseline_revision=$1
		WHERE d.authoritative IS NOT NULL AND ((d.target_group_id IS NULL AND d.target_device_id IS NULL)
			OR d.target_device_id=a.endpoint_id
			OR (d.target_group_id=a.group_id AND d.target_group_revision=a.group_revision AND d.target_group_priority=a.group_priority))
		ORDER BY b.name,b.id`, baselineRevision)
	if err != nil {
		return nil, false, ErrPolicyUnavailable
	}
	defer rows.Close()
	var published []publishedBrewfile
	for rows.Next() {
		var id uuid.UUID
		var name string
		var source []byte
		if rows.Scan(&id, &name, &source) != nil {
			return nil, false, ErrPolicyUnavailable
		}
		published = append(published, publishedBrewfile{contributor: EffectivePolicyExplanationBrewfile{ID: id.String(), Name: name}, source: string(source)})
	}
	if rows.Err() != nil {
		return nil, false, ErrPolicyUnavailable
	}
	return published, unknown, nil
}

// brewfileTapCandidates returns the allowed taps that the Brewfiles name, who
// named each, and whether any source holds something that could not be read.
// allowed holds canonical names, and so does everything it returns.
func brewfileTapCandidates(published []publishedBrewfile, allowed []string) ([]taptrust.Candidate, map[string][]EffectivePolicyExplanationBrewfile, bool) {
	candidates, brewfiles, unparsed := []taptrust.Candidate{}, map[string][]EffectivePolicyExplanationBrewfile{}, false
	for _, file := range published {
		document, err := syntax.Parse(file.source)
		if err != nil {
			unparsed = true
			continue
		}
		unparsed = unparsed || document.UnreadStatements
		for _, entry := range document.Entries {
			identity := canonicalTap(entry.Value)
			if entry.Kind != syntax.KindTap || !slices.Contains(allowed, identity) {
				continue
			}
			candidates = append(candidates, taptrust.Candidate{Identity: identity, Remote: entry.Remote, Source: taptrust.SourceBrewfile, Unreadable: entry.UnreadOptions})
			if !slices.Contains(brewfiles[identity], file.contributor) {
				brewfiles[identity] = append(brewfiles[identity], file.contributor)
			}
		}
	}
	return candidates, brewfiles, unparsed
}
