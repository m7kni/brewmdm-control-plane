package brewfile

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile/declaration"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/policyname"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
	"github.com/m7kni/brewmdm-control-plane/internal/taptrust"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// ErrUnqualifiedContribution refuses destructive changes without published source custody.
var ErrUnqualifiedContribution = errors.New("brewfile published declarations are unqualified")

// CompilePublishedTx replaces previously accepted declarations: qualified
// publications or explicit operator-adopted prospective fleet declarations.
// Other drafts cannot retain a dropped declaration; accepted declarations at
// the same selector (or fleet baseline) can. Adoption is not past publication
// evidence and cannot qualify an unknown historical selector.
// Callers hold their Brewfile row locks before locking policy_state here.
func CompilePublishedTx(ctx context.Context, tx pgx.Tx, members []Set) (protocol.EffectivePolicyPayloadV2, policy.AuthoringInput, error) {
	if ctx == nil || tx == nil || len(members) == 0 {
		return protocol.EffectivePolicyPayloadV2{}, policy.AuthoringInput{}, ErrInvalidInput
	}
	queries := policydb.New(tx)
	state, err := policy.LockStateForUpdate(ctx, tx)
	if err != nil {
		return protocol.EffectivePolicyPayloadV2{}, policy.AuthoringInput{}, errors.Join(ErrUnavailable, err)
	}
	base, err := CurrentPolicyPayloadTx(ctx, tx)
	if err != nil {
		return protocol.EffectivePolicyPayloadV2{}, policy.AuthoringInput{}, err
	}
	replacing := map[string]bool{}
	desired := map[string]bool{}
	// Compile one union so explicit admission intent cannot depend on member
	// order. Retained publications attest both source and mode; unpublished
	// drafts cannot supply either.
	combined := Document{}
	authoritative := false
	for _, member := range members {
		if !sameActivationTarget(members[0], member) {
			return protocol.EffectivePolicyPayloadV2{}, policy.AuthoringInput{}, ErrInvalidInput
		}
		document, err := Parse(member.Source)
		if err != nil {
			return protocol.EffectivePolicyPayloadV2{}, policy.AuthoringInput{}, ErrInvalidInput
		}
		combined.Entries = append(combined.Entries, document.Entries...)
		authoritative = authoritative || member.Authoritative
		replacing[member.ID] = true
		for _, entry := range document.Entries {
			desired[entryIdentity(entry)] = true
		}
	}
	unknownRows, err := tx.Query(ctx, `SELECT b.id::text FROM brewfiles b LEFT JOIN (`+declaration.AcceptedRows+`) c ON c.brewfile_id=b.id WHERE b.compiled_policy_revision IS NOT NULL AND c.brewfile_id IS NULL`)
	if err != nil {
		return protocol.EffectivePolicyPayloadV2{}, policy.AuthoringInput{}, errors.Join(ErrUnavailable, err)
	}
	unknown := false
	for unknownRows.Next() {
		var id string
		if err := unknownRows.Scan(&id); err != nil {
			unknownRows.Close()
			return protocol.EffectivePolicyPayloadV2{}, policy.AuthoringInput{}, errors.Join(ErrUnavailable, err)
		}
		unknown = true
		if replacing[id] {
			unknownRows.Close()
			return protocol.EffectivePolicyPayloadV2{}, policy.AuthoringInput{}, ErrUnqualifiedContribution
		}
	}
	unknownRows.Close()
	if err := unknownRows.Err(); err != nil {
		return protocol.EffectivePolicyPayloadV2{}, policy.AuthoringInput{}, errors.Join(ErrUnavailable, err)
	}
	rows, err := tx.Query(ctx, `SELECT brewfile_id::text,source,authoritative,target_group_id::text,target_group_revision,target_group_priority,target_device_id::text FROM (`+declaration.AcceptedRows+`) accepted ORDER BY brewfile_id`)
	if err != nil {
		return protocol.EffectivePolicyPayloadV2{}, policy.AuthoringInput{}, errors.Join(ErrUnavailable, err)
	}
	removed, retained := map[string]bool{}, map[string]bool{}
	destructive := false
	for rows.Next() {
		var id string
		var source []byte
		var publishedMode *bool
		var groupID, deviceID *string
		var groupRevision *uint64
		var groupPriority *int
		if err := rows.Scan(&id, &source, &publishedMode, &groupID, &groupRevision, &groupPriority, &deviceID); err != nil {
			rows.Close()
			return protocol.EffectivePolicyPayloadV2{}, policy.AuthoringInput{}, errors.Join(ErrUnavailable, err)
		}
		previous, err := Parse(string(source))
		if err != nil {
			rows.Close()
			return protocol.EffectivePolicyPayloadV2{}, policy.AuthoringInput{}, errors.Join(ErrUnavailable, err)
		}
		// Moving a published fleet contribution into a scoped publication
		// cannot retire its old baseline in that scoped transaction. Refuse
		// instead of overwriting custody while leaving fleet declarations behind.
		if replacing[id] && groupID == nil && deviceID == nil && (members[0].TargetGroup != nil || members[0].TargetDeviceID != nil) {
			rows.Close()
			return protocol.EffectivePolicyPayloadV2{}, policy.AuthoringInput{}, ErrUnqualifiedContribution
		}
		if replacing[id] {
			if publishedMode == nil {
				rows.Close()
				return protocol.EffectivePolicyPayloadV2{}, policy.AuthoringInput{}, ErrUnqualifiedContribution
			}
			for _, entry := range previous.Entries {
				key := entryIdentity(entry)
				if !desired[key] {
					destructive = true
					// A scoped declaration never authorizes subtracting a
					// separately signed fleet baseline requirement.
					if groupID == nil && deviceID == nil {
						removed[key] = true
					}
				}
			}
			// The replaced source is not a retained declaration, even when
			// its old and new selectors are identical.
			continue
		}
		contribution := Set{TargetDeviceID: deviceID}
		if groupID != nil {
			contribution.TargetGroup = &TargetGroup{GroupID: *groupID, Revision: *groupRevision, Priority: *groupPriority}
		}
		fleet := groupID == nil && deviceID == nil
		if !fleet && !sameActivationTarget(members[0], contribution) {
			continue
		}
		if publishedMode == nil {
			rows.Close()
			return protocol.EffectivePolicyPayloadV2{}, policy.AuthoringInput{}, ErrUnqualifiedContribution
		}
		authoritative = authoritative || *publishedMode
		for _, entry := range previous.Entries {
			retained[entryIdentity(entry)] = true
		}
		// Retention is a desired declaration fold as well as a subtraction
		// veto: scoped requirements may not exist in the fleet baseline.
		combined.Entries = append(combined.Entries, previous.Entries...)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return protocol.EffectivePolicyPayloadV2{}, policy.AuthoringInput{}, errors.Join(ErrUnavailable, err)
	}
	// Unknown selectors may have contributed at fleet or scoped targets. A
	// scoped compile starts from fleet terms, so even unchanged declarations
	// could erase an unknown scoped allowlist. An authoritative recomputation
	// could also widen it. Only a non-destructive additive fleet publication
	// preserves admission without needing that missing historical attribution.
	scoped := members[0].TargetGroup != nil || members[0].TargetDeviceID != nil
	if unknown && (destructive || scoped || authoritative) {
		return protocol.EffectivePolicyPayloadV2{}, policy.AuthoringInput{}, ErrUnqualifiedContribution
	}
	subtract := func(values []string, kind Kind) []string {
		result := []string{}
		for _, value := range values {
			key := string(kind) + "\x00" + value
			if !removed[key] || retained[key] {
				result = append(result, value)
			}
		}
		return result
	}
	base.Formulae.Required = subtract(base.Formulae.Required, KindBrew)
	base.Formulae.Allowed = subtract(base.Formulae.Allowed, KindBrew)
	base.Casks.Required = subtract(base.Casks.Required, KindCask)
	base.Casks.Allowed = subtract(base.Casks.Allowed, KindCask)
	if base.AllowedTaps != nil {
		// A published policy remote independently admits its tap. Removing
		// a Brewfile contribution cannot revoke that Owner term. Only veto
		// subtraction from the locked fleet baseline, never add admission.
		if len(removed) != 0 {
			terms, err := queries.ListPolicyTapTrustTerms(ctx, state.CurrentBaselineRevision)
			if err != nil {
				return protocol.EffectivePolicyPayloadV2{}, policy.AuthoringInput{}, errors.Join(ErrUnavailable, err)
			}
			pinned := map[string]bool{}
			for _, term := range terms {
				tap, _ := taptrust.CanonicalIdentity(term.TapIdentity)
				pinned[tap] = true
			}
			for _, value := range *base.AllowedTaps {
				if tap, _ := taptrust.CanonicalIdentity(value); pinned[tap] {
					retained[entryIdentity(Entry{Kind: KindTap, Value: value})] = true
				}
			}
		}
		taps := subtract(*base.AllowedTaps, KindTap)
		base.AllowedTaps = &taps
	}
	base, err = combined.CompileInto(base, authoritative)
	if err != nil {
		return protocol.EffectivePolicyPayloadV2{}, policy.AuthoringInput{}, ErrInvalidInput
	}
	var authoring policy.AuthoringInput
	authoring, err = policy.NewAuthoringInputWithTerms(base.Formulae, base.Casks, base.ForbiddenLicences, base.ForbiddenPackages, base.AllowedTaps)
	if err != nil {
		return protocol.EffectivePolicyPayloadV2{}, policy.AuthoringInput{}, ErrInvalidInput
	}
	return base, authoring, nil
}

// entryIdentity names a declaration as the policy it compiles into does, so
// that rewriting a name neither drops nor strands the package.
func entryIdentity(entry Entry) string {
	value := entry.Value
	switch entry.Kind {
	case KindBrew:
		value = policyname.Package(packageIdentity("homebrew/core", value))
	case KindCask:
		value = policyname.Package(packageIdentity("homebrew/cask", value))
	case KindTap:
		value, _ = taptrust.CanonicalIdentity(value)
	}
	return string(entry.Kind) + "\x00" + value
}
