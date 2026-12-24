// Package versionceiling owns the per-package version ceilings carried by a
// policy baseline (#246): validation, storage reads, the admission decision
// made before an install or upgrade operation, and the held-back read model.
//
// Version order is the protocol's restricted package version order. A value it
// cannot compare is never read as "below the ceiling".
package versionceiling

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"sort"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/policyname"
	"github.com/m7kni/brewmdm-protocol/go/packageversion"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

var (
	// ErrInvalid reports a ceiling set that cannot be signed.
	ErrInvalid = errors.New("version ceilings are invalid")
	// ErrHeldBack reports an operation that an active ceiling does not admit.
	ErrHeldBack = errors.New("a version ceiling does not admit the package version")
	// ErrUnavailable reports that ceilings or their evidence could not be read.
	ErrUnavailable = errors.New("version ceiling evidence is unavailable")
)

const effectivePolicyPayloadSchemaV4 = "brewmdm.effective-policy/v4"

// Normalize returns a sorted copy of an authored ceiling set, with the package
// names Homebrew reports. It refuses a duplicate package, a malformed identity, more ceilings than the protocol
// admits and any maximum version the package version order cannot compare.
func Normalize(values []protocol.VersionCeilingV1) ([]protocol.VersionCeilingV1, error) {
	result := append([]protocol.VersionCeilingV1{}, values...)
	for i := range result {
		result[i].Package.Identity = policyname.Package(result[i].Package.Identity)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Package.Kind != result[j].Package.Kind {
			return result[i].Package.Kind < result[j].Package.Kind
		}
		return result[i].Package.Identity < result[j].Package.Identity
	})
	if len(result) == 0 {
		return result, nil
	}
	// The protocol's own strict validator decides; nothing here re-implements
	// its identity grammar, bounds or order.
	_, err := protocol.CanonicalizeEffectivePolicyPayloadV4(protocol.EffectivePolicyPayloadV4{
		SchemaRevision:  effectivePolicyPayloadSchemaV4,
		Formulae:        emptySection(),
		Casks:           emptySection(),
		VersionCeilings: result,
	})
	if err != nil {
		return nil, ErrInvalid
	}
	return result, nil
}

func emptySection() protocol.EffectivePolicySectionV2 {
	return protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open, Allowed: []string{}, Required: []string{}, Prohibited: []string{}}
}

// Load reads the ceilings of one immutable baseline in their signed order, with
// the package names Homebrew reports. Of two stored ceilings for one package,
// the lower one holds.
func Load(ctx context.Context, tx pgx.Tx, baselineRevision int64) ([]protocol.VersionCeilingV1, error) {
	if ctx == nil || tx == nil || baselineRevision < 0 {
		return nil, ErrUnavailable
	}
	rows, err := tx.Query(ctx, `SELECT package_kind, package_identity, maximum_version
		FROM policy_version_ceilings WHERE baseline_revision=$1
		ORDER BY package_kind COLLATE "C", package_identity COLLATE "C"`, baselineRevision)
	if err != nil {
		return nil, errors.Join(ErrUnavailable, err)
	}
	defer rows.Close()
	result, renamed := []protocol.VersionCeilingV1{}, false
	for rows.Next() {
		var kind, identity, maximum string
		if rows.Scan(&kind, &identity, &maximum) != nil {
			return nil, ErrUnavailable
		}
		short := policyname.Package(identity)
		renamed = renamed || short != identity
		result = append(result, protocol.VersionCeilingV1{
			Package:        protocol.EffectivePolicyBundleV2PackageReference{Kind: protocol.EffectivePolicyBundleV2PackageReferenceKind(kind), Identity: short},
			MaximumVersion: maximum,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Join(ErrUnavailable, err)
	}
	if renamed {
		slices.SortStableFunc(result, func(a, b protocol.VersionCeilingV1) int {
			return cmp.Or(cmp.Compare(a.Package.Kind, b.Package.Kind), cmp.Compare(a.Package.Identity, b.Package.Identity), lowerFirst(a, b))
		})
		result = slices.CompactFunc(result, func(a, b protocol.VersionCeilingV1) bool { return a.Package == b.Package })
	}
	return result, nil
}

func lowerFirst(a, b protocol.VersionCeilingV1) int {
	switch relation(string(a.Package.Kind), a.MaximumVersion, b.MaximumVersion) {
	case packageversion.RelationLessV1:
		return -1
	case packageversion.RelationGreaterV1:
		return 1
	default:
		return 0
	}
}

// Insert stores a normalized ceiling set with the baseline that carries it.
func Insert(ctx context.Context, tx pgx.Tx, baselineRevision int64, values []protocol.VersionCeilingV1) error {
	if ctx == nil || tx == nil || baselineRevision <= 0 {
		return ErrUnavailable
	}
	for _, value := range values {
		if _, err := tx.Exec(ctx, `INSERT INTO policy_version_ceilings
			(baseline_revision, package_kind, package_identity, maximum_version) VALUES ($1,$2,$3,$4)`,
			baselineRevision, string(value.Package.Kind), value.Package.Identity, value.MaximumVersion); err != nil {
			return errors.Join(ErrUnavailable, err)
		}
	}
	return nil
}

// Within reports whether version is proven to be at or below maximum.
func Within(kind, version, maximum string) bool {
	switch packageversion.ComparePackageVersionsV1(kind, version, maximum).Relation {
	case packageversion.RelationLessV1, packageversion.RelationEqualV1:
		return true
	default:
		return false
	}
}

// qualifiedIdentity spells a package as signed policy does. Inventory may name
// a package of the two default taps by its token alone, and an operation may
// name a tap in full.
func qualifiedIdentity(kind, identity string) string {
	if identity == "" || strings.Contains(identity, "/") {
		return policyname.Package(identity)
	}
	return defaultTap(kind) + identity
}

func defaultTap(kind string) string {
	if kind == string(protocol.HomebrewPackageKindV1Cask) {
		return "homebrew/cask/"
	}
	return "homebrew/core/"
}

// Admit decides whether the ceilings of baselineRevision admit one operation on
// one endpoint. Only a proven observation admits: an available version the
// endpoint has not reported, or one the version order cannot compare, refuses.
// An operation that cannot install a new version is not constrained, so a
// ceiling is neither a pin nor a removal. caskPolicy is the operation's own cask
// upgrade policy and is nil for anything else.
//
// Both formula and cask operations can move other formulae. Observed edges
// describe past dependency relationships, not the proposed operation. In the
// absence of a prospective plan, every capped formula not proven up to date
// is potentially affected.
//
// The check reads the endpoint's newest accepted inventory. An endpoint that
// enforces ceilings decides again from its own package metadata at execution.
func Admit(ctx context.Context, tx pgx.Tx, endpointID uuid.UUID, baselineRevision int64, operation protocol.HomebrewPolicyOperationV1, target protocol.HomebrewPackageReferenceV1, caskPolicy *protocol.HomebrewCaskUpgradePolicyV1) error {
	return AdmitMany(ctx, tx, []uuid.UUID{endpointID}, baselineRevision, operation, target, caskPolicy)
}

// AdmitMany is Admit for every endpoint that follows one baseline, in at most
// two statements. One endpoint that the ceilings do not admit refuses them all.
func AdmitMany(ctx context.Context, tx pgx.Tx, endpointIDs []uuid.UUID, baselineRevision int64, operation protocol.HomebrewPolicyOperationV1, target protocol.HomebrewPackageReferenceV1, caskPolicy *protocol.HomebrewCaskUpgradePolicyV1) error {
	if operation != protocol.HomebrewPolicyOperationV1Install && operation != protocol.HomebrewPolicyOperationV1Upgrade {
		return nil
	}
	if ctx == nil || tx == nil || len(endpointIDs) == 0 || slices.Contains(endpointIDs, uuid.Nil) || baselineRevision <= 0 {
		return ErrUnavailable
	}
	ceilings, err := Load(ctx, tx, baselineRevision)
	if err != nil || len(ceilings) == 0 {
		return err
	}
	kind := string(target.Kind)
	requested := Package{Kind: kind, Identity: qualifiedIdentity(kind, target.Identity)}
	kinds, identities := []string{}, []string{}
	relevant := []protocol.VersionCeilingV1{}
	for _, ceiling := range ceilings {
		pkg := packageKey(ceiling)
		if pkg == requested || pkg.Kind == string(protocol.HomebrewPackageKindV1Formula) {
			kinds, identities = append(kinds, pkg.Kind), append(identities, pkg.Identity)
			relevant = append(relevant, ceiling)
		}
	}
	if len(kinds) == 0 {
		return nil
	}
	endpoints, err := observeEndpoints(ctx, tx, endpointIDs, kinds, identities)
	if err != nil {
		return err
	}
	for _, endpointID := range endpointIDs {
		observations := endpoints[endpointID]
		for _, ceiling := range relevant {
			pkg := packageKey(ceiling)
			observed := observations[pkg]
			isTarget := pkg == requested
			if !isTarget && observed.formulaUnchanged() {
				continue
			}
			if !observed.admittedBy(pkg.Kind, ceiling.MaximumVersion, isTarget && greedyCaskUpgrade(kind, caskPolicy)) {
				return ErrHeldBack
			}
		}
	}
	return nil
}

// greedyCaskUpgrade reports whether a cask operation may move a cask that
// Homebrew's ordinary outdated read does not list. Only the policy that skips
// self-updating casks cannot.
func greedyCaskUpgrade(kind string, policy *protocol.HomebrewCaskUpgradePolicyV1) bool {
	return kind == string(protocol.HomebrewPackageKindV1Cask) &&
		(policy == nil || *policy != protocol.HomebrewCaskUpgradePolicyV1SkipSelfUpdating)
}

// observation is what one endpoint last reported about one package.
type observation struct {
	installed   bool
	conflicting bool // installed aliases disagree on facts used by version ceilings
	outdated    bool // also true if inventory does not say whether the package is outdated
	// selfUpdating is a cask that replaces itself. The outdated read inventory
	// carries is not greedy, so it does not list one that has a newer version.
	selfUpdating bool
	// versions are the installed versions. exact are complete versions a mutation
	// would move to. stable are formula versions without their Homebrew revision:
	// the version a mutation would move to may carry any revision of them.
	versions []string
	exact    []string
	stable   []string
}

// mergeInstalled combines rows that normalise to the same policy identity,
// before adding catalogue evidence. Only agreement on the facts used by
// ceilings preserves the observation. The installed versions form a set.
func (value *observation) mergeInstalled(row observation) {
	if value.conflicting {
		return
	}
	slices.Sort(row.versions)
	row.versions = slices.Compact(row.versions)
	if !value.installed {
		*value = row
		return
	}
	if value.outdated != row.outdated || value.selfUpdating != row.selfUpdating ||
		!slices.Equal(value.exact, row.exact) || !slices.Equal(value.versions, row.versions) {
		*value = observation{installed: true, conflicting: true}
	}
}

// addCatalogue adds a catalogue metadata version. For a formula it is the stable
// version alone; for a cask it is complete.
func (value *observation) addCatalogue(kind, version string) {
	if kind == string(protocol.HomebrewPackageKindV1Formula) {
		value.stable = append(value.stable, version)
		return
	}
	value.exact = append(value.exact, version)
}

// upToDate reports whether the installed version is known to be the newest one.
// A greedy cask upgrade, and any self-updating cask, may have a newer version
// that the endpoint's outdated read left out.
func (value observation) upToDate(greedy bool) bool {
	return value.installed && !value.conflicting && !value.outdated && !value.selfUpdating && !greedy
}

// formulaUnchanged excludes an incidental formula only when inventory proves
// it is already current. Conflicting version evidence cannot prove a no-op.
func (value observation) formulaUnchanged() bool {
	if !value.upToDate(false) || len(value.versions) == 0 || len(value.exact) != 0 {
		return false
	}
	for _, candidate := range value.stable {
		if !slices.ContainsFunc(value.versions, func(installed string) bool {
			order := compareCatalogueUpstream(candidate, withoutRevision(installed))
			return order == packageversion.RelationLessV1 || order == packageversion.RelationEqualV1
		}) {
			return false
		}
	}
	return true
}

func (value observation) admittedBy(kind, maximum string, greedy bool) bool {
	if value.conflicting {
		return false
	}
	exact := value.exact
	if len(exact) == 0 {
		upToDate := value.upToDate(greedy)
		if kind == string(protocol.HomebrewPackageKindV1Formula) {
			upToDate = value.formulaUnchanged()
		}
		if upToDate {
			exact = value.versions
		}
	}
	proven := false
	for _, candidate := range exact {
		if !Within(kind, candidate, maximum) {
			return false
		}
		proven = true
	}
	for _, candidate := range value.stable {
		switch compareCatalogueUpstream(candidate, withoutRevision(maximum)) {
		case packageversion.RelationLessV1:
			proven = true
		case packageversion.RelationEqualV1:
			// The unreported revision decides. Only a complete observation
			// of this same stable version can prove it is within the ceiling.
			if !slices.ContainsFunc(exact, func(complete string) bool {
				return compareCatalogueUpstream(candidate, withoutRevision(complete)) == packageversion.RelationEqualV1
			}) {
				return false
			}
		default:
			return false
		}
	}
	return proven
}

// compareCatalogueUpstream compares formula catalogue text to an upstream
// version. The catalogue omits the package revision, so an underscore in its
// text cannot be parsed as a revision by the package version comparator.
func compareCatalogueUpstream(candidate, upstream string) packageversion.RelationV1 {
	if strings.ContainsRune(candidate, '_') {
		return packageversion.RelationIncomparableV1
	}
	return relation(string(protocol.HomebrewPackageKindV1Formula), candidate, upstream)
}

// withoutRevision drops a formula revision. Only a formula version may have one.
func withoutRevision(version string) string {
	core, _, _ := strings.Cut(version, "_")
	return core
}

// observeEndpoints reads both sources of every endpoint in one snapshot. The
// left joins keep a row for every endpoint and requested package, including
// packages with no evidence.
func observeEndpoints(ctx context.Context, tx pgx.Tx, endpointIDs []uuid.UUID, kinds, identities []string) (map[uuid.UUID]map[Package]observation, error) {
	rows, err := tx.Query(ctx, `WITH catalogue AS (
			SELECT head.device_id, entry->>'kind' AS kind, entry->>'identity' AS identity, array_agg(entry->>'availableVersion') AS versions
			FROM device_homebrew_inventory_heads AS head
			CROSS JOIN LATERAL jsonb_array_elements(head.catalogue_metadata) AS entry
			WHERE head.device_id=ANY($1::uuid[]) AND entry->>'availableVersion' IS NOT NULL
			GROUP BY 1, 2, 3
		)
		SELECT endpoint.id, wanted.kind, wanted.identity, package.facts IS NOT NULL,
			COALESCE((package.facts->>'outdated')::boolean, true), COALESCE((package.facts->>'autoUpdates')::boolean, false),
			package.facts->>'currentVersion',
			CASE WHEN package.kind='cask' THEN ARRAY[package.facts->>'installedVersion']
			     ELSE ARRAY(SELECT entry->>'version' FROM jsonb_array_elements(package.facts->'installed') AS entry) END,
			catalogue.versions
		FROM unnest($1::uuid[]) AS endpoint(id)
		CROSS JOIN unnest($2::text[], $3::text[]) AS wanted(kind, identity)
		LEFT JOIN device_homebrew_inventory_current_packages AS package
		  ON package.device_id=endpoint.id AND package.kind=wanted.kind
		 AND CASE WHEN package.tap_key='' THEN CASE package.kind WHEN 'cask' THEN 'homebrew/cask/' ELSE 'homebrew/core/' END || package.token
		          ELSE package.tap_key || '/' || package.token END=wanted.identity
		LEFT JOIN catalogue ON catalogue.device_id=endpoint.id AND catalogue.kind=wanted.kind AND catalogue.identity=wanted.identity`, endpointIDs, kinds, identities)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	type key struct {
		endpointID uuid.UUID
		pkg        Package
	}
	result := make(map[uuid.UUID]map[Package]observation, len(endpointIDs))
	for _, id := range endpointIDs {
		result[id] = make(map[Package]observation, len(kinds))
	}
	catalogue := make(map[key][]string, len(endpointIDs)*len(kinds))
	for rows.Next() {
		var at key
		var observed observation
		var current *string
		var available []string
		if err := rows.Scan(&at.endpointID, &at.pkg.Kind, &at.pkg.Identity, &observed.installed, &observed.outdated, &observed.selfUpdating, &current, &observed.versions, &available); err != nil {
			return nil, ErrUnavailable
		}
		if observed.installed {
			if current != nil {
				observed.exact = []string{*current}
			}
			combined := result[at.endpointID][at.pkg]
			combined.mergeInstalled(observed)
			result[at.endpointID][at.pkg] = combined
		}
		// The grouped catalogue result is the same on every alias row.
		catalogue[at] = available
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	for at, versions := range catalogue {
		combined := result[at.endpointID][at.pkg]
		for _, version := range versions {
			combined.addCatalogue(at.pkg.Kind, version)
		}
		result[at.endpointID][at.pkg] = combined
	}
	return result, nil
}
