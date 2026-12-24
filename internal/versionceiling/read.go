package versionceiling

import (
	"context"
	"errors"
	"math"
	"slices"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/packageversion"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// ErrForbidden reports that the session may not read version ceilings.
var ErrForbidden = errors.New("version ceiling authority is unavailable")

// Page is the held-back read model. Ceilings is the current fleet set, which an
// editor replaces whole; Items adds what inventory says about every ceiling in
// force, one row per package and policy scope.
type Page struct {
	Revision  uint64     `json:"revision"`
	Ceilings  []Ceiling  `json:"ceilings"`
	Items     []HeldItem `json:"items"`
	Truncated bool       `json:"truncated"`
}

type Package struct {
	Kind     string `json:"kind"`
	Identity string `json:"identity"`
}

type Ceiling struct {
	Package        Package `json:"package"`
	MaximumVersion string  `json:"maximumVersion"`
}

// Scope names the policy that carries a ceiling.
type Scope struct {
	Kind           string  `json:"kind"`
	ID             *string `json:"id"`
	Name           *string `json:"name"`
	PolicyRevision uint64  `json:"policyRevision"`
}

// DeviceCounts keeps the evidence classes apart. AdvertisedSupport counts
// endpoints with a live session advertising support, not observed enforcement.
// HeldBack endpoints have the package and report a newer version than the
// ceiling; Unproven endpoints have it but lack sufficient version evidence.
// AboveCeiling endpoints already run a newer version, which a ceiling never
// removes or downgrades. InstallAboveCeiling and InstallUnproven are evidence
// about uninstalled catalogue formulae, not upgrades or device enforcement.
type DeviceCounts struct {
	Covered             uint64 `json:"covered"`
	AdvertisedSupport   uint64 `json:"advertisedSupport"`
	Installed           uint64 `json:"installed"`
	HeldBack            uint64 `json:"heldBack"`
	Unproven            uint64 `json:"unproven"`
	AboveCeiling        uint64 `json:"aboveCeiling"`
	InstallAboveCeiling uint64 `json:"installAboveCeiling"`
	InstallUnproven     uint64 `json:"installUnproven"`
}

type InstalledVersion struct {
	Version  string `json:"version"`
	Relation string `json:"relation"`
	Devices  uint64 `json:"devices"`
}

// Newest describes the available versions endpoints report. State is observed
// when Version holds the highest comparable report, incomparable when none can
// be ranked, or unavailable when there are no reports to rank.
// HasIncomparableReports means at least one report could not be ranked.
// RevisionOmitted marks a formula's highest reported upstream version when at
// least one report at that version lacks its Homebrew revision.
type Newest struct {
	State                  string  `json:"state"`
	Version                *string `json:"version"`
	RevisionOmitted        bool    `json:"revisionOmitted"`
	HasIncomparableReports bool    `json:"hasIncomparableReports"`
}

type HeldItem struct {
	Package         Package            `json:"package"`
	MaximumVersion  string             `json:"maximumVersion"`
	Scope           Scope              `json:"scope"`
	Devices         DeviceCounts       `json:"devices"`
	Installed       []InstalledVersion `json:"installed"`
	NewestAvailable Newest             `json:"newestAvailable"`
}

type Service struct {
	pool      *pgxpool.Pool
	pageItems uint64
}

func NewService(pool *pgxpool.Pool, pageItems uint64) *Service {
	return &Service{pool: pool, pageItems: pageItems}
}

// List reads visible ceilings with their installed spread and newest available
// versions, from the newest accepted inventory of each endpoint.
func (service *Service) List(ctx context.Context, session auth.Session) (Page, error) {
	if service == nil || service.pool == nil || service.pageItems == 0 || service.pageItems >= uint64(math.MaxInt64) || ctx == nil {
		return Page{}, ErrForbidden
	}
	result := Page{Ceilings: []Ceiling{}, Items: []HeldItem{}}
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil || auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.ConformanceRead) != nil {
			return ErrForbidden
		}
		var fleet int64
		if err := tx.QueryRow(ctx, `SELECT current_baseline_revision FROM policy_state WHERE singleton`).Scan(&fleet); err != nil || fleet < 0 {
			return errors.Join(ErrUnavailable, err)
		}
		result.Revision = uint64(fleet)
		includeGroups := auth.RequireActorSecondaryRead(ctx, tx, session, now, authz.ConformanceRead, authz.DeviceGroupsRead, false) == nil
		scopes, err := readScopes(ctx, tx, now, fleet, includeGroups)
		if err != nil {
			return err
		}
		ceilings := map[int64][]protocol.VersionCeilingV1{}
		kinds, identities := []string{}, []string{}
		seen := map[Package]bool{}
		for _, scope := range scopes {
			if _, loaded := ceilings[scope.revision]; loaded {
				continue
			}
			values, err := Load(ctx, tx, scope.revision)
			if err != nil {
				return err
			}
			ceilings[scope.revision] = values
			for _, value := range values {
				key := packageKey(value)
				if !seen[key] {
					seen[key] = true
					kinds, identities = append(kinds, key.Kind), append(identities, key.Identity)
				}
			}
		}
		for _, value := range ceilings[fleet] {
			result.Ceilings = append(result.Ceilings, Ceiling{Package: Package{Kind: string(value.Package.Kind), Identity: value.Package.Identity}, MaximumVersion: value.MaximumVersion})
		}
		if len(kinds) == 0 {
			return nil
		}
		// Do not read null-version catalogue matches from endpoints outside
		// the scopes this session can see. Active membership and precedence
		// have already been resolved by readScopes.
		var catalogueDevices []uuid.UUID
		for _, scope := range scopes {
			if len(ceilings[scope.revision]) == 0 {
				continue
			}
			for _, device := range scope.devices {
				catalogueDevices = append(catalogueDevices, device.id)
			}
		}
		observations, err := readObservations(ctx, tx, kinds, identities, catalogueDevices)
		if err != nil {
			return err
		}
		for _, scope := range scopes {
			for _, value := range ceilings[scope.revision] {
				if uint64(len(result.Items)) == service.pageItems {
					result.Truncated = true
					return nil
				}
				item, truncated := summarize(scope, value, observations, service.pageItems)
				result.Truncated = result.Truncated || truncated
				result.Items = append(result.Items, item)
			}
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrForbidden) {
			return Page{}, ErrForbidden
		}
		return Page{}, ErrUnavailable
	}
	return result, nil
}

type scopeDevice struct {
	id                uuid.UUID
	advertisedSupport bool
	linux             bool
}

type policyScope struct {
	kind     string
	id, name *string
	revision int64
	devices  []scopeDevice
}

// readScopes resolves each active endpoint to the policy that governs it, with
// the precedence policy selection uses: device, then the highest-priority
// group, then the fleet. The fleet scope is always listed, first. A hidden
// group still governs its endpoints, so they do not count as fleet endpoints.
func readScopes(ctx context.Context, tx pgx.Tx, now time.Time, fleet int64, includeGroups bool) ([]policyScope, error) {
	scopes := []policyScope{{kind: "fleet", revision: fleet}}
	index := map[string]int{"fleet": 0}
	rows, err := tx.Query(ctx, `WITH latest AS (
			SELECT DISTINCT ON (group_id) baseline_revision, group_id, group_revision, group_priority
			FROM policy_scoped_activations WHERE selector_kind='group'
			ORDER BY group_id, baseline_revision DESC
		)
		SELECT endpoint.id, scoped.baseline_revision, grouped.baseline_revision, grouped.group_id::text, grouped.name,
			EXISTS(SELECT 1 FROM device_sessions AS session
				JOIN device_keys AS session_key ON session_key.id=session.key_id AND session_key.device_id=session.device_id AND session_key.status='active'
				WHERE session.device_id=endpoint.id AND session.status='active' AND $1=ANY(session.reader_capabilities)
				AND session.idle_expires_at > $2 AND session.absolute_expires_at > $2),
			COALESCE(endpoint.platform='linux', false)
		FROM managed_endpoints AS endpoint
		LEFT JOIN LATERAL (
			SELECT activation.baseline_revision FROM policy_scoped_activations AS activation
			WHERE activation.selector_kind='device' AND activation.endpoint_id=endpoint.id
			ORDER BY activation.baseline_revision DESC LIMIT 1
		) AS scoped ON true
		LEFT JOIN LATERAL (
			SELECT latest.baseline_revision, latest.group_id, device_group.name
			FROM latest
			JOIN device_group_memberships AS membership ON membership.group_id=latest.group_id AND membership.revision=latest.group_revision
			JOIN device_groups AS device_group ON device_group.id=latest.group_id
			WHERE membership.endpoint_id=endpoint.id
			ORDER BY latest.group_priority DESC, latest.baseline_revision DESC LIMIT 1
		) AS grouped ON true
		WHERE endpoint.status='active'
		ORDER BY endpoint.id`, deviceauthv2.VersionCeilingsEnforcementCapabilityV1, now)
	if err != nil {
		return nil, errors.Join(ErrUnavailable, err)
	}
	defer rows.Close()
	for rows.Next() {
		var device scopeDevice
		var deviceRevision, groupRevision *int64
		var groupID, groupName *string
		if err := rows.Scan(&device.id, &deviceRevision, &groupRevision, &groupID, &groupName, &device.advertisedSupport, &device.linux); err != nil {
			return nil, errors.Join(ErrUnavailable, err)
		}
		scope := policyScope{kind: "fleet", revision: fleet}
		key := "fleet"
		switch {
		case deviceRevision != nil:
			id := device.id.String()
			scope = policyScope{kind: "device", id: &id, revision: *deviceRevision}
			key = "device " + id
		case groupRevision != nil && groupID != nil:
			if !includeGroups {
				continue
			}
			scope = policyScope{kind: "group", id: groupID, name: groupName, revision: *groupRevision}
			key = "group " + *groupID
		}
		position, known := index[key]
		if !known {
			position = len(scopes)
			index[key] = position
			scopes = append(scopes, scope)
		}
		scopes[position].devices = append(scopes[position].devices, device)
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Join(ErrUnavailable, err)
	}
	return scopes, nil
}

type observationKey struct {
	device uuid.UUID
	pkg    Package
}

func packageKey(value protocol.VersionCeilingV1) Package {
	kind := string(value.Package.Kind)
	return Package{Kind: kind, Identity: qualifiedIdentity(kind, value.Package.Identity)}
}

type readObservation struct {
	observation
	catalogued bool
}

func readObservations(ctx context.Context, tx pgx.Tx, kinds, identities []string, catalogueDevices []uuid.UUID) (map[observationKey]readObservation, error) {
	result := map[observationKey]readObservation{}
	rows, err := tx.Query(ctx, `SELECT package.device_id, wanted.kind, wanted.identity,
			COALESCE((package.facts->>'outdated')::boolean, true), COALESCE((package.facts->>'autoUpdates')::boolean, false), package.facts->>'currentVersion',
			CASE WHEN package.kind='cask' THEN ARRAY[package.facts->>'installedVersion']
			     ELSE ARRAY(SELECT entry->>'version' FROM jsonb_array_elements(package.facts->'installed') AS entry) END
		FROM unnest($1::text[], $2::text[]) AS wanted(kind, identity)
		JOIN device_homebrew_inventory_current_packages AS package
		  ON package.kind=wanted.kind
		 AND CASE WHEN package.tap_key='' THEN CASE package.kind WHEN 'cask' THEN 'homebrew/cask/' ELSE 'homebrew/core/' END || package.token
		          ELSE package.tap_key || '/' || package.token END=wanted.identity`, kinds, identities)
	if err != nil {
		return nil, errors.Join(ErrUnavailable, err)
	}
	for rows.Next() {
		var key observationKey
		var value observation
		var current *string
		if err := rows.Scan(&key.device, &key.pkg.Kind, &key.pkg.Identity, &value.outdated, &value.selfUpdating, &current, &value.versions); err != nil {
			rows.Close()
			return nil, errors.Join(ErrUnavailable, err)
		}
		value.installed = true
		if current != nil {
			value.exact = []string{*current}
		}
		combined := result[key]
		combined.mergeInstalled(value)
		result[key] = combined
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, errors.Join(ErrUnavailable, err)
	}
	rows, err = tx.Query(ctx, `SELECT head.device_id, wanted.kind, wanted.identity, entry->>'availableVersion'
		FROM device_homebrew_inventory_heads AS head
		CROSS JOIN LATERAL jsonb_array_elements(head.catalogue_metadata) AS entry
		JOIN unnest($1::text[], $2::text[]) AS wanted(kind, identity)
		  ON entry->>'kind'=wanted.kind AND entry->>'identity'=wanted.identity
		WHERE head.device_id=ANY($3::uuid[])
		  AND (wanted.kind='formula' OR entry->>'availableVersion' IS NOT NULL)`, kinds, identities, catalogueDevices)
	if err != nil {
		return nil, errors.Join(ErrUnavailable, err)
	}
	defer rows.Close()
	for rows.Next() {
		var key observationKey
		var available *string
		if err := rows.Scan(&key.device, &key.pkg.Kind, &key.pkg.Identity, &available); err != nil {
			return nil, errors.Join(ErrUnavailable, err)
		}
		value := result[key]
		value.catalogued = true
		if available != nil {
			value.addCatalogue(key.pkg.Kind, *available)
		}
		result[key] = value
	}
	if err := rows.Err(); err != nil {
		return nil, errors.Join(ErrUnavailable, err)
	}
	return result, nil
}

func summarize(scope policyScope, ceiling protocol.VersionCeilingV1, observations map[observationKey]readObservation, limit uint64) (HeldItem, bool) {
	pkg := packageKey(ceiling)
	item := HeldItem{
		Package: Package{Kind: pkg.Kind, Identity: ceiling.Package.Identity}, MaximumVersion: ceiling.MaximumVersion,
		Scope:     Scope{Kind: scope.kind, ID: scope.id, Name: scope.name, PolicyRevision: uint64(scope.revision)}, // #nosec G115 -- stored revisions are positive.
		Installed: []InstalledVersion{}, NewestAvailable: Newest{State: "unavailable"},
	}
	spread := map[string]uint64{}
	// Each rankable catalogue version or exact observation, and whether
	// every report of that spelling is complete.
	available := map[string]bool{}
	catalogueIncomparable := false
	for _, device := range scope.devices {
		// A Linux device's policy carries no cask ceiling.
		if device.linux && pkg.Kind == string(protocol.HomebrewPackageKindV1Cask) {
			continue
		}
		item.Devices.Covered++
		if device.advertisedSupport {
			item.Devices.AdvertisedSupport++
		}
		value, observed := observations[observationKey{device: device.id, pkg: pkg}]
		if !observed {
			continue
		}
		if value.conflicting {
			item.Devices.Installed++
			item.Devices.Unproven++
			continue // Neither alias nor catalogue can establish a version here.
		}
		for _, version := range value.exact {
			if _, seen := available[version]; !seen {
				available[version] = true
			}
		}
		for _, version := range value.stable {
			if compareCatalogueUpstream(version, version) == packageversion.RelationIncomparableV1 {
				catalogueIncomparable = true
				continue
			}
			// A complete report can supply the revision only for this endpoint.
			if !slices.ContainsFunc(value.exact, func(complete string) bool {
				return relation(pkg.Kind, complete, complete) != packageversion.RelationIncomparableV1 &&
					compareCatalogueUpstream(version, withoutRevision(complete)) == packageversion.RelationEqualV1
			}) {
				available[version] = false
			}
		}
		if !value.installed {
			// Catalogue coverage is evidence of an install candidate, not
			// evidence of availability or a queued install. Cask installs are
			// not supported by the Homebrew install path.
			if value.catalogued && pkg.Kind == string(protocol.HomebrewPackageKindV1Formula) {
				switch catalogueInstallRelation(value.stable, ceiling.MaximumVersion) {
				case packageversion.RelationGreaterV1:
					item.Devices.InstallAboveCeiling++
				case packageversion.RelationIncomparableV1:
					item.Devices.InstallUnproven++
				}
			}
			continue
		}
		item.Devices.Installed++
		above, held := false, false
		distinct := map[string]bool{}
		for _, version := range value.versions {
			if !distinct[version] {
				distinct[version] = true
				spread[version]++
			}
			above = above || relation(pkg.Kind, version, ceiling.MaximumVersion) == packageversion.RelationGreaterV1
		}
		for _, version := range value.exact {
			held = held || relation(pkg.Kind, version, ceiling.MaximumVersion) == packageversion.RelationGreaterV1
		}
		// A formula's catalogue version can describe what is already installed.
		// Keep it as version evidence, but do not count it as a held update when
		// the same endpoint's inventory establishes there is no change.
		if len(value.stable) > 0 && !value.formulaUnchanged() {
			for _, version := range value.stable {
				held = held || compareCatalogueUpstream(version, withoutRevision(ceiling.MaximumVersion)) == packageversion.RelationGreaterV1
			}
		}
		switch {
		case held:
			item.Devices.HeldBack++
		case !above && !value.admittedBy(pkg.Kind, ceiling.MaximumVersion, false):
			item.Devices.Unproven++
		}
		if above {
			item.Devices.AboveCeiling++
		}
	}
	for version, devices := range spread {
		item.Installed = append(item.Installed, InstalledVersion{Version: version, Relation: ceilingRelation(pkg.Kind, version, ceiling.MaximumVersion), Devices: devices})
	}
	sort.Slice(item.Installed, func(i, j int) bool {
		if item.Installed[i].Devices != item.Installed[j].Devices {
			return item.Installed[i].Devices > item.Installed[j].Devices
		}
		return item.Installed[i].Version < item.Installed[j].Version
	})
	truncated := uint64(len(item.Installed)) > limit
	if truncated {
		item.Installed = item.Installed[:limit]
	}
	item.NewestAvailable = newestAvailable(pkg.Kind, available)
	if catalogueIncomparable {
		item.NewestAvailable.HasIncomparableReports = true
		if item.NewestAvailable.State == "unavailable" {
			item.NewestAvailable.State = "incomparable"
		}
	}
	return item, truncated
}

// catalogueInstallRelation classifies catalogue-only formula evidence, not
// admission. At equal upstream versions the revision is missing.
func catalogueInstallRelation(candidates []string, maximum string) packageversion.RelationV1 {
	upstream := withoutRevision(maximum)
	unproven := len(candidates) == 0
	for _, candidate := range candidates {
		switch compareCatalogueUpstream(candidate, upstream) {
		case packageversion.RelationGreaterV1:
			return packageversion.RelationGreaterV1
		case packageversion.RelationLessV1:
		default:
			unproven = true
		}
	}
	if unproven {
		return packageversion.RelationIncomparableV1
	}
	return packageversion.RelationLessV1
}

func relation(kind, version, maximum string) packageversion.RelationV1 {
	return packageversion.ComparePackageVersionsV1(kind, version, maximum).Relation
}

func ceilingRelation(kind, version, maximum string) string {
	switch relation(kind, version, maximum) {
	case packageversion.RelationLessV1, packageversion.RelationEqualV1:
		return "within"
	case packageversion.RelationGreaterV1:
		return "above"
	default:
		return "incomparable"
	}
}

// newestAvailable ranks reports by upstream version, then by revision where
// known. An incomplete report at the highest upstream version means no exact
// revision can be called the newest across the scope.
func newestAvailable(kind string, available map[string]bool) Newest {
	if len(available) == 0 {
		return Newest{State: "unavailable"}
	}
	versions := make([]string, 0, len(available))
	for version := range available {
		versions = append(versions, version)
	}
	sort.Strings(versions)
	var newest *string
	hasIncomparableReports := false
	for index, version := range versions {
		if relation(kind, version, version) == packageversion.RelationIncomparableV1 {
			hasIncomparableReports = true
			continue
		}
		if newest == nil {
			newest = &versions[index]
			continue
		}
		left, right := version, *newest
		if !available[left] || !available[right] {
			left, right = withoutRevision(left), withoutRevision(right)
		}
		switch relation(kind, left, right) {
		case packageversion.RelationGreaterV1:
			newest = &versions[index]
		case packageversion.RelationEqualV1:
			if !available[version] && available[*newest] {
				newest = &versions[index]
			}
		}
	}
	if newest == nil {
		return Newest{State: "incomparable", HasIncomparableReports: true}
	}
	return Newest{
		State:                  "observed",
		Version:                newest,
		RevisionOmitted:        !available[*newest],
		HasIncomparableReports: hasIncomparableReports,
	}
}
