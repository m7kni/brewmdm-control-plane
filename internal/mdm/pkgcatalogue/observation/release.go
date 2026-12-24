package observation

import (
	"context"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher/aaprelease"
)

// Release is one build of an app that is identified by its build, with the
// short version its package names.
type Release struct{ Short, Build string }

// buildUnseen marks a short version that stands for no known build, or for more
// than one. No version compares with it, so it is never read as confirmed.
const buildUnseen = " (build not reported)"

// ReleasesTx reads the approved builds of bundle's live item. The revision with
// the target build comes first, then the active one, then the newest.
func ReleasesTx(ctx context.Context, tx pgx.Tx, bundle, target string) ([]Release, error) {
	rows, err := tx.Query(ctx, `SELECT r.target_short_version,r.target_version FROM mdm_package_catalogue_items i
 JOIN mdm_package_catalogue_revisions r ON r.item_id=i.id
 WHERE i.target_bundle_identifier=$1 AND i.target_version_field='CFBundleVersion' AND i.retired_at IS NULL
  AND r.retired_at IS NULL AND r.approved_at IS NOT NULL AND r.target_short_version IS NOT NULL
 ORDER BY r.target_version=$2 DESC,r.id IS NOT DISTINCT FROM i.active_revision_id DESC,r.revision_number DESC`, bundle, target)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Release])
}

// listedBuild reads an entry that gives one value as both Version and
// ShortVersion, as macOS does: the build is not seen, so the value is compared
// as a short version. A short version that two builds share proves neither.
// With no known release it is left as the Mac gave it.
func listedBuild(bundle, version string, known []Release) (string, error) {
	// The App Auto-Patch release pin names both versions of its own build.
	if pin := aaprelease.Pinned(); bundle == pin.BundleIdentifier && len(buildsOf(pin.Version, known)) == 0 {
		known = append(known[:len(known):len(known)], Release{Short: pin.Version, Build: pin.Build})
	}
	if len(known) == 0 {
		return version, nil
	}
	switch builds := buildsOf(version, known); len(builds) {
	case 0:
	case 1:
		return builds[0], nil
	default:
		return version + buildUnseen, nil
	}
	limits, err := LimitsV1()
	if err != nil {
		return "", err
	}
	approved := known[0]
	if CompareAssignmentVersions(version, approved.Short, limits) == -1 && CompareAssignmentVersions(version, approved.Build, limits) == -1 {
		return version, nil
	}
	return version + buildUnseen, nil
}

func buildsOf(short string, known []Release) []string {
	var builds []string
	for _, release := range known {
		if release.Short == short && !slices.Contains(builds, release.Build) {
			builds = append(builds, release.Build)
		}
	}
	return builds
}

// Proven leaves build as the only one of its short version. The proof must be a
// package that the Mac took, never the list that is read with the result.
func Proven(known []Release, build string) []Release {
	index := slices.IndexFunc(known, func(release Release) bool { return release.Build == build })
	if index < 0 {
		return known
	}
	proven := known[index]
	return slices.DeleteFunc(slices.Clone(known), func(release Release) bool {
		return release.Short == proven.Short && release.Build != build
	})
}

// ProvenBuildsTx reads, for each enrolment, the version of the last package of
// bundle that the Mac took by then, if its delivery was verified. A package that the
// Mac took later without that result proves nothing, nor does one from an earlier
// enrolment. It reads nothing when no short version of known is shared.
func ProvenBuildsTx(ctx context.Context, tx pgx.Tx, bundle string, known []Release, enrolments []uuid.UUID, by time.Time) (map[uuid.UUID]string, error) {
	if !slices.ContainsFunc(known, func(release Release) bool { return len(buildsOf(release.Short, known)) > 1 }) {
		return nil, nil
	}
	rows, err := tx.Query(ctx, `SELECT subject.id,last.expected_version FROM unnest($1::uuid[]) AS subject(id)
 JOIN mdm_enrolments e ON e.id=subject.id
 CROSS JOIN LATERAL (SELECT d.expected_version,d.verification_state,d.acknowledged_at FROM mdm_enterprise_application_deliveries d
  WHERE d.enrolment_id=subject.id AND d.bundle_identifier=$2 AND d.acknowledged_at<=$3
  ORDER BY d.acknowledged_at DESC,d.id DESC LIMIT 1) last
 WHERE last.verification_state='installed' AND NOT EXISTS (SELECT 1 FROM mdm_activation_lock_authentications latest
  WHERE latest.device_channel_id=e.device_channel_id AND latest.authenticated_at>last.acknowledged_at)`, enrolments, bundle, by)
	if err != nil {
		return nil, err
	}
	proven := map[uuid.UUID]string{}
	var enrolment uuid.UUID
	var build string
	_, err = pgx.ForEachRow(rows, []any{&enrolment, &build}, func() error {
		proven[enrolment] = build
		return nil
	})
	return proven, err
}

// MacReleasesTx is ReleasesTx for one Mac: what its last package proved by then
// decides between builds that share a short version.
func MacReleasesTx(ctx context.Context, tx pgx.Tx, bundle, target string, enrolment uuid.UUID, by time.Time) ([]Release, error) {
	known, err := ReleasesTx(ctx, tx, bundle, target)
	if err != nil {
		return nil, err
	}
	proven, err := ProvenBuildsTx(ctx, tx, bundle, known, []uuid.UUID{enrolment}, by)
	return Proven(known, proven[enrolment]), err
}

// MayBeOlder is CompareListed's answer for a version that is the target or older,
// and never newer: the target's package may be sent, but nothing is confirmed.
const MayBeOlder = 3

// SharedBuilds are the builds that a version from Observe may stand for when it
// proves none of them.
func SharedBuilds(version string, known []Release) []string {
	for _, release := range known {
		if release.Short+buildUnseen == version {
			return buildsOf(release.Short, known)
		}
	}
	return nil
}

// CompareListed compares a version from Observe with target. shared are its
// SharedBuilds, and compare orders two plain versions.
func CompareListed(version, target string, shared []string, limits Limits, compare func(string, string, Limits) int) int {
	if len(shared) == 0 {
		return compare(version, target, limits)
	}
	first, older := compare(shared[0], target, limits), true
	same := true
	for _, build := range shared {
		order := compare(build, target, limits)
		same = same && order == first
		older = older && (order == 0 || order == -1)
	}
	switch {
	case same:
		return first
	case older:
		return MayBeOlder
	}
	return 2
}

// ListsBuildTx reports whether a Mac's list shows the expected build of bundle
// by giving only that release's short version. The list must be one that the Mac was
// asked for after it took the package: that is the result of the delivery itself.
func ListsBuildTx(ctx context.Context, tx pgx.Tx, raw []byte, bundle, expected string) (bool, error) {
	limits, err := LimitsV1()
	if err != nil {
		return false, err
	}
	known, err := ReleasesTx(ctx, tx, bundle, expected)
	if err != nil {
		return false, err
	}
	state, version := ObserveApplication(raw, bundle, "CFBundleVersion", limits.ObservedVersionBytes, Proven(known, expected)...)
	return state == "reported" && version == expected, nil
}
