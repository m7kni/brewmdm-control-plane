package layercompose

import (
	"bytes"
	"context"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layering"
)

// CohortEntriesTx exposes the same canonical claimant adapter used by the
// composer. It does not write an evaluation or run a second layer vocabulary.
func CohortEntriesTx(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, agent *uuid.UUID, freshGroups []uuid.UUID, maximumClaims, maximumBytes uint64) ([]layering.Entry, string, error) {
	var claimsCount, sourceBytes uint64
	if err := tx.QueryRow(ctx, `SELECT count(*),COALESCE(sum(COALESCE(octet_length(profile.raw_profile),0)+pg_column_size(r.absent_keys)),0) FROM mdm_layer_assignments a JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision LEFT JOIN mdm_profiles profile ON profile.id=r.profile_id WHERE r.state='claim' AND (a.selector_kind='device' AND a.enrolment_id=$1 OR a.selector_kind='group' AND a.group_id=ANY($2::uuid[]))`, enrolment, freshGroups).Scan(&claimsCount, &sourceBytes); err != nil {
		return nil, "", err
	}
	if claimsCount > maximumClaims || sourceBytes > maximumBytes {
		return nil, "target-bound-exceeded", ErrConflict
	}
	w := &Worker{}
	targeting := "uncorrelated"
	if agent != nil {
		targeting = "live"
	}
	claims, err := w.loadClaims(ctx, tx, enrolment, agent, targeting, freshGroups)
	if err != nil {
		return nil, "", err
	}
	entries, _, status := mapClaims(claims)
	return entries, status, nil
}

// CohortClaims is the current claims of one device or one group.
type CohortClaims struct {
	claims      []layerClaim
	sourceBytes uint64
}

const cohortClaimSizes = `,count(*),COALESCE(sum(COALESCE(octet_length(profile.raw_profile),0)+pg_column_size(r.absent_keys)),0) FROM mdm_layer_assignments a JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision LEFT JOIN mdm_profiles profile ON profile.id=r.profile_id WHERE r.state='claim'`

const cohortClaimRows = `,a.id,r.revision,a.selector_kind,a.authoring_kind,r.state,g.current_revision,p.priority,p.priority_revision,r.profile_id,
 coalesce(profile.profile_identifier,''),coalesce(profile.profile_uuid::text,''),profile.raw_profile,profile.raw_sha256,
 coalesce(profile.source,''),coalesce(profile.payload_types,ARRAY[]::text[]),r.absent_keys
FROM mdm_layer_assignments a
JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision
LEFT JOIN device_groups g ON g.id=a.group_id
LEFT JOIN mdm_layer_group_priorities p ON p.group_id=a.group_id
LEFT JOIN mdm_profiles profile ON profile.id=r.profile_id
WHERE r.state='claim'`

// ReadCohortDeviceClaimsTx reads the device claims of many enrolments in two
// statements. ErrConflict means one enrolment, or the read as a whole, exceeds a
// bound: ask for fewer enrolments to tell them apart.
func ReadCohortDeviceClaimsTx(ctx context.Context, tx pgx.Tx, enrolments []uuid.UUID, maximumClaims, maximumBytes uint64) (map[uuid.UUID]CohortClaims, error) {
	return readCohortClaims(ctx, tx,
		`SELECT a.enrolment_id`+cohortClaimSizes+` AND a.selector_kind='device' AND a.enrolment_id=ANY($1::uuid[]) GROUP BY a.enrolment_id`,
		`SELECT a.enrolment_id`+cohortClaimRows+` AND a.selector_kind='device' AND a.enrolment_id=ANY($1::uuid[]) ORDER BY a.id`,
		enrolments, maximumClaims, maximumBytes)
}

// ReadCohortGroupClaimsTx is ReadCohortDeviceClaimsTx for the claims of groups.
// The caller decides which targets a group reaches.
func ReadCohortGroupClaimsTx(ctx context.Context, tx pgx.Tx, groups []uuid.UUID, maximumClaims, maximumBytes uint64) (map[uuid.UUID]CohortClaims, error) {
	return readCohortClaims(ctx, tx,
		`SELECT a.group_id`+cohortClaimSizes+` AND a.selector_kind='group' AND a.group_id=ANY($1::uuid[]) GROUP BY a.group_id`,
		`SELECT a.group_id`+cohortClaimRows+` AND a.selector_kind='group' AND a.group_id=ANY($1::uuid[]) ORDER BY a.id`,
		groups, maximumClaims, maximumBytes)
}

func readCohortClaims(ctx context.Context, tx pgx.Tx, sizes, claims string, selectors []uuid.UUID, maximumClaims, maximumBytes uint64) (map[uuid.UUID]CohortClaims, error) {
	result := make(map[uuid.UUID]CohortClaims, len(selectors))
	rows, err := tx.Query(ctx, sizes, selectors)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var total uint64
	for rows.Next() {
		var selector uuid.UUID
		var count, sourceBytes uint64
		if err = rows.Scan(&selector, &count, &sourceBytes); err != nil {
			return nil, err
		}
		total += sourceBytes
		if count > maximumClaims || total > maximumBytes {
			return nil, ErrConflict
		}
		result[selector] = CohortClaims{sourceBytes: sourceBytes}
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(result) == 0 {
		return result, nil
	}
	rows, err = tx.Query(ctx, claims, selectors)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var c layerClaim
		if err = rows.Scan(&c.selectorID, &c.id, &c.revision, &c.selector, &c.authoring, &c.state, &c.selectorRevision, &c.priority, &c.priorityRevision, &c.profileID, &c.identifier, &c.profileUUID, &c.raw, &c.rawDigest, &c.profileSource, &c.payloadTypes, &c.absent); err != nil {
			return nil, err
		}
		held := result[c.selectorID]
		held.claims = append(held.claims, c)
		result[c.selectorID] = held
	}
	rows.Close()
	return result, rows.Err()
}

// CohortClaimEntriesTx is CohortEntriesTx over claims already read: the
// target's own and those of each group it is a proven member of. The bounds
// cover their sum. It queries only for claims a FileVault document may back.
func CohortClaimEntriesTx(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, sources []CohortClaims, maximumClaims, maximumBytes uint64) ([]layering.Entry, string, error) {
	var sourceBytes uint64
	// The binding below marks claims, and a group's claims serve many targets.
	claims := []layerClaim{}
	for _, source := range sources {
		sourceBytes += source.sourceBytes
		claims = append(claims, source.claims...)
	}
	if uint64(len(claims)) > maximumClaims || sourceBytes > maximumBytes {
		return nil, "target-bound-exceeded", ErrConflict
	}
	slices.SortFunc(claims, func(a, b layerClaim) int { return bytes.Compare(a.id[:], b.id[:]) })
	if err := bindFileVaultClaims(ctx, tx, enrolment, claims); err != nil {
		return nil, "", err
	}
	entries, _, status := mapClaims(claims)
	return entries, status, nil
}

// CohortProfileEntries maps proposed validated bytes through mapClaims, exactly
// as persisted profile assignments. In particular PPPC uses semantic keys.
func CohortProfileEntries(id, source, enrolment uuid.UUID, raw []byte, identifier string, payloadTypes []string, digest []byte) ([]layering.Entry, error) {
	entries, _, status := mapClaims([]layerClaim{{id: id, revision: 1, selector: "device", selectorID: enrolment, authoring: "profile", state: "claim", profileID: &source, identifier: identifier, raw: raw, rawDigest: digest, payloadTypes: payloadTypes}})
	if status != "selected" {
		return nil, ErrConflict
	}
	return entries, nil
}
