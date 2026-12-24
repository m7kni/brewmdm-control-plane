package mdm

import (
	"context"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// CohortLineage is qualified by current authenticated issuance, not timestamps
// or an unchanged enrollment UUID. Preview and native worker share this reader.
type CohortLineage struct {
	IssuanceID string
	Role       string
	Current    bool
	ValidUntil time.Time
	// IssuedRightsMask is the saved enrolment mask that matched this lineage.
	IssuedRightsMask int64
}

func ReadCohortLineageTx(ctx context.Context, tx pgx.Tx, enrolmentID uuid.UUID) (CohortLineage, string, error) {
	if tx == nil || enrolmentID == uuid.Nil {
		return CohortLineage{}, "", ErrTargetMutationSetChanged
	}
	// This is not the set form with one ID: callers run it once per device of a
	// fleet. PostgreSQL costs a generic plan for an array of unknown length above
	// one for the array it is given, so it can plan these joins again on every
	// call. Equality on the key costs the same either way and keeps its plan.
	rows, err := tx.Query(ctx, `SELECT receipt.id,role.role,device.authentication_generation,min(identity.expires_at),min(rights.rights_mask)
 FROM mdm_enrolments enrolment
 JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id
 JOIN mdm_certificate_auth_associations association ON association.device_channel_id=device.device_channel_id
 JOIN mdm_scep_identities identity ON identity.certificate_sha256=association.certificate_sha256 AND identity.device_channel_id=device.device_channel_id AND identity.revoked_at IS NULL AND identity.expires_at>clock_timestamp()
 JOIN mdm_issued_profile_identities issued ON issued.certificate_sha256=identity.certificate_sha256
 JOIN mdm_issued_profile_rights profile_rights ON profile_rights.challenge_sha256=issued.challenge_sha256
 JOIN mdm_issued_access_rights rights ON rights.enrolment_id=enrolment.id AND rights.rights_mask=profile_rights.rights_mask
 JOIN mdm_profile_issuance_receipts receipt ON receipt.challenge_sha256=issued.challenge_sha256
 LEFT JOIN mdm_cohort_profile_roles role ON role.issuance_id=receipt.id
 WHERE enrolment.id=$1 AND enrolment.enrolment_type IN ('device','user-enrollment-device')
 AND enrolment.enabled AND NOT enrolment.checked_out AND device.authentication_generation IS NOT NULL
 AND NOT EXISTS(SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id=device.device_channel_id)
 AND NOT EXISTS(SELECT 1 FROM mdm_retired_profile_lineages retired WHERE retired.challenge_sha256=issued.challenge_sha256)
 GROUP BY receipt.id,role.role,device.authentication_generation ORDER BY receipt.id`, enrolmentID)
	if err != nil {
		return CohortLineage{}, "", err
	}
	defer rows.Close()
	var current survivingLineage
	for rows.Next() {
		var item lineageRow
		if err = rows.Scan(&item.issuance, &item.role, &item.generation, &item.boundary, &item.rights); err != nil {
			return CohortLineage{}, "", err
		}
		current.add(item)
	}
	if err = rows.Err(); err != nil {
		return CohortLineage{}, "", err
	}
	return current.CohortLineage, current.Generation, nil
}

// lineageRow is one surviving issuance of an enrolment.
type lineageRow struct {
	issuance, generation uuid.UUID
	role                 *string
	boundary             time.Time
	rights               int64
}

// survivingLineage folds an enrolment's surviving issuances into its lineage.
type survivingLineage struct {
	CurrentCohortLineage
	count int
}

func (l *survivingLineage) add(row lineageRow) {
	until := l.ValidUntil
	if until.IsZero() || row.boundary.Before(until) {
		until = row.boundary
	}
	l.count++
	if l.count > 1 {
		// More than one surviving issuance proves none of them.
		l.CurrentCohortLineage = CurrentCohortLineage{CohortLineage: CohortLineage{ValidUntil: until}}
		return
	}
	l.CohortLineage = CohortLineage{IssuanceID: row.issuance.String(), ValidUntil: until, IssuedRightsMask: row.rights}
	l.Generation = row.generation.String()
	if row.role != nil {
		l.Role = *row.role
	}
	l.Current = l.Role == "laptop" || l.Role == "server"
}

// CurrentCohortLineage is an enrolment's lineage and the authentication
// generation it was read under. The generation is empty unless exactly one
// issuance survives.
type CurrentCohortLineage struct {
	CohortLineage
	Generation string
}

// ReadCohortLineagesTx is ReadCohortLineageTx for many enrolments in one statement.
// An enrolment with no surviving issuance is absent from the result, which reads
// as the zero lineage.
func ReadCohortLineagesTx(ctx context.Context, tx pgx.Tx, enrolmentIDs []uuid.UUID) (map[uuid.UUID]CurrentCohortLineage, error) {
	if tx == nil || slices.Contains(enrolmentIDs, uuid.Nil) {
		return nil, ErrTargetMutationSetChanged
	}
	rows, err := tx.Query(ctx, `SELECT enrolment.id,receipt.id,role.role,device.authentication_generation,min(identity.expires_at),min(rights.rights_mask)
 FROM mdm_enrolments enrolment
 JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id
 JOIN mdm_certificate_auth_associations association ON association.device_channel_id=device.device_channel_id
 JOIN mdm_scep_identities identity ON identity.certificate_sha256=association.certificate_sha256 AND identity.device_channel_id=device.device_channel_id AND identity.revoked_at IS NULL AND identity.expires_at>clock_timestamp()
 JOIN mdm_issued_profile_identities issued ON issued.certificate_sha256=identity.certificate_sha256
 JOIN mdm_issued_profile_rights profile_rights ON profile_rights.challenge_sha256=issued.challenge_sha256
 JOIN mdm_issued_access_rights rights ON rights.enrolment_id=enrolment.id AND rights.rights_mask=profile_rights.rights_mask
 JOIN mdm_profile_issuance_receipts receipt ON receipt.challenge_sha256=issued.challenge_sha256
 LEFT JOIN mdm_cohort_profile_roles role ON role.issuance_id=receipt.id
 WHERE enrolment.id=ANY($1::uuid[]) AND enrolment.enrolment_type IN ('device','user-enrollment-device')
 AND enrolment.enabled AND NOT enrolment.checked_out AND device.authentication_generation IS NOT NULL
 AND NOT EXISTS(SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id=device.device_channel_id)
 AND NOT EXISTS(SELECT 1 FROM mdm_retired_profile_lineages retired WHERE retired.challenge_sha256=issued.challenge_sha256)
 GROUP BY enrolment.id,receipt.id,role.role,device.authentication_generation ORDER BY enrolment.id,receipt.id`, enrolmentIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	surviving := make(map[uuid.UUID]survivingLineage, len(enrolmentIDs))
	for rows.Next() {
		var enrolment uuid.UUID
		var item lineageRow
		if err = rows.Scan(&enrolment, &item.issuance, &item.role, &item.generation, &item.boundary, &item.rights); err != nil {
			return nil, err
		}
		current := surviving[enrolment]
		current.add(item)
		surviving[enrolment] = current
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	result := make(map[uuid.UUID]CurrentCohortLineage, len(surviving))
	for enrolment, current := range surviving {
		result[enrolment] = current.CurrentCohortLineage
	}
	return result, nil
}
