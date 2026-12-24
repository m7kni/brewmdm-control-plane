package layerread

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// LayerIdentityOverlap pairs the named current assignment revision with an
// evaluated claimant for the same canonical layer key. It is separate from
// Apple setting overlap: distinct assignments can compete even when they pin
// precisely the same profile body, and no second delivery is implied.
type LayerIdentityOverlap struct {
	EnrolmentID        uuid.UUID `json:"enrolmentId"`
	Key                string    `json:"key"`
	AssignmentID       uuid.UUID `json:"assignmentId"`
	AssignmentRevision int64     `json:"assignmentRevision"`
	OtherAssignmentID  uuid.UUID `json:"otherAssignmentId"`
	OtherRevision      int64     `json:"otherRevision"`
	OtherSelector      string    `json:"otherSelector"`
	Outcome            string    `json:"outcome"`
}

// FleetClaim says an all-devices native assignment of the declaration a
// cohort publish carries is also evaluated for the device, so the device holds
// two sources of the same declaration. It is evaluation evidence, not a
// delivery receipt, and never refuses the publication.
type FleetClaim struct {
	EnrolmentID  uuid.UUID `json:"enrolmentId"`
	Key          string    `json:"key"`
	AssignmentID uuid.UUID `json:"assignmentId"`
	Revision     int64     `json:"revision"`
}

// fleetClaims lists, for the members of a cohort publish of a declaration, the
// current all-devices claims of that same declaration that hold a standing
// assignment row on the device. Names only: no payload is read.
func (s *Service) fleetClaims(ctx context.Context, tx pgx.Tx, declaration uuid.UUID, members []uuid.UUID, result *GroupOverlaps) error {
	if len(members) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT da.enrolment_id,d.identifier,a.id,a.current_revision
FROM mdm_declaration_assignments da
JOIN mdm_layer_assignments a ON a.id=da.standing_assignment_id
JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision AND r.state='claim'
JOIN mdm_declaration_revisions dr ON dr.id=r.declaration_revision_id
JOIN mdm_declarations d ON d.id=dr.declaration_id
WHERE da.enrolment_id=ANY($1::uuid[])
AND da.standing_assignment_id IS NOT NULL
AND a.selector_kind='all-devices' AND a.authoring_kind='native-declaration' AND dr.declaration_id=$2
ORDER BY da.enrolment_id,a.id LIMIT $3`, members, declaration, s.overlap.Bodies+1)
	if err != nil {
		return ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		if len(result.FleetClaims) == s.overlap.Bodies {
			result.Truncated = true
			break
		}
		var row FleetClaim
		if err := rows.Scan(&row.EnrolmentID, &row.Key, &row.AssignmentID, &row.Revision); err != nil {
			return ErrUnavailable
		}
		result.FleetClaims = append(result.FleetClaims, row)
	}
	if rows.Err() != nil {
		return ErrUnavailable
	}
	return nil
}

const standingEvaluatedMembersSQL = `SELECT ARRAY(
 SELECT head.enrolment_id FROM mdm_layer_enrolment_citations citation
 JOIN mdm_layer_device_state head USING(enrolment_id)
 JOIN mdm_layer_evaluations latest ON latest.id=head.latest_evaluation_id
 JOIN mdm_enrolments e ON e.id=head.enrolment_id
 WHERE citation.cited_kind='assignment' AND citation.cited_id=$1
 AND e.enabled AND NOT e.checked_out AND e.enrolment_type='device' AND e.user_channel_id IS NULL
 AND latest.claim_inputs @> jsonb_build_array(jsonb_build_object('assignmentId',$1::uuid,'revision',$2::bigint))
 ORDER BY head.enrolment_id LIMIT $3
)`

// A materialised native assignment row is manifest evaluation evidence, not
// a delivery receipt. A direct or cohort owner does not carry the standing ID.
const standingDeclarationMembersSQL = `SELECT ARRAY(
 SELECT e.id FROM mdm_declaration_assignments assignment
 JOIN mdm_enrolments e ON e.id=assignment.enrolment_id
 WHERE assignment.standing_assignment_id=$1
 AND e.enabled AND NOT e.checked_out AND e.enrolment_type='device' AND e.user_channel_id IS NULL
 AND NOT EXISTS(SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id=e.device_channel_id)
 ORDER BY e.id LIMIT $2
)`

// Consult only bounded, persisted evaluation evidence. This never reads a
// profile value/body or treats a selector as a current delivery receipt.
func (s *Service) layerIdentityOverlaps(ctx context.Context, tx pgx.Tx, candidate overlapCandidate, members []uuid.UUID, result *GroupOverlaps) error {
	if len(members) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `WITH relevant AS (
 SELECT h.enrolment_id,latest.standing_identity_overlaps
 FROM mdm_layer_device_state h JOIN mdm_layer_evaluations latest ON latest.id=h.latest_evaluation_id
 WHERE h.enrolment_id=ANY($1::uuid[]) AND h.dirty_seq=h.evaluated_seq
 AND latest.claim_inputs @> jsonb_build_array(jsonb_build_object('assignmentId',$2::uuid,'revision',$3::bigint))
)
SELECT r.enrolment_id,overlap.key,other.id,other.current_revision,other.selector_kind,
 CASE WHEN overlap.winner IS NULL THEN 'conflict' WHEN overlap.winner=$2 THEN 'selected' ELSE 'suppressed' END
FROM relevant r
CROSS JOIN LATERAL jsonb_to_recordset(r.standing_identity_overlaps) AS overlap(key text,winner uuid,claims jsonb)
CROSS JOIN LATERAL jsonb_to_recordset(overlap.claims) AS claim("assignmentId" uuid,revision bigint)
JOIN mdm_layer_assignments other ON other.id=claim."assignmentId" AND other.current_revision=claim.revision
WHERE overlap.claims @> jsonb_build_array(jsonb_build_object('assignmentId',$2::uuid,'revision',$3::bigint))
AND other.id<>$2 AND ($4::boolean OR other.selector_kind='all-devices')
ORDER BY r.enrolment_id,overlap.key,other.id LIMIT $5`, members, candidate.assignment, candidate.revision, candidate.fleet, s.overlap.Bodies+1)
	if err != nil {
		return ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		if len(result.LayerIdentityOverlaps) == s.overlap.Bodies {
			result.Truncated = true
			break
		}
		row := LayerIdentityOverlap{AssignmentID: candidate.assignment, AssignmentRevision: candidate.revision}
		if err := rows.Scan(&row.EnrolmentID, &row.Key, &row.OtherAssignmentID, &row.OtherRevision, &row.OtherSelector, &row.Outcome); err != nil {
			return ErrUnavailable
		}
		result.LayerIdentityOverlaps = append(result.LayerIdentityOverlaps, row)
	}
	if rows.Err() != nil {
		return ErrUnavailable
	}
	return nil
}
