package declarative

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// ReadStandingAudienceTx applies the manifest's admission decision to the
// current standing selectors. It only returns declaration/enrolment pairs to
// the library roll-up, without evaluating manifests or creating assignments.
func ReadStandingAudienceTx(ctx context.Context, tx pgx.Tx, entryID string) (map[uuid.UUID][]uuid.UUID, error) {
	var id any
	if entryID != "" {
		id = entryID
	}
	rows, err := tx.Query(ctx, `SELECT d.id,d.declaration_class,d.declaration_type,d.identifier,d.origin,head_revision.payload,
  array_agg(DISTINCT e.id)
FROM mdm_layer_assignments a
JOIN mdm_layer_assignment_revisions claim ON claim.assignment_id=a.id AND claim.revision=a.current_revision AND claim.state='claim'
JOIN mdm_declaration_revisions pinned ON pinned.id=claim.declaration_revision_id
JOIN mdm_declarations d ON d.id=pinned.declaration_id AND d.archived_at IS NULL
JOIN mdm_declaration_revisions head_revision ON head_revision.id=d.current_revision_id AND head_revision.declaration_id=d.id
JOIN mdm_devices device ON a.selector_platform IS NULL OR a.selector_platform=device.platform
JOIN mdm_enrolments e ON e.device_channel_id=device.device_channel_id
 AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.enrolment_type='device'
WHERE a.authoring_kind='native-declaration' AND a.selector_kind='all-devices' AND ($1::uuid IS NULL OR d.id=$1)
 AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id=e.device_channel_id)
 AND NOT mdm_profile_matches_excluded_group(e.id,
   ARRAY(SELECT x.group_id FROM mdm_standing_profile_exclusions x WHERE x.assignment_id=a.id))
GROUP BY d.id,head_revision.id`, id)
	if err != nil {
		return nil, err
	}
	type candidate struct {
		ID                              uuid.UUID
		Class, Kind, Identifier, Origin string
		Payload                         []byte
		Enrolments                      []uuid.UUID
	}
	candidates, err := pgx.CollectRows(rows, pgx.RowToStructByPos[candidate])
	if err != nil {
		return nil, err
	}
	queries := mdmdb.New(tx)
	targets := make(map[uuid.UUID]schema.Target)
	admitted := make(map[uuid.UUID][]uuid.UUID)
	for _, candidate := range candidates {
		eligible := standingPayloadEligibility(candidate.Class, candidate.Kind, candidate.Identifier, candidate.Origin, candidate.Payload)
		if eligible == nil {
			continue
		}
		verdicts := make(map[schema.Target]bool)
		for _, enrolment := range candidate.Enrolments {
			target, found := targets[enrolment]
			if !found {
				target, err = validationtarget.Read(ctx, queries, enrolment)
				if errors.Is(err, pgx.ErrNoRows) {
					continue
				}
				if err != nil {
					return nil, err
				}
				targets[enrolment] = target
			}
			allowed, known := verdicts[target]
			if !known {
				allowed = eligible(target)
				verdicts[target] = allowed
			}
			if allowed {
				admitted[candidate.ID] = append(admitted[candidate.ID], enrolment)
			}
		}
	}
	return admitted, nil
}
