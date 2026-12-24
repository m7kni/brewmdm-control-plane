package cohort

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ErrLatestGroupHeld refuses to prepare a group whose stored resolution holds an
// unacknowledged deadline extension: a held group publishes nothing and never
// withdraws (BMC-0404 AC3).
var ErrLatestGroupHeld = errors.New("enforce-latest group is held")

// LatestPublication is a prepared enforce-latest group: its link (the include
// group whose members are the stored record's devices), its cohort workload,
// the enforcement declaration carrying the record's accepted target, and the
// cohort preview of that one workload. The owner publishes it through the
// existing publish route, so the deadline continuity floor and its exact
// acknowledgements apply unchanged.
type LatestPublication struct {
	Role               string                        `json:"role"`
	GroupKey           string                        `json:"groupKey"`
	LinkID             string                        `json:"linkId"`
	WorkloadID         string                        `json:"workloadId"`
	DeclarationID      string                        `json:"declarationId"`
	ResolutionRevision int64                         `json:"resolutionRevision"`
	Target             softwareupdate.ResolvedUpdate `json:"target"`
	Preview            Preview                       `json:"preview"`
}

type latestLink struct {
	id, workload string
	declaration  *uuid.UUID
}

// PrepareLatestPublication readies one stored hardware-group resolution for the
// cohort publish path. Only a stored record publishes: a provisional group (no
// record) is refused as not found, and so is a hardware-blind role target,
// which has no group record. A held record is refused. The record's accepted
// target becomes an operator-origin enforcement declaration (reused when the
// link's current one already carries exactly that target); the workload targets
// the cohort's role and includes only the link, whose membership the cohort
// snapshot derives from the record's current device_ids. A device removed from
// the record (an exclude-mode withdrawal, or one that left the cohort) is then
// a Withdraw in this preview. Nothing is published here.
func (s *Service) PrepareLatestPublication(ctx context.Context, session auth.Session, role, groupKey string) (LatestPublication, error) {
	if !softwareupdate.ValidLatestScope(role) || !updateenforcement.ValidVersion(groupKey) || updateenforcement.NormalizedVersion(groupKey) != groupKey {
		return LatestPublication{}, ErrInvalid
	}
	actor, sid, err := writerIDs(session)
	if err != nil {
		return LatestPublication{}, err
	}
	var result LatestPublication
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		// The same per-cohort lock every enforce-latest write takes, so the
		// record cannot move between this read and the link write.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "brewmdm.update-latest/"+role); err != nil {
			return err
		}
		now, err := requirePublisherOrAgent(ctx, tx, session, actor, sid)
		if err != nil {
			return err
		}
		stored, err := softwareupdate.LoadLatest(ctx, tx, true, role)
		if err != nil {
			return err
		}
		if len(stored) != 1 {
			return softwareupdate.ErrLatestNotFound
		}
		records, err := softwareupdate.LoadLatestGroups(ctx, tx, role)
		if err != nil {
			return err
		}
		index := slices.IndexFunc(records, func(record softwareupdate.LatestGroupRecord) bool { return record.Key == groupKey })
		if index < 0 {
			return softwareupdate.ErrLatestGroupNotFound
		}
		record := records[index]
		if record.Hold != nil {
			return ErrLatestGroupHeld
		}
		payload, err := record.Accepted.Payload()
		if err != nil {
			return softwareupdate.ErrLatestPriorUnreadable
		}
		var link latestLink
		var declaration pgtype.UUID
		err = tx.QueryRow(ctx, `SELECT id::text,workload_id::text,declaration_id FROM mdm_update_latest_group_links WHERE role=$1 AND group_key=$2 FOR UPDATE`, role, groupKey).Scan(&link.id, &link.workload, &declaration)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			link = latestLink{id: uuid.NewString(), workload: uuid.NewString()}
			if _, err = tx.Exec(ctx, `INSERT INTO mdm_update_latest_group_links(id,role,group_key,workload_id,created_at,updated_at)VALUES($1,$2,$3,$4,$5,$5)`, link.id, role, groupKey, link.workload, now); err != nil {
				return err
			}
		case err != nil:
			return err
		default:
			var current *uuid.UUID
			if declaration.Valid {
				id := uuid.UUID(declaration.Bytes)
				current = &id
			}
			if link.declaration, err = reusableLatestDeclaration(ctx, tx, role, link.workload, current, payload); err != nil {
				return err
			}
			if link.declaration != nil && (current == nil || *current != *link.declaration) {
				if _, err = tx.Exec(ctx, `UPDATE mdm_update_latest_group_links SET declaration_id=$2,updated_at=$3 WHERE id=$1`, link.id, *link.declaration, now); err != nil {
					return err
				}
			}
		}
		if link.declaration == nil {
			// A new declaration per new accepted target: a previous one may already
			// be materialised on devices, and revising it would reach them outside
			// the cohort publish and its deadline floor.
			created, err := declarative.CreateCohortUpdateSourceTx(ctx, tx, actor, declarative.CohortUpdateSourcePrefix+role+"."+uuid.NewString(), payload)
			if err != nil {
				return err
			}
			if _, err = tx.Exec(ctx, `UPDATE mdm_update_latest_group_links SET declaration_id=$2,updated_at=$3 WHERE id=$1`, link.id, created, now); err != nil {
				return err
			}
			link.declaration = &created
		}
		// Superseded declarations of this cohort that no link references and
		// no cohort revision has ever carried (so none reached a device) are
		// retired, one bounded page per prepare (BMC-0447).
		if _, err = tx.Exec(ctx, `SELECT retire_mdm_update_latest_declarations($1,$2)`, role, signedBound(s.limits.CleanupItems)); err != nil {
			return err
		}
		result = LatestPublication{Role: role, GroupKey: groupKey, LinkID: link.id, WorkloadID: link.workload, DeclarationID: link.declaration.String(), ResolutionRevision: stored[0].ResolutionRevision, Target: record.Accepted}
		return nil
	})
	if err != nil {
		return LatestPublication{}, err
	}
	// The preview reads the record and the link in its own snapshot; both are
	// cohort sources, so a movement after it refuses the publication.
	preview, err := s.Preview(ctx, session, Request{Workloads: []Proposal{{
		Workload: Workload{ID: result.WorkloadID, Kind: UpdateWorkload, Roles: softwareupdate.LatestPublicationRoles(role), IncludeGroups: []string{result.LinkID}, ExcludeGroups: []string{}, Exceptions: map[string]bool{}},
		SourceID: result.DeclarationID,
	}}})
	if err != nil {
		return LatestPublication{}, err
	}
	result.Preview = preview
	return result, nil
}

// reusableLatestDeclaration picks the group's existing declaration that
// already carries the accepted payload, so the same target never gets a second
// declaration (BMC-0447). The candidates are the group's own: the declaration
// its published workload head carries, then the link's current one, then any
// its workload has carried before (newest first), so A to B and back to A
// republishes A's declaration and a prepared-but-unpublished copy of the
// published target yields to the published one. Only reserved declarations of
// this cohort qualify; their revision never changes after creation.
func reusableLatestDeclaration(ctx context.Context, tx pgx.Tx, role, workload string, current *uuid.UUID, payload []byte) (*uuid.UUID, error) {
	var currentID pgtype.UUID
	if current != nil {
		currentID = pgtype.UUID{Bytes: *current, Valid: true}
	}
	rows, err := tx.Query(ctx, `SELECT d.id,dr.payload::text FROM mdm_declarations d JOIN mdm_declaration_revisions dr ON dr.id=d.current_revision_id
 LEFT JOIN (SELECT DISTINCT r.body->>'declarationId' AS id FROM mdm_cohort_desired_revisions r WHERE r.workload_id=$2::uuid AND r.kind='update-policy') history ON history.id=d.id::text
 WHERE starts_with(d.identifier,$1) AND d.declaration_type=$4 AND (d.id=$3 OR history.id IS NOT NULL)
 ORDER BY (d.id::text=(SELECT r.body->>'declarationId' FROM mdm_cohort_desired_heads h JOIN mdm_cohort_desired_revisions r ON r.id=h.revision_id WHERE h.workload_id=$2::uuid)) IS TRUE DESC,
  (d.id=$3) IS TRUE DESC,d.created_at DESC,d.id`, declarative.CohortUpdateSourcePrefix+role+".", workload, currentID, updateenforcement.DeclarationType)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var candidate []byte
		if err := rows.Scan(&id, &candidate); err != nil {
			return nil, err
		}
		if samePayload(candidate, payload) {
			return &id, nil
		}
	}
	return nil, rows.Err()
}

// samePayload compares two enforcement payloads as JSON values: the stored
// revision is jsonb, so its bytes need not match the prepared encoding.
func samePayload(a, b []byte) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	return reflect.DeepEqual(x, y)
}
