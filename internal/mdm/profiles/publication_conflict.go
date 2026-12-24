package profiles

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// PublishedClaimConflict refuses a direct change to a group-published profile.
// PublicationID identifies the publication only when known and authorised for disclosure.
type PublishedClaimConflict struct {
	PublicationID uuid.UUID
}

func (e *PublishedClaimConflict) Error() string {
	if e.PublicationID == uuid.Nil {
		return "This profile is managed by its group publication. Make changes through that publication."
	}
	return "This profile is managed by group publication " + e.PublicationID.String() + ". Make changes through that publication."
}

func (e *PublishedClaimConflict) Is(target error) bool { return target == ErrConflict }

// GuardDirectProfileRemoval checks the exact live device claim, including on
// the direct-store fallback before it can act on an unprojected layer. The
// target scope includes the device channel lock and must cover this enrolment.
func GuardDirectProfileRemoval(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, session auth.Session, enrolment uuid.UUID, identifier string) error {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return err
	}
	err := guardDirectProfileRemoval(ctx, tx, enrolment, identifier, func() error {
		return requireProfileRemovalAuthority(ctx, tx, session)
	})
	return publicationConflictForActor(ctx, tx, session, err)
}

func guardDirectProfileRemoval(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, identifier string, revalidate func() error) error {
	rows, err := tx.Query(ctx, `SELECT assignment.cohort_workload_id,assignment.id,assignment.current_revision
FROM mdm_layer_assignments assignment
JOIN mdm_layer_assignment_revisions revision ON revision.assignment_id=assignment.id AND revision.revision=assignment.current_revision
JOIN mdm_profiles profile ON profile.id=revision.profile_id
WHERE assignment.authoring_kind='profile' AND assignment.selector_kind='device' AND assignment.enrolment_id=$1
  AND profile.profile_identifier=$2 AND revision.state='claim' AND assignment.cohort_workload_id IS NOT NULL
ORDER BY assignment.id LIMIT 2 FOR UPDATE OF assignment`, enrolment, identifier)
	if err != nil {
		return err
	}
	defer rows.Close()
	var workload, assignment uuid.UUID
	var revision int64
	owned, ambiguous := false, false
	if rows.Next() {
		if err := rows.Scan(&workload, &assignment, &revision); err != nil {
			return err
		}
		owned, ambiguous = true, rows.Next()
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if !owned || ambiguous {
		if err := revalidate(); err != nil {
			return err
		}
		if ambiguous {
			// Refuse without attaching a publication to an ambiguous identity.
			return &PublishedClaimConflict{}
		}
		return nil
	}
	return refusePublishedProfileClaim(ctx, tx, &workload, &enrolment, assignment, revision, revalidate)
}

// RefusePublishedProfileClaim checks ownership from a locked assignment.
// Revalidate must recheck the same actor's write authority at current time,
// under the authority locks already held by the caller.
func RefusePublishedProfileClaim(ctx context.Context, tx pgx.Tx, session auth.Session, workload, enrolment *uuid.UUID, assignment uuid.UUID, revision int64, revalidate func() error) error {
	err := refusePublishedProfileClaim(ctx, tx, workload, enrolment, assignment, revision, revalidate)
	return publicationConflictForActor(ctx, tx, session, err)
}

// publicationConflictForActor runs after write revalidation, before releasing
// any locks. Publication detail requires operations.read. For an agent this
// is a secondary check on the same admitted operations.create use.
func publicationConflictForActor(ctx context.Context, tx pgx.Tx, session auth.Session, err error) error {
	var conflict *PublishedClaimConflict
	if !errors.As(err, &conflict) || conflict.PublicationID == uuid.Nil {
		return err
	}
	now, timeErr := store.DatabaseNow(ctx, tx)
	if timeErr != nil || auth.RequireActorSecondaryRead(ctx, tx, session, now, authz.OperationsCreate, authz.OperationsRead, true) != nil {
		return &PublishedClaimConflict{}
	}
	return err
}

// refusePublishedProfileClaim determines the conflict and its receipt-backed
// identity. The exported entry points check read authority before returning it.
func refusePublishedProfileClaim(ctx context.Context, tx pgx.Tx, workload, enrolment *uuid.UUID, assignment uuid.UUID, revision int64, revalidate func() error) error {
	if err := revalidate(); err != nil {
		return err
	}
	if workload == nil {
		return nil
	}
	conflict := &PublishedClaimConflict{}
	if enrolment == nil {
		return conflict
	}
	err := tx.QueryRow(ctx, `SELECT desired.publication_id
FROM mdm_cohort_target_heads head
JOIN mdm_cohort_native_receipts receipt ON receipt.id=head.native_receipt_id
JOIN mdm_cohort_outbox grant_row ON grant_row.id=receipt.outbox_id
JOIN mdm_cohort_desired_revisions desired ON desired.id=grant_row.revision_id
WHERE head.workload_id=$1 AND head.enrolment_id=$2
  AND receipt.kind='profile' AND receipt.assignment_id=$3 AND receipt.assignment_revision=$4`, *workload, *enrolment, assignment, revision).Scan(&conflict.PublicationID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if err := revalidate(); err != nil {
		return err
	}
	return conflict
}
