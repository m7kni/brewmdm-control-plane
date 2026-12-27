package observation

import (
	"context"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// OfferCoverage matches the assignment group rule without a direct enrolment.
// Its arguments are SQL expressions supplied by catalogue queries, never input.
func OfferCoverage(group, enrolment string) string {
	return strings.NewReplacer("a.enrolment_id", "NULL::uuid", "a.group_id", group, "$2", enrolment).Replace(StandingCatalogueEnrolmentCoverage)
}

// PackageApproval finds live approved coverage for an enrolment. A nil revision
// matches any approved revision of the item. Handoff callers lock the matched
// row non-blockingly inside the delivery savepoint.
func PackageApproval(ctx context.Context, tx pgx.Tx, item, revision, enrolment uuid.UUID, handoff bool) (uuid.UUID, bool, error) {
	lock := ""
	if handoff {
		lock = " FOR SHARE OF a, i NOWAIT"
	}
	for _, source := range []struct{ table, coverage string }{
		{"mdm_package_catalogue_assignments", StandingCatalogueEnrolmentCoverage},
		{"mdm_self_service_offers", OfferCoverage("a.group_id", "$2")},
	} {
		var id uuid.UUID
		err := tx.QueryRow(ctx, `SELECT a.id
 FROM public.`+source.table+` a
 JOIN public.mdm_package_catalogue_items i ON i.id = a.item_id
 JOIN public.mdm_package_catalogue_revisions r ON r.item_id = i.id
    AND r.id = COALESCE(a.revision_id, i.active_revision_id)
    AND r.approved_at IS NOT NULL AND r.retired_at IS NULL
 WHERE a.item_id = $1 AND a.withdrawn_at IS NULL
   AND i.retired_at IS NULL AND i.delivery_route <> 'definitions'
   AND ($3::uuid = '00000000-0000-0000-0000-000000000000'::uuid OR r.id = $3)
   AND `+source.coverage+`
 ORDER BY a.id LIMIT 1`+lock, item, enrolment, revision).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		return id, err == nil, err
	}
	return uuid.Nil, false, nil
}
