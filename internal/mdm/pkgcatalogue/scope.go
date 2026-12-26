package pkgcatalogue

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	opCatalogueList        = auth.OperationFor("GET /api/v1/mdm/package-catalogue", authz.FleetRead)
	opCatalogueItem        = auth.OperationFor("GET /api/v1/mdm/package-catalogue/items/{itemId}", authz.FleetRead)
	opCatalogueStatus      = auth.OperationFor("GET /api/v1/mdm/package-catalogue/items/{itemId}/assignment-status", authz.FleetRead)
	opCatalogueMacRequests = auth.OperationFor("GET /api/v1/mdm/package-catalogue/items/{itemId}/mac-requests", authz.FleetRead)
	opCatalogueInstall     = auth.OperationFor("POST /api/v1/mdm/package-catalogue/items/{itemId}/install", authz.OperationsCreate, authz.FleetRead)
	opCatalogueRetry       = auth.OperationFor("POST /api/v1/mdm/package-catalogue/items/{itemId}/delivery-retries", authz.OperationsCreate, authz.FleetRead)
	opCatalogueStepRetry   = auth.OperationFor("POST /api/v1/mdm/package-catalogue/items/{itemId}/script-steps/{stepId}/retry", authz.OperationsCreate, authz.FleetRead)
	opCatalogueStepOutput  = auth.OperationFor("GET /api/v1/mdm/package-catalogue/items/{itemId}/script-steps/{stepId}/output", authz.FleetRead, authz.ScriptsRun)
)

// catalogueScope holds the database-backed scope resolution for one package
// catalogue operation inside a transaction.
type catalogueScope struct {
	actor      auth.Actor
	qualified  []uuid.UUID
	restricted bool
}

func (sc catalogueScope) tokenGroupsArg() any {
	if sc.actor.TokenGroups == nil {
		return nil
	}
	return sc.actor.TokenGroups
}

// packageActor accepts token identity only on the selected read and install
// paths. It supplies attribution, not authority: resolve the exact use in tx.
func packageActor(session auth.Session) (actor, error) {
	if grant := session.SelectedGrant; grant != nil {
		user, err := canonicalid.Read(session.UserID)
		if err != nil || session.AgentGrant != nil || session.ReadGrant != nil || session.ID != "" || session.Scope != "" {
			return actor{}, ErrForbidden
		}
		return actor{user: user, token: grant.TokenID}, nil
	}
	return browserActor(session)
}

// resolveScope resolves the live actor and qualifying role assignments for op
// inside tx, and queries DB-backed auth.AccessRestricted so limited access is
// never inferred from in-memory flags.
func (a actor) resolveScope(ctx context.Context, tx pgx.Tx, session auth.Session, op auth.Operation, primary authz.Capability, mode auth.LockMode, extraAgent ...authz.Capability) (time.Time, catalogueScope, error) {
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return time.Time{}, catalogueScope{}, err
	}
	if a.apply != nil {
		if err := a.apply.Require(ctx, tx, primary, authz.FleetRead); err != nil {
			return time.Time{}, catalogueScope{}, ErrForbidden
		}
		return now, catalogueScope{}, nil
	}
	if session.AgentGrant != nil && len(extraAgent) > 0 {
		if err := auth.RequireAgentGrant(ctx, tx, session, primary, mode != auth.LockNone, extraAgent...); errors.Is(err, auth.ErrSessionUnavailable) {
			return time.Time{}, catalogueScope{}, ErrForbidden
		} else if err != nil {
			return time.Time{}, catalogueScope{}, err
		}
	}
	var resolved auth.Actor
	if session.SelectedGrant != nil {
		switch op.Key {
		case opCatalogueList.Key, opCatalogueItem.Key, opCatalogueStatus.Key:
			resolved, err = auth.ResolveSelectedActor(ctx, tx, session, "packages:read")
		default:
			return time.Time{}, catalogueScope{}, ErrForbidden
		}
	} else {
		resolved, err = auth.ResolveActorForSession(ctx, tx, session, now, primary, mode)
	}
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return time.Time{}, catalogueScope{}, ErrForbidden
	}
	if err != nil {
		return time.Time{}, catalogueScope{}, err
	}
	sc, err := scopeForActor(ctx, tx, resolved, op)
	if err != nil {
		return time.Time{}, catalogueScope{}, err
	}
	// A selected token never gets the management view with drafts, even
	// when its device scope is the fleet.
	sc.restricted = sc.restricted || session.SelectedGrant != nil
	return now, sc, nil
}

func scopeForActor(ctx context.Context, tx pgx.Tx, resolved auth.Actor, op auth.Operation) (catalogueScope, error) {
	qualified, err := auth.QualifyForList(ctx, tx, resolved, op)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return catalogueScope{}, ErrForbidden
	}
	if err != nil {
		return catalogueScope{}, err
	}
	restricted, err := auth.AccessRestricted(ctx, tx, resolved, qualified)
	if err != nil {
		return catalogueScope{}, err
	}
	return catalogueScope{
		actor:      resolved,
		qualified:  qualified,
		restricted: restricted,
	}, nil
}

// visibleEnrolmentsCTE builds a once-evaluated access_rows CTE and the set of
// visible enrolment IDs matching public.access_enrolment.
func visibleEnrolmentsCTE(personParam, idsParam, tokenGroupsParam string) string {
	return `scope_rows AS MATERIALIZED (
	SELECT fleet, group_id
	FROM public.access_rows(` + personParam + `::uuid, ` + idsParam + `::uuid[], false, ` + tokenGroupsParam + `::uuid[])
),
visible_enrolments AS (
	SELECT e.id AS enrolment_id
	FROM public.mdm_enrolments e
	WHERE EXISTS (SELECT 1 FROM scope_rows s WHERE s.fleet)
	   OR EXISTS (
		SELECT 1 FROM scope_rows s
		JOIN public.device_groups g ON g.id = s.group_id
		JOIN public.device_group_enrolment_memberships m
			ON m.group_id = g.id AND m.revision = g.current_revision
		WHERE m.enrolment_id = e.id
	   )
	   OR EXISTS (
		SELECT 1 FROM public.mdm_agent_device_correlations c
		JOIN scope_rows s ON true
		JOIN public.device_groups g ON g.id = s.group_id
		JOIN public.device_group_memberships m
			ON m.group_id = g.id AND m.revision = g.current_revision
		WHERE c.device_channel_id = e.device_channel_id
		  AND c.status = 'verified'
		  AND m.endpoint_id = c.agent_device_id
	   )
)`
}

// approvedAssignmentCoversSQL reports whether live assignment a for item i
// resolves to an approved, non-retired revision and covers enrolmentExpr.
func approvedAssignmentCoversSQL(enrolmentExpr string) string {
	coverage := strings.NewReplacer("$2", enrolmentExpr).Replace(observation.StandingCatalogueEnrolmentCoverage)
	return `a.item_id = i.id AND a.withdrawn_at IS NULL
	AND EXISTS (
		SELECT 1 FROM public.mdm_package_catalogue_revisions ar
		WHERE ar.item_id = i.id
		  AND ar.id = COALESCE(a.revision_id, i.active_revision_id)
		  AND ar.approved_at IS NOT NULL AND ar.retired_at IS NULL
	)
	AND ` + coverage
}

// approvedOfferCoversSQL reports whether live offer o for item i resolves to
// an approved, non-retired revision and covers enrolmentExpr.
func approvedOfferCoversSQL(enrolmentExpr string) string {
	return `o.item_id = i.id AND o.withdrawn_at IS NULL
	AND EXISTS (
		SELECT 1 FROM public.mdm_package_catalogue_revisions orv
		WHERE orv.item_id = i.id
		  AND orv.id = COALESCE(o.revision_id, i.active_revision_id)
		  AND orv.approved_at IS NOT NULL AND orv.retired_at IS NULL
	)
	AND ` + observation.OfferCoverage("o.group_id", enrolmentExpr)
}

// visibleRevisionSQL applies to a revision r of item i, including when it is
// the active revision shown in an otherwise visible fixed-version item.
func visibleRevisionSQL() string {
	return `(
	 (r.approved_at IS NOT NULL AND r.retired_at IS NULL AND EXISTS (SELECT FROM scope_rows WHERE fleet))
	 OR EXISTS (SELECT 1 FROM public.mdm_package_catalogue_assignments a
	   JOIN visible_enrolments ve ON true
	   WHERE COALESCE(a.revision_id, i.active_revision_id) = r.id AND ` + approvedAssignmentCoversSQL("ve.enrolment_id") + `)
	 OR EXISTS (SELECT 1 FROM public.mdm_self_service_offers o
	   JOIN visible_enrolments ve ON true
	   WHERE COALESCE(o.revision_id, i.active_revision_id) = r.id AND ` + approvedOfferCoversSQL("ve.enrolment_id") + `)
	)`
}

// Fleet-scoped selected readers can see all approved items. Group-scoped
// readers additionally need an assignment or offer for a visible enrolment.
func visibleItemSQL() string {
	return `EXISTS (SELECT FROM public.mdm_package_catalogue_revisions r
 WHERE r.item_id=i.id AND ` + visibleRevisionSQL() + `)`
}

func itemVisibleToScope(ctx context.Context, tx pgx.Tx, sc catalogueScope, itemID uuid.UUID) (bool, error) {
	if !sc.restricted {
		return true, nil
	}
	var visible bool
	err := tx.QueryRow(ctx, `WITH `+visibleEnrolmentsCTE("$1", "$2", "$3")+`
SELECT EXISTS (
	SELECT 1 FROM public.mdm_package_catalogue_items i
	WHERE i.id = $4 AND i.delivery_route <> 'definitions' AND i.retired_at IS NULL
	  AND `+visibleItemSQL()+`
)`, sc.actor.Principal.UserID, sc.qualified, sc.tokenGroupsArg(), itemID).Scan(&visible)
	return visible, err
}

// enrolmentCoveredByItemOfferOrAssignment reports whether enrolmentID is
// currently covered by a live approved assignment or live approved offer of
// itemID. When revisionID is non-nil, the assignment or offer must resolve to
// that exact approved revision. When lockNowait is true, the matching
// assignment or offer row is locked FOR SHARE NOWAIT inside the caller's
// savepoint.
func enrolmentCoveredByItemOfferOrAssignment(ctx context.Context, tx pgx.Tx, itemID, revisionID, enrolmentID uuid.UUID, lockNowait bool) (uuid.UUID, bool, error) {
	return observation.PackageApproval(ctx, tx, itemID, revisionID, enrolmentID, lockNowait)
}

// authorizeInstallForActor enforces the install scope rule for one or more
// enrolments against resolved actor inside tx. Fleet-wide callers (Owner,
// Admin, fleet-wide Operator) without selected grants need only approval and install rights, with
// no offer or assignment needed. Limited callers require a complete qualifying
// install assignment covering every enrolment AND a live approved assignment or
// offer for (itemID, resolvedRevision) covering every enrolment; a fleet-wide
// read assignment alone cannot satisfy or widen a limited install assignment.
func authorizeInstallForActor(ctx context.Context, tx pgx.Tx, resolved auth.Actor, selected bool, itemID, revisionID uuid.UUID, enrolments ...uuid.UUID) error {
	if len(enrolments) == 0 {
		return ErrInvalid
	}
	sc, err := scopeForActor(ctx, tx, resolved, opCatalogueInstall)
	if err != nil {
		return err
	}
	sc.restricted = sc.restricted || selected
	if !sc.restricted {
		return nil
	}
	targets := make([]devicescope.Target, len(enrolments))
	for i, enrolment := range enrolments {
		targets[i] = devicescope.Target{Kind: devicescope.TargetEnrolment, ID: enrolment}
	}
	decision, err := auth.Decide(ctx, tx, resolved, opCatalogueInstall, targets...)
	if err != nil {
		return err
	}
	if decision.Result == auth.Invisible {
		return ErrNotFound
	}
	if decision.Result != auth.Permit {
		return ErrForbidden
	}
	// Promotions and withdrawals take the item for update. Hold it through
	// queueing so we cannot authorise one revision and send another.
	if _, err := loadCatalogueItem(ctx, tx, itemID, true); err != nil {
		return err
	}
	visible, err := itemVisibleToScope(ctx, tx, sc, itemID)
	if err != nil {
		return err
	}
	if !visible {
		return ErrNotFound
	}
	var resolvedRev uuid.UUID
	var approved bool
	err = tx.QueryRow(ctx, `SELECT r.id, r.approved_at IS NOT NULL AND r.retired_at IS NULL
FROM public.mdm_package_catalogue_items i
JOIN public.mdm_package_catalogue_revisions r ON r.item_id = i.id
WHERE i.id = $1 AND i.retired_at IS NULL AND i.delivery_route <> 'definitions'
  AND r.id = COALESCE(NULLIF($2::uuid, '00000000-0000-0000-0000-000000000000'::uuid), i.active_revision_id)`,
		itemID, revisionID).Scan(&resolvedRev, &approved)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if !approved {
		return errRevisionUnapproved
	}
	for _, enrolment := range enrolments {
		_, covered, err := enrolmentCoveredByItemOfferOrAssignment(ctx, tx, itemID, resolvedRev, enrolment, false)
		if err != nil {
			return err
		}
		if !covered {
			return ErrForbidden
		}
	}
	return nil
}

// EligibleEnrolments returns the sorted, distinct visible enrolments currently
// covered by a live approved assignment or live approved offer of itemID.
// Overlapping groups never duplicate an enrolment. For a limited caller, an
// item with no visible assignment or offer returns ErrNotFound.
func (s *Service) EligibleEnrolments(ctx context.Context, session auth.Session, itemID uuid.UUID) ([]uuid.UUID, error) {
	who, err := browserActor(session)
	if err != nil {
		return nil, err
	}
	if itemID == uuid.Nil {
		return nil, ErrInvalid
	}
	var out []uuid.UUID
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		_, sc, err := who.resolveScope(ctx, tx, session, opCatalogueList, authz.FleetRead, auth.LockNone)
		if err != nil {
			return err
		}
		if sc.restricted {
			visible, err := itemVisibleToScope(ctx, tx, sc, itemID)
			if err != nil {
				return err
			}
			if !visible {
				return ErrNotFound
			}
			rows, err := tx.Query(ctx, `WITH `+visibleEnrolmentsCTE("$1", "$2", "$3")+`
SELECT DISTINCT ve.enrolment_id
FROM visible_enrolments ve
JOIN public.mdm_package_catalogue_items i
	ON i.id = $4 AND i.delivery_route <> 'definitions' AND i.retired_at IS NULL
WHERE EXISTS (
	SELECT 1 FROM public.mdm_package_catalogue_assignments a
	WHERE `+approvedAssignmentCoversSQL("ve.enrolment_id")+`
) OR EXISTS (
	SELECT 1 FROM public.mdm_self_service_offers o
	WHERE `+approvedOfferCoversSQL("ve.enrolment_id")+`
)
ORDER BY ve.enrolment_id`, sc.actor.Principal.UserID, sc.qualified, sc.tokenGroupsArg(), itemID)
			if err != nil {
				return err
			}
			out, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
			return err
		}
		if _, err := loadTarget(ctx, tx, itemID, false); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT DISTINCT e.id
FROM public.mdm_enrolments e
JOIN public.mdm_package_catalogue_items i
	ON i.id = $1 AND i.delivery_route <> 'definitions' AND i.retired_at IS NULL
WHERE EXISTS (
	SELECT 1 FROM public.mdm_package_catalogue_assignments a
	WHERE `+approvedAssignmentCoversSQL("e.id")+`
) OR EXISTS (
	SELECT 1 FROM public.mdm_self_service_offers o
	WHERE `+approvedOfferCoversSQL("e.id")+`
)
ORDER BY e.id`, itemID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	})
	if err != nil {
		return nil, err
	}
	if out == nil {
		out = []uuid.UUID{}
	}
	return out, nil
}

func uniqueSortedUUIDs(ids []uuid.UUID) []uuid.UUID {
	out := slices.Clone(ids)
	slices.SortFunc(out, func(a, b uuid.UUID) int { return slices.Compare(a[:], b[:]) })
	return slices.Compact(out)
}
