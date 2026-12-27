package pkgcatalogue

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// An uninstall (#2944) runs the item's uninstall script on one Mac, because a
// person asked for it there. Nothing else starts one: withdrawing an assignment or
// an offer, or retiring the item, leaves the app in place.
var (
	// ErrUninstallMissing means the item has no uninstall script.
	ErrUninstallMissing = fmt.Errorf("%w: the catalogue item has no uninstall script", ErrConflict)
	// ErrAssigned means an assignment covers the Mac and would install the app again.
	ErrAssigned = fmt.Errorf("%w: the catalogue item is assigned to this Mac", ErrConflict)
)

// UninstallFromMac asks one Mac to run the item's approved uninstall script. While
// an uninstall is open there, asking again returns it.
func (s *Service) UninstallFromMac(ctx context.Context, session auth.Session, itemID, enrolment uuid.UUID) (MacRequest, error) {
	who, err := browserActor(session)
	if err != nil {
		return MacRequest{}, err
	}
	if itemID == uuid.Nil || enrolment == uuid.Nil {
		return MacRequest{}, ErrInvalid
	}
	limits, err := LimitsV1()
	if err != nil {
		return MacRequest{}, err
	}
	var out MacRequest
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
		if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		now, err := who.requireSoftware(ctx, tx)
		if err != nil {
			return err
		}
		item, err := loadCatalogueItem(ctx, tx, itemID, true)
		if err != nil {
			return err
		}
		open, err := openMacRequest(ctx, tx, itemID, enrolment)
		if err != nil {
			return err
		}
		if open == nil {
			asked := macRequest{id: uuid.New(), kind: MacUninstall, item: itemID, enrolment: enrolment, user: pgconv.ZeroToNullUUID(who.user), agentUse: agentUseOf(session)}
			script, err := s.resolveUninstall(ctx, tx, item, &asked, limits)
			if err != nil {
				return err
			}
			if err := insertMacRequest(ctx, tx, asked, now); err != nil {
				return err
			}
			if err := startRequestStep(ctx, tx, asked, StageUninstall, script, nil, now); err != nil {
				return err
			}
			if err := s.auditScriptAsk(ctx, tx, session, asked, script, now); err != nil {
				return err
			}
			if err := auth.RecordAgentResource(ctx, tx, asked.id.String()); err != nil {
				return err
			}
			if open, err = openMacRequest(ctx, tx, itemID, enrolment); err != nil {
				return err
			}
		}
		if open == nil || open.kind != MacUninstall {
			return errMacAskOpen
		}
		out, err = open.view(ctx, tx, now, limits)
		if err != nil {
			return err
		}
		named := []MacRequest{out}
		if err := nameMacRequests(ctx, tx, named); err != nil {
			return err
		}
		out = named[0]
		return nil
	})
	if err != nil {
		return MacRequest{}, err
	}
	return out, nil
}

func openMacRequest(ctx context.Context, tx pgx.Tx, item, enrolment uuid.UUID) (*macRequest, error) {
	rows, err := tx.Query(ctx, macRequestSelect+` WHERE r.item_id=$1 AND r.enrolment_id=$2 AND r.closed_at IS NULL`, item, enrolment)
	if err != nil {
		return nil, err
	}
	open, err := pgx.CollectExactlyOneRow(rows, scanMacRequest)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &open, err
}

// uninstallOpen reports that a person asked to remove the item's app from this Mac, so
// inventory that shows the app settles nothing yet.
func uninstallOpen(ctx context.Context, tx pgx.Tx, item string, enrolment uuid.UUID) (bool, error) {
	var open bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_package_catalogue_mac_requests WHERE item_id=$1 AND enrolment_id=$2 AND kind='uninstall' AND closed_at IS NULL)`, item, enrolment).Scan(&open)
	return open, err
}

// resolveUninstall checks that the script may run on the Mac now and fills in the
// rest of the ask.
func (s *Service) resolveUninstall(ctx context.Context, tx pgx.Tx, item catalogueItem, asked *macRequest, limits Limits) (*ItemScript, error) {
	if item.retired {
		return nil, errItemRetired
	}
	if item.route != RouteCommand {
		return nil, ErrDeliveryRoute
	}
	attached, err := readItemScripts(ctx, tx, item.id)
	if err != nil {
		return nil, err
	}
	if attached == nil || attached.Uninstall == nil {
		return nil, ErrUninstallMissing
	}
	reason, generation, err := eligibility(ctx, tx, asked.enrolment)
	if err != nil {
		return nil, err
	}
	if reason != "" {
		return nil, ErrForbidden
	}
	if owners, err := coveringAssignments(ctx, tx, item.id, asked.enrolment); err != nil {
		return nil, err
	} else if len(owners) != 0 {
		return nil, ErrAssigned
	}
	if held, err := nativeDeliveryHeld(ctx, tx, asked.enrolment, item.bundle); err != nil {
		return nil, err
	} else if held {
		return nil, errRouteHeldOnMac
	}
	if busy, err := enterpriseDeliveryInProgress(ctx, tx, asked.enrolment, item.bundle, true); err != nil {
		return nil, err
	} else if busy {
		return nil, errDeliveryUnderWay
	}
	asked.generation = generation
	if asked.device, err = s.runnableScripts(ctx, tx, asked.enrolment, attached.Uninstall); err != nil {
		return nil, err
	}
	// The script is told the version the Mac reports when the catalogue approved it,
	// or else the promoted or newest approved one.
	observed, err := observe(ctx, tx, asked.enrolment, item, limits)
	if err != nil {
		return nil, err
	}
	err = tx.QueryRow(ctx, `SELECT r.id FROM mdm_package_catalogue_revisions r JOIN mdm_package_catalogue_items i ON i.id=r.item_id
 WHERE r.item_id=$1 AND r.approved_at IS NOT NULL AND r.retired_at IS NULL
 ORDER BY COALESCE(r.target_version=$2,false) DESC,COALESCE(r.id=i.active_revision_id,false) DESC,r.revision_number DESC LIMIT 1`, item.id, observed.Version).Scan(&asked.revision)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errRevisionUnapproved
	}
	return attached.Uninstall, err
}

// uninstall runs the script, then asks the Mac what it has. Exit code 0 is not
// proof that the app has gone: only inventory without it is, and only when the Mac
// was asked after the script ended.
func (p *requestProgress) uninstall(ctx context.Context, script *ItemScript) (string, error) {
	passed := slices.IndexFunc(p.steps, func(step scriptStep) bool { return step.stage == StageUninstall && step.reason == StepPassed })
	if passed < 0 {
		_, reason, err := p.runScript(ctx, StageUninstall, script, nil, p.r.createdAt)
		return reason, err
	}
	since := *p.steps[passed].closedAt
	observed, err := observe(ctx, p.tx, p.r.enrolment, p.item, p.worker.limits)
	if err != nil {
		return "", err
	}
	if observed.askedAfter(since) {
		switch observed.State {
		case "absent":
			return MacRequestDone, nil
		case "reported":
			return MacRequestStillThere, nil
		}
	}
	if reason := p.expired(since); reason != "" {
		return reason, nil
	}
	return "", p.worker.requestInventory(ctx, p.tx, p.scope, p.r.enrolment, p.r.generation, p.now)
}
