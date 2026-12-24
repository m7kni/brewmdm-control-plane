package pkgcatalogue

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Delivery routes (#1710). One route owns each catalogue title. The
// administrator selects it, and every other route refuses to act on the title.
const (
	// RouteCommand delivers with the MDM install command: standing
	// assignments, one-off installs and BrewMDM Self Service requests.
	RouteCommand = "command"
	// RouteDeclaration publishes Apple's declarative package configuration as
	// an optional System View offer to a selected supervised Mac.
	RouteDeclaration = "declaration"
	// RoutePatcher leaves the title to the opt-in App Auto-Patch provider.
	// Choosing this route does not enrol any Mac in the rollout.
	RoutePatcher = "patcher"
)

// ErrDeliveryRoute means the item's selected delivery route does not own the
// requested action. It is a conflict with recorded state.
var ErrDeliveryRoute = fmt.Errorf("%w: another delivery route owns this catalogue item", ErrConflict)

// ErrDeliveryRouteHeld means the title still has live intent, a patcher
// claim, or native work already sent that prevents reservation for patching.
var ErrDeliveryRouteHeld = fmt.Errorf("%w: the current delivery route still holds this catalogue item", ErrConflict)

// ValidDeliveryRoute reports whether route is one of the three routes.
func ValidDeliveryRoute(route string) bool {
	switch route {
	case RouteCommand, RouteDeclaration, RoutePatcher:
		return true
	default:
		return false
	}
}

// SetDeliveryRoute selects the one route that owns the item. Selecting the
// current route returns the item without writing anything. A change is refused
// with ErrDeliveryRouteHeld while the item has a live standing assignment,
// live self-service offer or unreleased patcher title claim, and with
// ErrScriptsAttached while scripts are attached. Reserving
// the title for patching also waits for catalogue installs already sent to a
// Mac to settle. This does not recall a command, uninstall anything or enrol
// the Mac in the rollout; activation still needs its own per-Mac checks.
// Approval, promotion and revisions are unchanged.
func (s *Service) SetDeliveryRoute(ctx context.Context, session auth.Session, itemID uuid.UUID, route string) (Item, error) {
	who, err := browserActor(session)
	if err != nil {
		return Item{}, err
	}
	if itemID == uuid.Nil || !ValidDeliveryRoute(route) {
		return Item{}, ErrInvalid
	}
	var item Item
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := who.requireFresh(ctx, tx)
		if err != nil {
			return err
		}
		// The item row lock serialises this with every assignment and offer writer.
		target, err := loadLiveTarget(ctx, tx, itemID, true)
		if err != nil {
			return err
		}
		if target.route != route {
			var held bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_package_catalogue_assignments WHERE item_id = $1 AND withdrawn_at IS NULL)
 OR EXISTS (SELECT 1 FROM mdm_self_service_offers WHERE item_id = $1 AND withdrawn_at IS NULL)`, itemID).Scan(&held); err != nil {
				return err
			}
			if held {
				return ErrDeliveryRouteHeld
			}
			// Only the command route can run scripts around the package.
			if attached, err := scriptsAttached(ctx, tx, itemID); err != nil {
				return err
			} else if attached {
				return ErrScriptsAttached
			}
			if route == RoutePatcher {
				held, err := nativePatcherHandoverHeld(ctx, tx, itemID)
				if err != nil {
					return err
				}
				if held {
					return ErrDeliveryRouteHeld
				}
			}
			if _, err := tx.Exec(ctx, `UPDATE mdm_package_catalogue_items SET delivery_route = $2 WHERE id = $1`, itemID, route); err != nil {
				var pgErr *pgconn.PgError
				if errors.As(err, &pgErr) && pgErr.Code == "23514" && pgErr.ConstraintName == "mdm_package_catalogue_items_patcher_claims_active_check" {
					return ErrDeliveryRouteHeld
				}
				return err
			}
			if err := auth.RecordAgentResource(ctx, tx, itemID.String()); err != nil {
				return err
			}
			fact := audit.MDMPackageCatalogue{Event: audit.MDMPackageCatalogueDeliveryRouteChanged,
				Actor: who.user, Session: who.session, AgentCredential: who.token, Item: itemID,
				DeliveryRoute: route, PreviousDeliveryRoute: target.route, At: now}
			if session.AgentGrant != nil {
				fact.AgentUse = session.AgentGrant.UseID
			}
			if err := s.append(ctx, tx, fact); err != nil {
				return err
			}
		}
		item, err = scanItem(tx.QueryRow(ctx, `SELECT `+itemColumns+itemFrom+` WHERE i.id = $1`, itemID))
		return err
	})
	if err != nil {
		return Item{}, err
	}
	return item, nil
}

// Use issued catalogue ownership so withdrawing an assignment or offer does
// not hide its in-flight install. An acknowledgement is still being verified.
// An unsent one-off can keep its existing queue entry: reservation is not
// activation and neither sends nor recalls that work.
func nativePatcherHandoverHeld(ctx context.Context, tx pgx.Tx, item uuid.UUID) (bool, error) {
	var held bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
 SELECT 1 FROM mdm_package_catalogue_delivery_owners own
 JOIN mdm_enterprise_application_deliveries d ON d.id=own.delivery_id
 LEFT JOIN mdm_commands c ON c.command_uuid=d.command_uuid AND c.request_type='InstallEnterpriseApplication'
 LEFT JOIN mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=d.enrolment_id
 WHERE own.item_id=$1 AND (d.verification_state='acknowledged' OR
  (d.verification_state='pending' AND q.state IN ('queued','in_flight') AND q.sent_at IS NOT NULL))
)`, item).Scan(&held)
	return held, err
}
