package pkgcatalogue

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// SetPatcherLabel maps a patcher title to a catalogue item without assigning it
// to a Mac. Clearing a stale mapping is allowed even after the route changes.
func (s *Service) SetPatcherLabel(ctx context.Context, session auth.Session, itemID uuid.UUID, label *string) (Item, error) {
	who, err := browserActor(session)
	if err != nil {
		return Item{}, err
	}
	if itemID == uuid.Nil {
		return Item{}, ErrInvalid
	}
	if label != nil {
		limits, err := thirdpartypatcher.LoadLimits()
		if err != nil {
			return Item{}, err
		}
		if !limits.ValidCatalogueLabel(*label) {
			return Item{}, ErrInvalid
		}
	}
	var item Item
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := who.requireFresh(ctx, tx)
		if err != nil {
			return err
		}
		item, err = scanItem(tx.QueryRow(ctx, `SELECT `+itemColumns+itemFrom+` WHERE i.id = $1 FOR UPDATE OF i`, itemID))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if item.RetiredAt != nil {
			return ErrConflict
		}
		if label != nil && item.DeliveryRoute != RoutePatcher {
			return ErrDeliveryRoute
		}
		previous := item.PatcherLabel
		if previous == nil && label == nil || previous != nil && label != nil && *previous == *label {
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE mdm_package_catalogue_items SET patcher_label = $2 WHERE id = $1`, itemID, label); err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) {
				switch pgErr.ConstraintName {
				case "mdm_package_catalogue_items_patcher_label_key":
					return ErrConflict
				case "mdm_package_catalogue_items_patcher_claims_active_check":
					return ErrDeliveryRouteHeld
				}
			}
			return err
		}
		if err := auth.RecordAgentResource(ctx, tx, itemID.String()); err != nil {
			return err
		}
		item.PatcherLabel = label
		fact := audit.MDMPackageCatalogue{Event: audit.MDMPackageCataloguePatcherLabelChanged,
			Actor: who.user, Session: who.session, AgentCredential: who.token, Item: itemID,
			PatcherLabel: label, PreviousPatcherLabel: previous, At: now}
		if session.AgentGrant != nil {
			fact.AgentUse = session.AgentGrant.UseID
		}
		return s.append(ctx, tx, fact)
	})
	if err != nil {
		return Item{}, err
	}
	return item, nil
}
