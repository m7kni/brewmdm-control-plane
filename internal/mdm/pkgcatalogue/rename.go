package pkgcatalogue

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// RenameItem changes only the item's display name. A repeat of the current
// name returns the item without updating it or appending another audit event.
func (s *Service) RenameItem(ctx context.Context, session auth.Session, itemID uuid.UUID, name string) (Item, error) {
	who, err := browserActor(session)
	if err != nil {
		return Item{}, err
	}
	if itemID == uuid.Nil || !validText(name) {
		return Item{}, ErrInvalid
	}
	var item Item
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := who.requireFresh(ctx, tx)
		if err != nil {
			return err
		}
		var current string
		err = tx.QueryRow(ctx, `SELECT display_name FROM mdm_package_catalogue_items WHERE id = $1 FOR UPDATE`, itemID).Scan(&current)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if current != name {
			if _, err := tx.Exec(ctx, `UPDATE mdm_package_catalogue_items SET display_name = $2 WHERE id = $1`, itemID, name); err != nil {
				return err
			}
			if err := auth.RecordAgentResource(ctx, tx, itemID.String()); err != nil {
				return err
			}
			if err := s.append(ctx, tx, audit.MDMPackageCatalogue{Event: audit.MDMPackageCatalogueItemRenamed,
				Actor: who.user, Session: who.session, AgentCredential: who.token, Item: itemID, At: now}); err != nil {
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
