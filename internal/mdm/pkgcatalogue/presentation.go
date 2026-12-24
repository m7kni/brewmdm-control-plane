package pkgcatalogue

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/cataloguepresentation"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Presentation is the optional display data for a managed package.
type Presentation = cataloguepresentation.Presentation

// ValidPresentationText checks stored text against the managed catalogue wire limits.
func ValidPresentationText(value string, limit int, multiline bool) bool {
	return cataloguepresentation.ValidPresentationText(value, limit, multiline)
}

// SetPresentation replaces all presentation fields without touching the item's
// installer identity or approved revisions. Omitted fields clear old values.
func (s *Service) SetPresentation(ctx context.Context, session auth.Session, item uuid.UUID, description, category, icon string) (Presentation, error) {
	who, err := browserActor(session)
	if err != nil {
		return Presentation{}, err
	}
	if item == uuid.Nil {
		return Presentation{}, ErrInvalid
	}
	var value Presentation
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := who.requireFresh(ctx, tx)
		if err != nil {
			return err
		}
		value, err = cataloguepresentation.Clean(description, category, icon)
		if err != nil {
			return ErrInvalid
		}
		tag, err := tx.Exec(ctx, `INSERT INTO mdm_package_catalogue_presentation
 (item_id, description, category, icon_png, updated_by_user_id, updated_at)
 SELECT id, $2, $3, $4, $5, $6 FROM mdm_package_catalogue_items WHERE id = $1
 ON CONFLICT (item_id) DO UPDATE SET description=EXCLUDED.description, category=EXCLUDED.category,
 icon_png=EXCLUDED.icon_png, updated_by_user_id=EXCLUDED.updated_by_user_id, updated_at=EXCLUDED.updated_at`,
			item, value.Description, value.Category, value.IconPNG, who.user, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return auth.RecordAgentResource(ctx, tx, item.String())
	})
	if err != nil {
		return Presentation{}, err
	}
	return value, nil
}

func readPresentation(ctx context.Context, tx pgx.Tx, item uuid.UUID) (*Presentation, error) {
	var value Presentation
	err := tx.QueryRow(ctx, `SELECT description, category, icon_png FROM mdm_package_catalogue_presentation WHERE item_id = $1`, item).
		Scan(&value.Description, &value.Category, &value.IconPNG)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if value.Description == "" && value.Category == "" && len(value.IconPNG) == 0 {
		return nil, nil
	}
	return &value, nil
}
