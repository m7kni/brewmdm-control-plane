package catalogue

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/cataloguepresentation"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Presentation uses the same optional fields as the managed package catalogue.
type Presentation = cataloguepresentation.Presentation

// SetPresentation replaces the display overrides for one fully qualified title.
// Clearing the fields restores the observed description.
func (service *PostgresBrowserService) SetPresentation(ctx context.Context, session auth.Session, kind, identity, description, category, icon string) (Presentation, error) {
	if !validAgentPackage(AgentPackage{Kind: kind, Identity: identity}) {
		return Presentation{}, ErrInvalidRequest
	}
	var value Presentation
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err := requireCatalogueMutation(ctx, tx, session, now, authz.CatalogueRequestsManage); err != nil {
			return ErrForbidden
		}
		value, err = cataloguepresentation.Clean(description, category, icon)
		if err != nil {
			return ErrInvalidRequest
		}
		_, err = tx.Exec(ctx, `INSERT INTO catalogue_package_presentation
 (package_kind, package_identity, description, category, icon_png, updated_by_user_id, updated_at)
 VALUES ($1,$2,$3,$4,$5,$6,$7)
 ON CONFLICT (package_kind, package_identity) DO UPDATE SET
 description=EXCLUDED.description, category=EXCLUDED.category, icon_png=EXCLUDED.icon_png,
 updated_by_user_id=EXCLUDED.updated_by_user_id, updated_at=EXCLUDED.updated_at`,
			kind, identity, value.Description, value.Category, value.IconPNG, session.UserID, now)
		return err
	})
	if err != nil {
		return Presentation{}, classifyPostgresError(err)
	}
	return value, nil
}

// Join only the titles already selected by policy and inventory. A saved
// presentation cannot add an offer, even when a title disappears from policy.
func loadPresentations(ctx context.Context, tx pgx.Tx, entries []Entry) error {
	if len(entries) == 0 {
		return nil
	}
	kinds, identities := make([]string, len(entries)), make([]string, len(entries))
	for i, e := range entries {
		kinds[i], identities[i] = e.Kind, e.Identity
	}
	rows, err := tx.Query(ctx, `SELECT t.position, p.description, p.category, p.icon_png
 FROM unnest($1::text[], $2::text[]) WITH ORDINALITY AS t(kind, identity, position)
 JOIN catalogue_package_presentation p ON p.package_kind=t.kind AND p.package_identity=t.identity
 WHERE p.description<>'' OR p.category<>'' OR p.icon_png IS NOT NULL`, kinds, identities)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var position int
		var p Presentation
		if err := rows.Scan(&position, &p.Description, &p.Category, &p.IconPNG); err != nil {
			return err
		}
		entries[position-1].Presentation = &p
	}
	return rows.Err()
}
