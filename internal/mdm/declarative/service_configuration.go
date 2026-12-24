package declarative

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

const serviceConfigurationFilesType = "com.apple.configuration.services.configuration-files"

// Apple requires a data asset with ZIP media for DataAssetReference. Refuse a
// resolved but incompatible reference on save, without changing authoring order
// for a reference whose asset has not been created yet.
func validateServiceArchiveReference(ctx context.Context, tx pgx.Tx, payload map[string]any) error {
	const key = "DataAssetReference"
	identifier, _ := payload[key].(string)
	var class, kind, media string
	err := tx.QueryRow(ctx, `SELECT d.declaration_class, d.declaration_type,
    COALESCE(r.payload #>> '{Reference,ContentType}', '')
FROM mdm_declarations d
LEFT JOIN mdm_declaration_revisions r ON r.id = d.current_revision_id AND r.declaration_id = d.id
WHERE d.identifier = $1`, identifier).Scan(&class, &kind, &media)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if class != "asset" || !slices.Contains(schema.AssetReferenceTypes[serviceConfigurationFilesType][key], kind) ||
		!slices.Contains(schema.AssetContentTypes[serviceConfigurationFilesType][key], media) {
		return fmt.Errorf("%w: service archive must reference a ZIP data asset: %w", errDeclarationValidation, &schema.PayloadError{
			Path: key, KeyPath: key, Reason: schema.PayloadValueRefused,
		})
	}
	return nil
}
