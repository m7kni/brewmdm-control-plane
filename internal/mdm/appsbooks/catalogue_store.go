package appsbooks

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

// Catalogue observation vocabulary (loop191 CATALOGUE freeze, read contract).
// No observation is "missing", never an empty success. One recorded page is
// "partial"; this writer never claims "complete" because one page cannot prove
// a complete catalogue (a future collector must prove one versionId across
// every page of every selection under finite traversal budgets).
const (
	CatalogueCoverageMissing  = "missing"
	CatalogueCoveragePartial  = "partial"
	CatalogueCoverageComplete = "complete"

	CatalogueAttemptRecorded    = "recorded"
	CatalogueAttemptUnavailable = "unavailable"
)

// RecordAssetsPageTx retains one typed Get Assets page as the unit's asset
// observation, replacing any earlier retained snapshot in the same transaction.
// The page must come from the registered unit's library and be newer than the
// latest recorded attempt. Missing counts, flags, product type and platforms
// stay NULL; unlimited rows carry no finite counts. Transaction custody belongs
// to the caller; nothing here calls Apple or commits.
func RecordAssetsPageTx(ctx context.Context, tx pgx.Tx, page *AssetsPage) (uuid.UUID, error) {
	if ctx == nil || tx == nil || !validObservedPage(page) {
		return uuid.Nil, ErrInvalid
	}
	unitID, err := canonicalid.Read(page.UnitID)
	if err != nil {
		return uuid.Nil, ErrInvalid
	}
	unit, err := lockUnit(ctx, tx, unitID)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, ErrOwnership
	}
	if err != nil {
		return uuid.Nil, err
	}
	if unit.UID != page.LibraryUID {
		return uuid.Nil, ErrOwnership
	}
	head, err := lockAssetObservation(ctx, tx, unitID)
	if err != nil {
		return uuid.Nil, err
	}
	if head.exists && !page.RecordedAt.After(head.latestAt) {
		return uuid.Nil, ErrConflict
	}
	id := uuid.New()
	_, err = tx.Exec(ctx, `INSERT INTO mdm_apps_books_catalogue_snapshots(id,unit_id,recorded_at,coverage,unlimited,page_index,next_page_index,total_pages,page_size,version_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		id, unitID, page.RecordedAt, CatalogueCoveragePartial, page.Request.Unlimited, page.CurrentPageIndex, page.NextPageIndex, page.TotalPages, page.Size, page.VersionID)
	if err != nil {
		return uuid.Nil, err
	}
	rows := make([][]any, 0, page.Size)
	add := func(position int, asset AssetDetails, available, total, retired *int32) {
		var productType *string
		if asset.ProductType != "" {
			productType = &asset.ProductType
		}
		rows = append(rows, []any{id, page.Request.Unlimited, int32(position), asset.AdamID, asset.PricingParam, productType, asset.DeviceAssignable, asset.Revocable, asset.SupportedPlatforms, asset.AssignedCount, available, total, retired}) // #nosec G115 -- position is bounded by the validated int32 page size.
	}
	for i, asset := range page.Assets {
		add(i, asset.AssetDetails, asset.AvailableCount, asset.TotalCount, asset.RetiredCount)
	}
	for i, asset := range page.UnlimitedAssets {
		add(i, asset, nil, nil, nil)
	}
	if len(rows) > 0 {
		copied, copyErr := tx.CopyFrom(ctx, pgx.Identifier{"mdm_apps_books_catalogue_rows"}, []string{"snapshot_id", "unlimited", "row_position", "adam_id", "pricing_param", "product_type", "device_assignable", "revocable", "supported_platforms", "assigned_count", "available_count", "total_count", "retired_count"}, pgx.CopyFromRows(rows))
		if copyErr != nil {
			return uuid.Nil, copyErr
		}
		if copied != int64(len(rows)) {
			return uuid.Nil, ErrInvalid
		}
	}
	if head.exists {
		_, err = tx.Exec(ctx, `UPDATE mdm_apps_books_catalogue_asset_observations SET snapshot_id=$2,latest_attempt_outcome=$3,latest_attempt_at=$4 WHERE unit_id=$1`, unitID, id, CatalogueAttemptRecorded, page.RecordedAt)
	} else {
		_, err = tx.Exec(ctx, `INSERT INTO mdm_apps_books_catalogue_asset_observations(unit_id,snapshot_id,latest_attempt_outcome,latest_attempt_at) VALUES($1,$2,$3,$4)`, unitID, id, CatalogueAttemptRecorded, page.RecordedAt)
	}
	if err != nil {
		return uuid.Nil, err
	}
	if head.snapshot != nil {
		tag, deleteErr := tx.Exec(ctx, `DELETE FROM mdm_apps_books_catalogue_snapshots WHERE id=$1 AND unit_id=$2`, *head.snapshot, unitID)
		if deleteErr != nil {
			return uuid.Nil, deleteErr
		}
		if tag.RowsAffected() != 1 {
			return uuid.Nil, ErrConflict
		}
	}
	return id, nil
}

// RecordAssetsUnavailableTx records a failed asset refresh attempt. Any
// retained snapshot, its observation identity and its recorded_at are kept;
// only the latest attempt becomes unavailable. A unit with no snapshot stays
// missing.
func RecordAssetsUnavailableTx(ctx context.Context, tx pgx.Tx, unitID uuid.UUID, at time.Time) error {
	if ctx == nil || tx == nil || unitID == uuid.Nil || at.IsZero() {
		return ErrInvalid
	}
	if _, err := lockUnit(ctx, tx, unitID); errors.Is(err, pgx.ErrNoRows) {
		return ErrOwnership
	} else if err != nil {
		return err
	}
	head, err := lockAssetObservation(ctx, tx, unitID)
	if err != nil {
		return err
	}
	if head.exists && !at.After(head.latestAt) {
		return ErrConflict
	}
	if head.exists {
		_, err = tx.Exec(ctx, `UPDATE mdm_apps_books_catalogue_asset_observations SET latest_attempt_outcome=$2,latest_attempt_at=$3 WHERE unit_id=$1`, unitID, CatalogueAttemptUnavailable, at)
	} else {
		_, err = tx.Exec(ctx, `INSERT INTO mdm_apps_books_catalogue_asset_observations(unit_id,snapshot_id,latest_attempt_outcome,latest_attempt_at) VALUES($1,NULL,$2,$3)`, unitID, CatalogueAttemptUnavailable, at)
	}
	return err
}

type assetObservationHead struct {
	exists   bool
	snapshot *uuid.UUID
	latestAt time.Time
}

func lockAssetObservation(ctx context.Context, tx pgx.Tx, unitID uuid.UUID) (assetObservationHead, error) {
	var head assetObservationHead
	err := tx.QueryRow(ctx, `SELECT snapshot_id,latest_attempt_at FROM mdm_apps_books_catalogue_asset_observations WHERE unit_id=$1 FOR UPDATE`, unitID).Scan(&head.snapshot, &head.latestAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return assetObservationHead{}, nil
	}
	if err != nil {
		return assetObservationHead{}, err
	}
	head.exists = true
	return head, nil
}

// validObservedPage re-checks the typed page invariants that GetAssets already
// enforces, so a hand-built page cannot persist a shape the parser refuses.
func validObservedPage(page *AssetsPage) bool {
	if page == nil || page.RecordedAt.IsZero() || page.LibraryUID == "" || page.VersionID == "" {
		return false
	}
	if page.Request.PageIndex < 0 || page.CurrentPageIndex != page.Request.PageIndex || page.TotalPages < 0 || page.Size < 0 {
		return false
	}
	if page.TotalPages == 0 {
		if page.CurrentPageIndex != 0 || page.Size != 0 || page.NextPageIndex != nil {
			return false
		}
	} else if page.CurrentPageIndex >= page.TotalPages {
		return false
	}
	if page.NextPageIndex != nil && (*page.NextPageIndex <= page.CurrentPageIndex || *page.NextPageIndex >= page.TotalPages) {
		return false
	}
	selected := len(page.Assets)
	if page.Request.Unlimited {
		if len(page.Assets) != 0 {
			return false
		}
		selected = len(page.UnlimitedAssets)
	} else if len(page.UnlimitedAssets) != 0 {
		return false
	}
	if int64(selected) != int64(page.Size) {
		return false
	}
	seen := map[Asset]bool{}
	check := func(asset AssetDetails, counts ...*int32) bool {
		key := Asset{asset.AdamID, asset.PricingParam}
		if asset.AdamID == "" || asset.PricingParam == "" || seen[key] {
			return false
		}
		seen[key] = true
		for _, platform := range asset.SupportedPlatforms {
			if platform == "" {
				return false
			}
		}
		for _, count := range append(counts, asset.AssignedCount) {
			if count != nil && *count < 0 {
				return false
			}
		}
		return true
	}
	for _, asset := range page.Assets {
		if !check(asset.AssetDetails, asset.AvailableCount, asset.TotalCount, asset.RetiredCount) {
			return false
		}
	}
	for _, asset := range page.UnlimitedAssets {
		if !check(asset) {
			return false
		}
	}
	return true
}
