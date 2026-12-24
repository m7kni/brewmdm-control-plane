package appsbooks

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrCatalogueForbidden   = errors.New("apps catalogue read forbidden")
	ErrCatalogueUnavailable = errors.New("apps catalogue read unavailable")
)

// CatalogueRead keeps authored app intent separate from recorded Apple licence
// observations. It makes no Apple call and grants no installation authority.
// A catalogue can contain apps even when no Apps and Books library exists.
type CatalogueRead struct {
	Status    string             `json:"status"`
	AsOf      time.Time          `json:"asOf"`
	Libraries []CatalogueLibrary `json:"libraries"`
	IOSApps   []CatalogueIOSApp  `json:"iosApps"`
}

// CatalogueIOSApp is the non-secret summary of an app declaration assigned to
// an active iPhone or iPad enrolment. AppStoreID is nil for manifest and bundle
// ID installs; these cannot be joined to a licence observation by Adam ID.
// BundleID is the bundle ID the declaration itself names, set only for a
// declaration that identifies its app by bundle ID alone.
type CatalogueIOSApp struct {
	ID          string  `json:"id"`
	Identifier  string  `json:"identifier"`
	DisplayName *string `json:"displayName"`
	Source      string  `json:"source"`
	AppStoreID  *string `json:"appStoreId"`
	BundleID    *string `json:"bundleId"`
}

// CatalogueLibrary keeps asset and metadata observations separate.
type CatalogueLibrary struct {
	UnitID      string                       `json:"unitId"`
	DisplayName *string                      `json:"displayName,omitempty"`
	Asset       CatalogueAssetObservation    `json:"asset"`
	Metadata    CatalogueMetadataObservation `json:"metadata"`
}

type CatalogueAttempt struct {
	Outcome string    `json:"outcome"`
	At      time.Time `json:"at"`
}

type CatalogueAssetObservation struct {
	Coverage      string                  `json:"coverage"`
	LatestAttempt *CatalogueAttempt       `json:"latestAttempt"`
	Snapshot      *CatalogueAssetSnapshot `json:"snapshot"`
}

// CatalogueMetadataObservation is always missing in this component: metadata
// needs signed developer-token custody, which is fenced. Nothing is inferred.
type CatalogueMetadataObservation struct {
	Coverage      string            `json:"coverage"`
	LatestAttempt *CatalogueAttempt `json:"latestAttempt"`
	Snapshot      *struct{}         `json:"snapshot"`
}

type CatalogueAssetSnapshot struct {
	ObservationID string               `json:"observationId"`
	RecordedAt    time.Time            `json:"recordedAt"`
	Source        CatalogueAssetSource `json:"source"`
	Rows          []CatalogueAssetRow  `json:"rows"`
}

// CatalogueAssetSource is the exact page provenance of the retained rows.
type CatalogueAssetSource struct {
	LibraryUID    string `json:"libraryUid"`
	Selection     string `json:"selection"`
	PageIndex     int32  `json:"pageIndex"`
	NextPageIndex *int32 `json:"nextPageIndex"`
	TotalPages    int32  `json:"totalPages"`
	Size          int32  `json:"size"`
	VersionID     string `json:"versionId"`
}

type CatalogueAssetRow struct {
	AdamID             string            `json:"adamId"`
	PricingParam       string            `json:"pricingParam"`
	BundleIdentifier   *string           `json:"bundleIdentifier"`
	ProductType        *string           `json:"productType"`
	DeviceAssignable   *bool             `json:"deviceAssignable"`
	Revocable          *bool             `json:"revocable"`
	SupportedPlatforms []string          `json:"supportedPlatforms"`
	IOSQualified       bool              `json:"iosQualified"`
	AssignedCount      *int32            `json:"assignedCount"`
	Licences           CatalogueLicences `json:"licences"`
}

// CatalogueLicences keeps finite and unlimited observations distinct. Finite
// counts are null when unreported, never zero; unlimited carries no counts.
type CatalogueLicences struct {
	Unlimited      bool
	AvailableCount *int32
	TotalCount     *int32
	RetiredCount   *int32
}

func (l CatalogueLicences) MarshalJSON() ([]byte, error) {
	if l.Unlimited {
		if l.AvailableCount != nil || l.TotalCount != nil || l.RetiredCount != nil {
			return nil, ErrCatalogueUnavailable
		}
		return json.Marshal(struct {
			Kind string `json:"kind"`
		}{"unlimited"})
	}
	return json.Marshal(struct {
		Kind           string `json:"kind"`
		AvailableCount *int32 `json:"availableCount"`
		TotalCount     *int32 `json:"totalCount"`
		RetiredCount   *int32 `json:"retiredCount"`
	}{"finite", l.AvailableCount, l.TotalCount, l.RetiredCount})
}

type CatalogueService struct {
	pool         *pgxpool.Pool
	maxLibraries int
	assign       adminapi.LibraryAssignmentLimits
}

// NewCatalogueService bounds the library and configured app lists using the
// existing owner page and counted-assets limits respectively.
func NewCatalogueService(pool *pgxpool.Pool, limits adminapi.Limits) (*CatalogueService, error) {
	if pool == nil || limits.PageItems == 0 || limits.PageItems >= math.MaxInt32 || limits.ResponseBytes == 0 {
		return nil, ErrInvalid
	}
	assign, err := adminapi.LibraryAssignmentLimitsV1()
	if err != nil {
		return nil, ErrInvalid
	}
	return &CatalogueService{pool: pool, maxLibraries: int(limits.PageItems), assign: assign}, nil
}

// Read projects authored iOS app summaries and each registered library's
// observation in one read-only snapshot after reauthorizing FleetRead.
func (s *CatalogueService) Read(ctx context.Context, session auth.Session) (CatalogueRead, error) {
	if s == nil || ctx == nil {
		return CatalogueRead{}, ErrCatalogueForbidden
	}
	var out CatalogueRead
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&out.AsOf) != nil {
			return ErrCatalogueUnavailable
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, out.AsOf, authz.FleetRead); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrCatalogueForbidden
			}
			return ErrCatalogueUnavailable
		}
		libraries, err := s.readLibraries(ctx, tx)
		if err != nil {
			return err
		}
		out.Libraries = libraries
		out.IOSApps, err = s.readIOSApps(ctx, tx)
		return err
	})
	if errors.Is(err, ErrCatalogueForbidden) {
		return CatalogueRead{}, err
	}
	if err != nil {
		return CatalogueRead{}, ErrCatalogueUnavailable
	}
	out.AsOf = out.AsOf.UTC()
	out.Status = "registered"
	if len(out.Libraries) == 0 {
		out.Status = "no-library"
	}
	return out, nil
}

func (s *CatalogueService) readIOSApps(ctx context.Context, tx pgx.Tx) ([]CatalogueIOSApp, error) {
	// Use an actual iOS assignment to distinguish an iPhone or iPad app from
	// Mac or Vision apps with the same declaration type. Never return the
	// manifest URL, app settings, or credentials in this FleetRead projection.
	rows, err := tx.Query(ctx, `WITH configured AS (
 SELECT d.id, d.identifier, d.display_name,
   CASE WHEN jsonb_typeof(r.payload->'AppStoreID')='string' THEN NULLIF(btrim(r.payload->>'AppStoreID'), '') END AS store_id,
   CASE WHEN jsonb_typeof(r.payload->'BundleID')='string' THEN NULLIF(btrim(r.payload->>'BundleID'), '') END AS bundle_id,
   CASE WHEN jsonb_typeof(r.payload->'ManifestURL')='string' THEN NULLIF(btrim(r.payload->>'ManifestURL'), '') END AS manifest_url
 FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id AND r.declaration_id=d.id
 WHERE d.declaration_class='configuration' AND d.declaration_type='com.apple.configuration.app.managed'
 AND EXISTS (SELECT 1 FROM mdm_declaration_assignments a
   JOIN mdm_enrolments e ON e.id=a.enrolment_id JOIN mdm_devices target ON target.device_channel_id=e.device_channel_id
   WHERE a.declaration_id=d.id AND target.platform='ios' AND e.enabled AND NOT e.checked_out)
 )
 SELECT id::text, identifier, display_name, CASE WHEN manifest_url IS NULL THEN 'app-store' ELSE 'custom' END, store_id, bundle_id
 FROM configured WHERE num_nonnulls(store_id, bundle_id, manifest_url)=1 ORDER BY identifier LIMIT $1`, s.assign.CountedAssets+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	apps := []CatalogueIOSApp{}
	for rows.Next() {
		var app CatalogueIOSApp
		if err := rows.Scan(&app.ID, &app.Identifier, &app.DisplayName, &app.Source, &app.AppStoreID, &app.BundleID); err != nil {
			return nil, err
		}
		apps = append(apps, app)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(apps) > s.assign.CountedAssets {
		return nil, ErrCatalogueUnavailable
	}
	return apps, nil
}

func (s *CatalogueService) readLibraries(ctx context.Context, tx pgx.Tx) ([]CatalogueLibrary, error) {
	rows, err := tx.Query(ctx, `SELECT u.id::text,u.library_uid,
 CASE WHEN jsonb_typeof(u.mdm_info->'displayName')='string' THEN NULLIF(btrim(u.mdm_info->>'displayName'),'') END,
 o.latest_attempt_outcome,o.latest_attempt_at,
 s.id::text,s.recorded_at,s.coverage,s.unlimited,s.page_index,s.next_page_index,s.total_pages,s.page_size,s.version_id
 FROM mdm_apps_books_units u
 LEFT JOIN mdm_apps_books_catalogue_asset_observations o ON o.unit_id=u.id
 LEFT JOIN mdm_apps_books_catalogue_snapshots s ON s.id=o.snapshot_id AND s.unit_id=o.unit_id
 ORDER BY u.id LIMIT $1`, s.maxLibraries+1)
	if err != nil {
		return nil, err
	}
	libraries := []CatalogueLibrary{}
	snapshots := map[string]*CatalogueAssetSnapshot{}
	for rows.Next() {
		var library CatalogueLibrary
		var libraryUID string
		var outcome, snapshotID, coverage, version *string
		var attemptAt, recordedAt *time.Time
		var unlimited *bool
		var pageIndex, totalPages, size *int32
		var next *int32
		if err = rows.Scan(&library.UnitID, &libraryUID, &library.DisplayName, &outcome, &attemptAt, &snapshotID, &recordedAt, &coverage, &unlimited, &pageIndex, &next, &totalPages, &size, &version); err != nil {
			rows.Close()
			return nil, err
		}
		library.Asset.Coverage = CatalogueCoverageMissing
		library.Metadata.Coverage = CatalogueCoverageMissing
		if (outcome == nil) != (attemptAt == nil) {
			rows.Close()
			return nil, ErrCatalogueUnavailable
		}
		if outcome != nil {
			library.Asset.LatestAttempt = &CatalogueAttempt{Outcome: *outcome, At: attemptAt.UTC()}
		}
		if snapshotID != nil {
			if recordedAt == nil || coverage == nil || unlimited == nil || pageIndex == nil || totalPages == nil || size == nil || version == nil || outcome == nil {
				rows.Close()
				return nil, ErrCatalogueUnavailable
			}
			selection := "finite"
			if *unlimited {
				selection = "unlimited"
			}
			snapshot := &CatalogueAssetSnapshot{ObservationID: *snapshotID, RecordedAt: recordedAt.UTC(), Rows: []CatalogueAssetRow{},
				Source: CatalogueAssetSource{LibraryUID: libraryUID, Selection: selection, PageIndex: *pageIndex, NextPageIndex: next, TotalPages: *totalPages, Size: *size, VersionID: *version}}
			library.Asset.Coverage = *coverage
			library.Asset.Snapshot = snapshot
			snapshots[*snapshotID] = snapshot
		}
		libraries = append(libraries, library)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(libraries) > s.maxLibraries {
		return nil, ErrCatalogueUnavailable
	}
	if len(snapshots) == 0 {
		return libraries, nil
	}
	ids := make([]string, 0, len(snapshots))
	for id := range snapshots {
		ids = append(ids, id)
	}
	assetRows, err := tx.Query(ctx, `SELECT r.snapshot_id::text,r.unlimited,r.adam_id,r.pricing_param,b.bundle_identifier,r.product_type,r.device_assignable,r.revocable,r.supported_platforms,r.assigned_count,r.available_count,r.total_count,r.retired_count
 FROM mdm_apps_books_catalogue_rows r
 LEFT JOIN mdm_apps_books_asset_bundles b ON b.adam_id=r.adam_id
 WHERE r.snapshot_id = ANY($1::uuid[]) ORDER BY r.snapshot_id,r.row_position`, ids)
	if err != nil {
		return nil, err
	}
	defer assetRows.Close()
	for assetRows.Next() {
		var snapshotID string
		var row CatalogueAssetRow
		if err = assetRows.Scan(&snapshotID, &row.Licences.Unlimited, &row.AdamID, &row.PricingParam, &row.BundleIdentifier, &row.ProductType, &row.DeviceAssignable, &row.Revocable, &row.SupportedPlatforms, &row.AssignedCount, &row.Licences.AvailableCount, &row.Licences.TotalCount, &row.Licences.RetiredCount); err != nil {
			return nil, err
		}
		snapshot := snapshots[snapshotID]
		if snapshot == nil || row.Licences.Unlimited != (snapshot.Source.Selection == "unlimited") {
			return nil, ErrCatalogueUnavailable
		}
		productType := ""
		if row.ProductType != nil {
			productType = *row.ProductType
		}
		row.IOSQualified = AssetDetails{ProductType: productType, SupportedPlatforms: row.SupportedPlatforms}.IOSQualified()
		snapshot.Rows = append(snapshot.Rows, row)
	}
	if err = assetRows.Err(); err != nil {
		return nil, err
	}
	for _, snapshot := range snapshots {
		if int64(len(snapshot.Rows)) != int64(snapshot.Source.Size) {
			return nil, ErrCatalogueUnavailable
		}
	}
	return libraries, nil
}
