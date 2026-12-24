package catalogue

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/cataloguedb"
	"github.com/m7kni/brewmdm-control-plane/internal/store/inventorydb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

const (
	AvailabilitySourceBaseline = "control-plane-baseline"
	AvailabilitySourceEndpoint = "endpoint-confirmation"

	AvailabilityBottle      = "bottle"
	AvailabilityNoBottle    = "no-bottle"
	AvailabilityHardRefused = "hard-refused"
	AvailabilityUnknown     = "unknown"
)

var (
	ErrAvailabilityInvalid = errors.New("catalogue availability input is invalid")
	ErrAvailabilityMissing = errors.New("catalogue availability is not confirmed")
)

// BaselineAvailability is one control-plane baseline cell. The baseline is
// attributed by the containing snapshot and is never used as endpoint
// installation evidence.
type BaselineAvailability struct {
	PackageKind     string
	PackageIdentity string
	Platform        string
	Architecture    string
	Status          string
	BottleTag       *string
}

// BaselineSnapshotInput is the complete, immutable result of one baseline
// refresh. A partial snapshot can be retained for diagnosis but cannot become
// the active authoring baseline.
type BaselineSnapshotInput struct {
	ID              uuid.UUID
	GeneratorFormat string
	GeneratedAt     time.Time
	SourceAsOf      time.Time
	PayloadDigest   []byte
	FreshnessState  string
	Rows            []BaselineAvailability
	Activate        bool
}

type BaselineSnapshot struct {
	ID              string    `json:"id"`
	GeneratorFormat string    `json:"generatorFormat"`
	GeneratedAt     time.Time `json:"generatedAt"`
	SourceAsOf      time.Time `json:"sourceAsOf"`
	PayloadDigest   string    `json:"payloadDigest"`
	FreshnessState  string    `json:"freshnessState"`
	Complete        bool      `json:"complete"`
	ActivatedAt     time.Time `json:"activatedAt"`
	// Embedded is true when the snapshot was published from the registry built into the binary,
	// which is never checked upstream. AgeSeconds is the age of SourceAsOf at read time.
	Embedded   bool  `json:"embedded"`
	AgeSeconds int64 `json:"ageSeconds"`
}

type AvailabilityValue struct {
	Source          string    `json:"source"`
	SnapshotID      *string   `json:"snapshotId,omitempty"`
	ObservationID   *string   `json:"observationId,omitempty"`
	PackageKind     string    `json:"packageKind"`
	PackageIdentity string    `json:"packageIdentity"`
	Platform        string    `json:"platform"`
	Architecture    string    `json:"architecture"`
	Status          string    `json:"status"`
	BottleTag       *string   `json:"bottleTag"`
	CollectedAt     time.Time `json:"collectedAt,omitzero"`
	AcceptedAt      time.Time `json:"acceptedAt,omitzero"`
	GeneratedAt     time.Time `json:"generatedAt,omitzero"`
	SourceAsOf      time.Time `json:"sourceAsOf,omitzero"`
	FreshnessState  string    `json:"freshnessState,omitempty"`
}

type Disagreement struct {
	ID                    string            `json:"id"`
	DeviceID              string            `json:"deviceId"`
	PackageKind           string            `json:"packageKind"`
	PackageIdentity       string            `json:"packageIdentity"`
	Platform              string            `json:"platform"`
	Architecture          string            `json:"architecture"`
	EndpointObservationID string            `json:"endpointObservationId"`
	BaselineSnapshotID    string            `json:"baselineSnapshotId"`
	Endpoint              AvailabilityValue `json:"endpoint"`
	Baseline              AvailabilityValue `json:"baseline"`
	DetectedAt            time.Time         `json:"detectedAt"`
}

type ComplianceResult struct {
	Endpoint          *AvailabilityValue `json:"endpointAvailability"`
	Baseline          *AvailabilityValue `json:"baselineAvailability"`
	EffectiveSource   string             `json:"effectiveSource"`
	Disposition       string             `json:"disposition"`
	Reason            string             `json:"reason"`
	Disagreement      bool               `json:"disagreement"`
	DisagreementID    *string            `json:"disagreementId,omitempty"`
	InstalledEvidence *string            `json:"installedObservationId,omitempty"`
}

type AvailabilityService struct {
	pool  *pgxpool.Pool
	clock func() time.Time
}

func NewAvailabilityService(pool *pgxpool.Pool) (*AvailabilityService, error) {
	if pool == nil {
		return nil, ErrUnavailable
	}
	return &AvailabilityService{pool: pool, clock: time.Now}, nil
}

// PublishBaseline writes all rows and activates the snapshot in one
// transaction. Only a complete snapshot may become the authoring source.
func (service *AvailabilityService) PublishBaseline(ctx context.Context, input BaselineSnapshotInput) (BaselineSnapshot, error) {
	if service == nil || service.pool == nil || ctx == nil || !validBaselineSnapshotInput(input) {
		return BaselineSnapshot{}, ErrAvailabilityInvalid
	}
	if input.ID == uuid.Nil {
		input.ID = uuid.New()
	}
	if !input.Activate && input.FreshnessState != "partial" {
		return BaselineSnapshot{}, ErrAvailabilityInvalid
	}
	if input.Activate && input.FreshnessState == "partial" {
		return BaselineSnapshot{}, ErrAvailabilityInvalid
	}
	complete := input.FreshnessState != "partial"
	baselineRows := make([]endpointAvailabilityRow, 0, len(input.Rows))
	for _, row := range input.Rows {
		baselineRows = append(baselineRows, endpointAvailabilityRow(row))
	}
	encodedBaselineRows, err := json.Marshal(baselineRows)
	if err != nil {
		return BaselineSnapshot{}, ErrAvailabilityInvalid
	}
	var result BaselineSnapshot
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := store.LockCatalogueAvailabilityReconciliation(ctx, tx); err != nil {
			return ErrUnavailable
		}
		queries := cataloguedb.New(tx)
		activatedAt := pgtype.Timestamptz{}
		if input.Activate {
			now, err := store.DatabaseNow(ctx, tx)
			if err != nil {
				return err
			}
			activatedAt = availabilityPGTime(now)
		}
		if err := queries.InsertCatalogueAvailabilityBaselineSnapshot(ctx, cataloguedb.InsertCatalogueAvailabilityBaselineSnapshotParams{
			ID: availabilityPGUUID(input.ID), GeneratorFormat: input.GeneratorFormat, GeneratedAt: availabilityPGTime(input.GeneratedAt),
			SourceAsOf: availabilityPGTime(input.SourceAsOf), PayloadDigest: append([]byte(nil), input.PayloadDigest...),
			FreshnessState: input.FreshnessState, Complete: complete, ActivatedAt: activatedAt,
		}); err != nil {
			return err
		}
		if len(baselineRows) > 0 {
			if err := queries.InsertCatalogueAvailabilityBaselineRows(ctx, cataloguedb.InsertCatalogueAvailabilityBaselineRowsParams{
				SnapshotID: availabilityPGUUID(input.ID), Rows: encodedBaselineRows,
			}); err != nil {
				return err
			}
		}
		if input.Activate {
			if err := queries.ActivateCatalogueAvailabilityBaseline(ctx, cataloguedb.ActivateCatalogueAvailabilityBaselineParams{SnapshotID: availabilityPGUUID(input.ID), ActivatedAt: activatedAt}); err != nil {
				return err
			}
			if err := queries.ReconcileCatalogueAvailabilityBaseline(ctx, cataloguedb.ReconcileCatalogueAvailabilityBaselineParams{
				SnapshotID: availabilityPGUUID(input.ID), DetectedAt: activatedAt, UnspecifiedTag: embeddedCellTag,
			}); err != nil {
				return err
			}
		}
		result = baselineSnapshot(input, complete, activatedAt.Time)
		return nil
	})
	if err != nil {
		return BaselineSnapshot{}, classifyAvailabilityError(err)
	}
	return result, nil
}

// RecordEndpointAvailability is called from the inventory acceptance
// transaction. It stores every accepted observation, including out-of-order
// observations, while only the new current head can affect the disagreement
// projection.
func RecordEndpointAvailability(ctx context.Context, tx pgx.Tx, deviceID, observationID uuid.UUID, metadata []protocol.HomebrewInventoryCatalogueMetadataEntryV2, collectedAt, acceptedAt time.Time, becameCurrent bool) error {
	if tx == nil || ctx == nil || deviceID == uuid.Nil || observationID == uuid.Nil || collectedAt.IsZero() || acceptedAt.IsZero() || acceptedAt.Before(collectedAt) {
		return ErrAvailabilityInvalid
	}
	rows, err := endpointRows(metadata)
	if err != nil {
		return err
	}
	if becameCurrent {
		// This also serialises the later package projection with erasure.
		if err := store.LockCatalogueAvailabilityReconciliation(ctx, tx); err != nil {
			return ErrUnavailable
		}
	}
	queries := inventorydb.New(tx)
	encoded, err := json.Marshal(rows)
	if err != nil {
		return ErrAvailabilityInvalid
	}
	if len(rows) > 0 {
		if err := queries.InsertInventoryEndpointAvailabilityRows(ctx, inventorydb.InsertInventoryEndpointAvailabilityRowsParams{
			DeviceID: availabilityPGUUID(deviceID), ObservationID: availabilityPGUUID(observationID), CollectedAt: availabilityPGTime(collectedAt), AcceptedAt: availabilityPGTime(acceptedAt), Rows: encoded,
		}); err != nil {
			return ErrUnavailable
		}
	}
	if !becameCurrent {
		return nil
	}
	availabilityQueries := cataloguedb.New(tx)
	// One read serves every cell of the upload; a cell with no current baseline
	// row is absent from the map.
	baselines := make(map[string]cataloguedb.CatalogueAvailabilityBaselineRow, len(rows))
	if len(rows) > 0 {
		found, err := availabilityQueries.ListCurrentCatalogueAvailabilityBaselineRows(ctx, encoded)
		if err != nil {
			return ErrUnavailable
		}
		// An expired or invalid embedded snapshot is no baseline: every cell reads as absent, so
		// existing disagreements clear and none is written. The snapshot is read by id, not through
		// the active-baseline state, so the upload still reads that state once.
		if len(found) > 0 {
			snapshot, err := availabilityQueries.GetCatalogueAvailabilityBaselineSnapshot(ctx, found[0].SnapshotID)
			if err != nil {
				return ErrUnavailable
			}
			if embeddedUnusable(snapshot, acceptedAt) {
				found = nil
			}
		}
		for _, baseline := range found {
			baselines[availabilityCellKey(baseline.PackageKind, baseline.PackageIdentity, baseline.Platform, baseline.Architecture)] = baseline
		}
	}
	return reconcileEndpoint(ctx, availabilityQueries, availabilityPGUUID(deviceID), availabilityPGUUID(observationID), availabilityPGTime(acceptedAt), rows, baselines)
}

func (service *AvailabilityService) Authoring(ctx context.Context, packageKind, packageIdentity, platform, architecture string) (AvailabilityValue, error) {
	if service == nil || service.pool == nil || ctx == nil || !validCell(packageKind, packageIdentity, platform, architecture) {
		return AvailabilityValue{}, ErrAvailabilityInvalid
	}
	var result AvailabilityValue
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		queries := cataloguedb.New(tx)
		snapshot, err := queries.GetCurrentCatalogueAvailabilityBaseline(ctx)
		if errors.Is(err, pgx.ErrNoRows) {
			result = unknownAvailability(packageKind, packageIdentity, platform, architecture, AvailabilitySourceBaseline)
			return nil
		}
		if err != nil {
			return err
		}
		row, err := queries.GetCurrentCatalogueAvailabilityBaselineRow(ctx, cataloguedb.GetCurrentCatalogueAvailabilityBaselineRowParams{PackageKind: packageKind, PackageIdentity: packageIdentity, Platform: platform, Architecture: architecture})
		if errors.Is(err, pgx.ErrNoRows) {
			result = unknownAvailability(packageKind, packageIdentity, platform, architecture, AvailabilitySourceBaseline)
			return nil
		}
		if err != nil {
			return err
		}
		result = service.baselineAnswer(snapshot, row)
		return nil
	})
	if err != nil {
		return AvailabilityValue{}, classifyAvailabilityError(err)
	}
	return result, nil
}

// PackageAvailability is the baseline's answer for one package in every cell. A cell the baseline
// does not know reads unknown.
func (service *AvailabilityService) PackageAvailability(ctx context.Context, session auth.Session, packageKind, packageIdentity string) ([]AvailabilityValue, error) {
	if service == nil || service.pool == nil || ctx == nil || !validPackage(packageKind, packageIdentity) {
		return nil, ErrAvailabilityInvalid
	}
	values := make([]AvailabilityValue, 0, len(embeddedCells))
	cells := make([]endpointAvailabilityRow, 0, len(embeddedCells))
	for _, cell := range embeddedCells {
		values = append(values, unknownAvailability(packageKind, packageIdentity, cell.platform, cell.architecture, AvailabilitySourceBaseline))
		cells = append(cells, endpointAvailabilityRow{PackageKind: packageKind, PackageIdentity: packageIdentity, Platform: cell.platform, Architecture: cell.architecture})
	}
	encoded, err := json.Marshal(cells)
	if err != nil {
		return nil, ErrAvailabilityInvalid
	}
	err = service.authorizedRead(ctx, session, func(ctx context.Context, queries *cataloguedb.Queries) error {
		rows, err := queries.ListCurrentCatalogueAvailabilityBaselineRows(ctx, encoded)
		if err != nil || len(rows) == 0 {
			return err
		}
		// Read by the id of the rows, so that a list activated in between cannot lend them its date.
		snapshot, err := queries.GetCatalogueAvailabilityBaselineSnapshot(ctx, rows[0].SnapshotID)
		if err != nil {
			return err
		}
		for _, row := range rows {
			for index := range values {
				if values[index].Platform == row.Platform && values[index].Architecture == row.Architecture {
					values[index] = service.baselineAnswer(snapshot, row)
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, classifyAvailabilityError(err)
	}
	return values, nil
}

// EndpointCompliance intentionally has no baseline fallback. A missing
// endpoint confirmation is unknown even when the authoring baseline has a
// strong value.
func (service *AvailabilityService) EndpointCompliance(ctx context.Context, deviceID uuid.UUID, packageKind, packageIdentity string) (ComplianceResult, error) {
	if service == nil || service.pool == nil || ctx == nil || deviceID == uuid.Nil || !validPackage(packageKind, packageIdentity) {
		return ComplianceResult{}, ErrAvailabilityInvalid
	}
	var result ComplianceResult
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		catalogueQueries := cataloguedb.New(tx)
		inventoryQueries := inventorydb.New(tx)
		endpointRow, err := currentEndpointRow(ctx, catalogueQueries, deviceID, packageKind, packageIdentity)
		if errors.Is(err, pgx.ErrNoRows) {
			result = ComplianceResult{EffectiveSource: AvailabilitySourceEndpoint, Disposition: "unknown", Reason: "availability-unconfirmed"}
			return nil
		}
		if err != nil {
			return err
		}
		endpointValue := endpointValue(endpointRow)
		result.Endpoint = &endpointValue
		baselineRow, baselineErr := catalogueQueries.GetCurrentCatalogueAvailabilityBaselineRow(ctx, cataloguedb.GetCurrentCatalogueAvailabilityBaselineRowParams{PackageKind: packageKind, PackageIdentity: packageIdentity, Platform: endpointRow.Platform, Architecture: endpointRow.Architecture})
		baselineUnusable := false
		if baselineErr == nil {
			if snapshot, err := catalogueQueries.GetCurrentCatalogueAvailabilityBaseline(ctx); err == nil {
				value := service.baselineAnswer(snapshot, baselineRow)
				result.Baseline = &value
				baselineUnusable = embeddedUnusable(snapshot, service.now())
			}
		} else if !errors.Is(baselineErr, pgx.ErrNoRows) {
			return baselineErr
		}
		result.EffectiveSource = AvailabilitySourceEndpoint
		// A disagreement recorded against an embedded snapshot that has since expired is stale
		// evidence: report none beside the unknown baseline.
		if !baselineUnusable {
			if current, err := catalogueQueries.GetCurrentCatalogueAvailabilityDisagreement(ctx, disagreementParams(deviceID, endpointRow)); err == nil {
				id := availabilityUUIDText(current.EventID)
				result.Disagreement = true
				result.DisagreementID = &id
			} else if !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		tap, token, ok := splitCatalogueIdentity(packageIdentity)
		if !ok {
			return ErrAvailabilityInvalid
		}
		installed, installedErr := inventoryQueries.GetCurrentInventoryPackage(ctx, inventorydb.GetCurrentInventoryPackageParams{DeviceID: availabilityPGUUID(deviceID), Kind: packageKind, TapKey: tap, Token: token})
		if installedErr == nil {
			id := availabilityUUIDText(installed.ObservationID)
			result.InstalledEvidence = &id
			result.Disposition = "installed"
			result.Reason = "accepted-inventory"
			return nil
		}
		if !errors.Is(installedErr, pgx.ErrNoRows) {
			return installedErr
		}
		switch endpointRow.Status {
		case AvailabilityBottle:
			result.Disposition = "non-compliant"
			result.Reason = "package-not-installed"
		case AvailabilityNoBottle:
			result.Disposition = "not-evaluated"
			result.Reason = "no-prebuilt-binary"
		case AvailabilityHardRefused:
			result.Disposition = "not-applicable"
			result.Reason = "package-manager-refused"
		default:
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return ComplianceResult{}, classifyAvailabilityError(err)
	}
	return result, nil
}

func (service *AvailabilityService) CurrentBaseline(ctx context.Context, session auth.Session) (BaselineSnapshot, error) {
	if service == nil || service.pool == nil || ctx == nil {
		return BaselineSnapshot{}, ErrUnavailable
	}
	var result BaselineSnapshot
	err := service.authorizedRead(ctx, session, func(ctx context.Context, queries *cataloguedb.Queries) error {
		row, err := queries.GetCurrentCatalogueAvailabilityBaseline(ctx)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrAvailabilityMissing
		}
		if err != nil {
			return err
		}
		result = baselineSnapshotFromRow(row)
		return nil
	})
	if err != nil {
		return result, classifyAvailabilityError(err)
	}
	now := service.now()
	result.Embedded = result.GeneratorFormat == EmbeddedBaselineGeneratorFormat
	result.AgeSeconds = int64(max(now.Sub(result.SourceAsOf), 0) / time.Second)
	if result.Embedded {
		if state, age, ok := embeddedFreshnessAt(result.SourceAsOf, now); ok {
			result.FreshnessState, result.AgeSeconds = state, age
		}
	}
	return result, nil
}

func (service *AvailabilityService) ListDisagreements(ctx context.Context, session auth.Session, limit int32) ([]Disagreement, error) {
	if service == nil || service.pool == nil || ctx == nil || limit <= 0 || limit > 500 {
		return nil, ErrAvailabilityInvalid
	}
	result := []Disagreement{}
	err := service.authorizedRead(ctx, session, func(ctx context.Context, queries *cataloguedb.Queries) error {
		if snapshot, err := queries.GetCurrentCatalogueAvailabilityBaseline(ctx); err == nil && embeddedUnusable(snapshot, service.now()) {
			return nil
		} else if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		rows, err := queries.ListCurrentCatalogueAvailabilityDisagreements(ctx, limit)
		if err != nil {
			return err
		}
		for _, row := range rows {
			result = append(result, disagreementFromRow(row))
		}
		return nil
	})
	if err != nil {
		return nil, classifyAvailabilityError(err)
	}
	return result, nil
}

func (service *AvailabilityService) authorizedRead(ctx context.Context, session auth.Session, operation func(context.Context, *cataloguedb.Queries) error) error {

	return store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err := requireCatalogueRead(ctx, tx, session, now); err != nil {
			return ErrForbidden
		}
		return operation(ctx, cataloguedb.New(tx))
	})
}

type endpointAvailabilityRow struct {
	PackageKind     string  `json:"package_kind"`
	PackageIdentity string  `json:"package_identity"`
	Platform        string  `json:"platform"`
	Architecture    string  `json:"architecture"`
	Status          string  `json:"status"`
	BottleTag       *string `json:"bottle_tag"`
}

func endpointRows(metadata []protocol.HomebrewInventoryCatalogueMetadataEntryV2) ([]endpointAvailabilityRow, error) {
	rows := make([]endpointAvailabilityRow, 0, len(metadata))
	platform, architecture := "", ""
	seen := make(map[string]struct{}, len(metadata))
	for _, entry := range metadata {
		kind := string(entry.Kind)
		value := endpointAvailabilityRow{PackageKind: kind, PackageIdentity: entry.Identity, Platform: entry.Availability.Platform, Architecture: entry.Availability.Architecture, Status: entry.Availability.Status, BottleTag: entry.Availability.BottleTag}
		if !validAvailabilityRow(value, false) {
			return nil, ErrAvailabilityInvalid
		}
		if platform == "" {
			platform, architecture = value.Platform, value.Architecture
		} else if platform != value.Platform || architecture != value.Architecture {
			return nil, ErrAvailabilityInvalid
		}
		key := value.PackageKind + "\x00" + value.PackageIdentity
		if _, ok := seen[key]; ok {
			return nil, ErrAvailabilityInvalid
		}
		seen[key] = struct{}{}
		rows = append(rows, value)
	}
	return rows, nil
}

func validBaselineSnapshotInput(input BaselineSnapshotInput) bool {
	if input.GeneratorFormat == "" || input.GeneratedAt.IsZero() || input.SourceAsOf.IsZero() || len(input.PayloadDigest) != sha256.Size {
		return false
	}
	if input.FreshnessState != "fresh" && input.FreshnessState != "stale" && input.FreshnessState != "partial" {
		return false
	}
	seen := make(map[string]struct{}, len(input.Rows))
	for _, row := range input.Rows {
		if !validAvailabilityRow(endpointAvailabilityRow(row), true) {
			return false
		}
		key := row.PackageKind + "\x00" + row.PackageIdentity + "\x00" + row.Platform + "\x00" + row.Architecture
		if _, ok := seen[key]; ok {
			return false
		}
		seen[key] = struct{}{}
	}
	return true
}

func validAvailabilityRow(row endpointAvailabilityRow, baseline bool) bool {
	if !validPackage(row.PackageKind, row.PackageIdentity) || (row.Platform != "macos" && row.Platform != "linux") || (row.Architecture != "arm64" && row.Architecture != "x86_64") {
		return false
	}
	if row.Status != AvailabilityBottle && row.Status != AvailabilityNoBottle && row.Status != AvailabilityHardRefused && (!baseline || row.Status != AvailabilityUnknown) {
		return false
	}
	if (row.Status == AvailabilityBottle) != (row.BottleTag != nil) {
		return false
	}
	if row.Status == AvailabilityHardRefused && (row.PackageKind != "cask" || row.Platform != "linux") {
		return false
	}
	return row.BottleTag == nil || *row.BottleTag != ""
}

func validCell(kind, identity, platform, architecture string) bool {
	return validPackage(kind, identity) && (platform == "macos" || platform == "linux") && (architecture == "arm64" || architecture == "x86_64")
}

func validPackage(kind, identity string) bool {
	if kind != "formula" && kind != "cask" {
		return false
	}
	_, _, ok := splitCatalogueIdentity(identity)
	return ok
}

func splitCatalogueIdentity(identity string) (string, string, bool) {
	parts := strings.Split(identity, "/")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return "", "", false
	}
	return parts[0] + "/" + parts[1], parts[2], true
}

type availabilitySupersession struct {
	disagreementEventID    pgtype.UUID
	inventoryObservationID pgtype.UUID
}

func supersededByDisagreementEvent(id pgtype.UUID) availabilitySupersession {
	return availabilitySupersession{disagreementEventID: id}
}

func supersededByInventoryObservation(id pgtype.UUID) availabilitySupersession {
	return availabilitySupersession{inventoryObservationID: id}
}

// The reconciliation lock protects this snapshot until the upload commits.
// Each endpoint cell occurs once. A new dispute replaces its prior event,
// leaving only agreed, unconfirmed or omitted cells to clear.
func reconcileEndpoint(ctx context.Context, queries *cataloguedb.Queries, deviceID, observationID pgtype.UUID, detectedAt pgtype.Timestamptz, rows []endpointAvailabilityRow, baselines map[string]cataloguedb.CatalogueAvailabilityBaselineRow) error {
	currentRows, err := queries.ListCurrentCatalogueAvailabilityDisagreementsForDevice(ctx, deviceID)
	if err != nil {
		return err
	}
	previous := make(map[string]pgtype.UUID, len(currentRows))
	for _, current := range currentRows {
		previous[availabilityCellKey(current.PackageKind, current.PackageIdentity, current.Platform, current.Architecture)] = current.EventID
	}
	for _, row := range rows {
		key := availabilityCellKey(row.PackageKind, row.PackageIdentity, row.Platform, row.Architecture)
		baseline, ok := baselines[key]
		if !ok || !disputesBaseline(row, baseline) {
			continue
		}
		if err := reconcilePair(ctx, queries, deviceID, observationID, row, baseline, detectedAt, previous[key]); err != nil {
			return err
		}
		delete(previous, key)
	}
	cause := supersededByInventoryObservation(observationID)
	for _, current := range currentRows {
		key := availabilityCellKey(current.PackageKind, current.PackageIdentity, current.Platform, current.Architecture)
		if _, ok := previous[key]; !ok {
			continue
		}
		if err := supersedeDisagreement(ctx, queries, current.EventID, cause); err != nil {
			return err
		}
		if err := queries.DeleteCurrentCatalogueAvailabilityDisagreement(ctx, cataloguedb.DeleteCurrentCatalogueAvailabilityDisagreementParams{DeviceID: current.DeviceID, PackageKind: current.PackageKind, PackageIdentity: current.PackageIdentity, Platform: current.Platform, Architecture: current.Architecture}); err != nil {
			return err
		}
	}
	return nil
}

func availabilityCellKey(kind, identity, platform, architecture string) string {
	return kind + "\x00" + identity + "\x00" + platform + "\x00" + architecture
}

func disputesBaseline(row endpointAvailabilityRow, baseline cataloguedb.CatalogueAvailabilityBaselineRow) bool {
	// Agents know one bottle tag for each platform and cannot dispute an
	// embedded cell covering a different release or a universal bottle.
	return !isEmbeddedCellTag(baseline.BottleTag) &&
		(row.Status != baseline.Status || !equalText(row.BottleTag, textPointer(baseline.BottleTag)))
}

func reconcilePair(ctx context.Context, queries *cataloguedb.Queries, deviceID, observationID pgtype.UUID, endpointRow endpointAvailabilityRow, baseline cataloguedb.CatalogueAvailabilityBaselineRow, detectedAt pgtype.Timestamptz, previous pgtype.UUID) error {
	eventID := uuid.New()
	if err := queries.InsertCatalogueAvailabilityDisagreementEvent(ctx, cataloguedb.InsertCatalogueAvailabilityDisagreementEventParams{
		ID: availabilityPGUUID(eventID), DeviceID: deviceID, PackageKind: endpointRow.PackageKind, PackageIdentity: endpointRow.PackageIdentity,
		Platform: endpointRow.Platform, Architecture: endpointRow.Architecture, EndpointObservationID: observationID,
		BaselineSnapshotID: baseline.SnapshotID, EndpointStatus: endpointRow.Status, EndpointBottleTag: availabilityPGText(endpointRow.BottleTag),
		BaselineStatus: baseline.Status, BaselineBottleTag: baseline.BottleTag, DetectedAt: detectedAt,
	}); err != nil {
		return err
	}
	if previous.Valid {
		if err := supersedeDisagreement(ctx, queries, previous, supersededByDisagreementEvent(availabilityPGUUID(eventID))); err != nil {
			return err
		}
	}
	return queries.UpsertCurrentCatalogueAvailabilityDisagreement(ctx, cataloguedb.UpsertCurrentCatalogueAvailabilityDisagreementParams{DeviceID: deviceID, PackageKind: endpointRow.PackageKind, PackageIdentity: endpointRow.PackageIdentity, Platform: endpointRow.Platform, Architecture: endpointRow.Architecture, EventID: availabilityPGUUID(eventID)})
}

func supersedeDisagreement(ctx context.Context, queries *cataloguedb.Queries, eventID pgtype.UUID, cause availabilitySupersession) error {
	return queries.SupersedeCatalogueAvailabilityDisagreement(ctx, cataloguedb.SupersedeCatalogueAvailabilityDisagreementParams{
		ID:                                 eventID,
		SupersededByDisagreementEventID:    cause.disagreementEventID,
		SupersededByInventoryObservationID: cause.inventoryObservationID,
	})
}

func currentEndpointRow(ctx context.Context, queries *cataloguedb.Queries, deviceID uuid.UUID, kind, identity string) (cataloguedb.CatalogueAvailabilityEndpointRow, error) {
	return queries.GetCurrentCatalogueAvailabilityEndpointRow(ctx, cataloguedb.GetCurrentCatalogueAvailabilityEndpointRowParams{
		DeviceID: availabilityPGUUID(deviceID), PackageKind: kind, PackageIdentity: identity,
	})
}

func disagreementParams(deviceID uuid.UUID, row cataloguedb.CatalogueAvailabilityEndpointRow) cataloguedb.GetCurrentCatalogueAvailabilityDisagreementParams {
	return disagreementParamsFromValues(availabilityPGUUID(deviceID), endpointAvailabilityRow{PackageKind: row.PackageKind, PackageIdentity: row.PackageIdentity, Platform: row.Platform, Architecture: row.Architecture})
}

func disagreementParamsFromValues(deviceID pgtype.UUID, row endpointAvailabilityRow) cataloguedb.GetCurrentCatalogueAvailabilityDisagreementParams {
	return cataloguedb.GetCurrentCatalogueAvailabilityDisagreementParams{DeviceID: deviceID, PackageKind: row.PackageKind, PackageIdentity: row.PackageIdentity, Platform: row.Platform, Architecture: row.Architecture}
}

func baselineSnapshot(input BaselineSnapshotInput, complete bool, activatedAt time.Time) BaselineSnapshot {
	return BaselineSnapshot{ID: input.ID.String(), GeneratorFormat: input.GeneratorFormat, GeneratedAt: input.GeneratedAt.UTC(), SourceAsOf: input.SourceAsOf.UTC(), PayloadDigest: hex.EncodeToString(input.PayloadDigest), FreshnessState: input.FreshnessState, Complete: complete, ActivatedAt: activatedAt.UTC()}
}

func baselineSnapshotFromRow(row cataloguedb.CatalogueAvailabilityBaselineSnapshot) BaselineSnapshot {
	return BaselineSnapshot{ID: availabilityUUIDText(row.ID), GeneratorFormat: row.GeneratorFormat, GeneratedAt: row.GeneratedAt.Time.UTC(), SourceAsOf: row.SourceAsOf.Time.UTC(), PayloadDigest: hex.EncodeToString(row.PayloadDigest), FreshnessState: row.FreshnessState, Complete: row.Complete, ActivatedAt: row.ActivatedAt.Time.UTC()}
}

func baselineValue(snapshot cataloguedb.CatalogueAvailabilityBaselineSnapshot, row cataloguedb.CatalogueAvailabilityBaselineRow) AvailabilityValue {
	if isEmbeddedCellTag(row.BottleTag) {
		row.BottleTag = pgtype.Text{}
	}
	return AvailabilityValue{Source: AvailabilitySourceBaseline, SnapshotID: availabilityStringPointer(availabilityUUIDText(snapshot.ID)), PackageKind: row.PackageKind, PackageIdentity: row.PackageIdentity, Platform: row.Platform, Architecture: row.Architecture, Status: row.Status, BottleTag: textPointer(row.BottleTag), GeneratedAt: snapshot.GeneratedAt.Time.UTC(), SourceAsOf: snapshot.SourceAsOf.Time.UTC(), FreshnessState: snapshot.FreshnessState}
}

func endpointValue(row cataloguedb.CatalogueAvailabilityEndpointRow) AvailabilityValue {
	return AvailabilityValue{Source: AvailabilitySourceEndpoint, ObservationID: availabilityStringPointer(availabilityUUIDText(row.ObservationID)), PackageKind: row.PackageKind, PackageIdentity: row.PackageIdentity, Platform: row.Platform, Architecture: row.Architecture, Status: row.Status, BottleTag: textPointer(row.BottleTag), CollectedAt: row.CollectedAt.Time.UTC(), AcceptedAt: row.AcceptedAt.Time.UTC()}
}

func unknownAvailability(kind, identity, platform, architecture, source string) AvailabilityValue {
	return AvailabilityValue{Source: source, PackageKind: kind, PackageIdentity: identity, Platform: platform, Architecture: architecture, Status: AvailabilityUnknown}
}

func disagreementFromRow(row cataloguedb.ListCurrentCatalogueAvailabilityDisagreementsRow) Disagreement {
	endpoint := AvailabilityValue{Source: AvailabilitySourceEndpoint, ObservationID: availabilityStringPointer(availabilityUUIDText(row.EndpointObservationID)), PackageKind: row.PackageKind, PackageIdentity: row.PackageIdentity, Platform: row.Platform, Architecture: row.Architecture, Status: row.EndpointStatus, BottleTag: textPointer(row.EndpointBottleTag)}
	baselineTag := row.BaselineBottleTag
	if isEmbeddedCellTag(baselineTag) {
		baselineTag = pgtype.Text{}
	}
	baseline := AvailabilityValue{Source: AvailabilitySourceBaseline, SnapshotID: availabilityStringPointer(availabilityUUIDText(row.BaselineSnapshotID)), PackageKind: row.PackageKind, PackageIdentity: row.PackageIdentity, Platform: row.Platform, Architecture: row.Architecture, Status: row.BaselineStatus, BottleTag: textPointer(baselineTag)}
	return Disagreement{ID: availabilityUUIDText(row.EventID), DeviceID: availabilityUUIDText(row.DeviceID), PackageKind: row.PackageKind, PackageIdentity: row.PackageIdentity, Platform: row.Platform, Architecture: row.Architecture, EndpointObservationID: availabilityUUIDText(row.EndpointObservationID), BaselineSnapshotID: availabilityUUIDText(row.BaselineSnapshotID), Endpoint: endpoint, Baseline: baseline, DetectedAt: row.DetectedAt.Time.UTC()}
}

func availabilityCopy(status string) string {
	switch status {
	case AvailabilityNoBottle:
		return "No prebuilt binary is reported for this platform and architecture. This does not prove the package cannot be installed."
	case AvailabilityHardRefused:
		return "This cask is refused on Linux."
	case AvailabilityUnknown:
		return "Availability has not been confirmed."
	default:
		return ""
	}
}

func equalText(left, right *string) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return *left == *right
}

func textPointer(value pgtype.Text) *string {
	if !value.Valid {
		return nil
	}
	result := value.String
	return &result
}

func availabilityPGText(value *string) pgtype.Text {
	if value == nil {
		return pgtype.Text{}
	}
	return pgtype.Text{String: *value, Valid: true}
}

func availabilityPGUUID(value uuid.UUID) pgtype.UUID { return pgtype.UUID{Bytes: value, Valid: true} }
func availabilityPGTime(value time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: value.UTC(), Valid: true}
}
func availabilityUUIDText(value pgtype.UUID) string  { return uuid.UUID(value.Bytes).String() }
func availabilityStringPointer(value string) *string { return &value }

func classifyAvailabilityError(err error) error {
	if err == nil || errors.Is(err, ErrUnavailable) || errors.Is(err, ErrForbidden) || errors.Is(err, ErrAvailabilityInvalid) || errors.Is(err, ErrAvailabilityMissing) {
		return err
	}
	return ErrUnavailable
}

// AvailabilityCopy is the stable product/API wording for the heuristic
// statuses. It is exported so route/OpenAPI tests cannot drift from the
// server-owned reconciliation vocabulary.
func AvailabilityCopy(status string) string { return availabilityCopy(status) }
