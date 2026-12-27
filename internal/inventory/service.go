// Package inventory accepts authenticated, protocol-validated Homebrew observations.
package inventory

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"

	"github.com/m7kni/brewmdm-control-plane/internal/adoption"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/catalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceliveness"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/packagetaxonomy"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/inventorydb"
	"github.com/m7kni/brewmdm-control-plane/internal/updatevariant"
)

var (
	ErrInvalidInput         = errors.New("inventory input is invalid")
	ErrInvalidTenantContext = errors.New("inventory authority is unavailable")
	ErrInvalidState         = errors.New("inventory authority is stale")
	ErrConflict             = errors.New("inventory observation conflicts")
	ErrUnavailable          = errors.New("inventory is unavailable")
)

type resultStatus string

const (
	resultCommitted resultStatus = "committed"
	resultReplayed  resultStatus = "replayed"
)

// Receipt is the closed public acknowledgement for one accepted observation.
type Receipt struct {
	id              string
	collectedAt     time.Time
	acceptedAt      time.Time
	becameCurrent   bool
	packagesChanged bool
}

func (receipt Receipt) ID() string             { return receipt.id }
func (receipt Receipt) CollectedAt() time.Time { return receipt.collectedAt }
func (receipt Receipt) AcceptedAt() time.Time  { return receipt.acceptedAt }
func (receipt Receipt) BecameCurrent() bool    { return receipt.becameCurrent }

// PackagesChanged reports whether this acceptance changed the current package projection.
func (receipt Receipt) PackagesChanged() bool { return receipt.packagesChanged }

// Result is intentionally constructed only by Service.Accept.
type Result struct {
	status  resultStatus
	receipt Receipt
}

func (result Result) Status() string   { return string(result.status) }
func (result Result) Receipt() Receipt { return result.receipt }

type Service struct {
	pool     *pgxpool.Pool
	appender audit.Appender
}

func NewService(pool *pgxpool.Pool, appender audit.Appender) *Service {
	return &Service{pool: pool, appender: appender}
}

func (service *Service) Accept(ctx context.Context, sessionToken endpoint.SessionTokenDigest, raw []byte) (Result, error) {
	if service == nil || service.pool == nil || service.appender == nil || len(sessionToken) == 0 || len(raw) == 0 {
		return Result{}, ErrUnavailable
	}
	owned := append([]byte(nil), raw...)
	snapshot, err := protocol.DecodeHomebrewInventorySnapshotV2(owned)
	if err != nil {
		return Result{}, ErrInvalidInput
	}
	variant, ok := updatevariant.Parse(string(snapshot.EndpointUpdateVariant))
	if !ok {
		return Result{}, ErrInvalidInput
	}
	collectedAt, err := time.Parse(time.RFC3339Nano, snapshot.CollectedAt)
	if err != nil {
		return Result{}, ErrInvalidInput
	}
	packages, err := normalizedPackages(snapshot)
	if err != nil {
		return Result{}, ErrInvalidInput
	}
	catalogueMetadata, err := json.Marshal(snapshot.Content.CatalogueMetadata)
	if err != nil {
		return Result{}, ErrInvalidInput
	}
	compressed, err := gzipBytes(owned)
	if err != nil {
		return Result{}, ErrUnavailable
	}
	evidenceDigest := sha256.Sum256(owned)
	observationID, err := uuid.NewRandom()
	if err != nil {
		return Result{}, ErrUnavailable
	}
	if protocol.HomebrewInventoryFutureSkewSeconds > math.MaxInt64 {
		return Result{}, ErrUnavailable
	}

	input := acceptanceInput{
		sessionToken: append([]byte(nil), sessionToken...), snapshot: snapshot, collectedAt: collectedAt.UTC(),
		endpointUpdateVariant: variant,
		packages:              packages, catalogueMetadata: catalogueMetadata, compressed: compressed, evidenceDigest: evidenceDigest[:], observationID: observationID,
		futureSkewSeconds: int64(protocol.HomebrewInventoryFutureSkewSeconds), rawByteLength: int64(len(owned)),
	}
	var result Result
	// The package aggregate statements must see erasures committed while this
	// transaction waited for the catalogue reconciliation lock.
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		accepted, err := service.acceptTx(ctx, tx, input)
		if err != nil {
			return err
		}
		result = accepted.result
		if accepted.replayed {
			return nil
		}
		entry, err := audit.NewHomebrewInventoryObservationAccepted(
			audit.Server(), accepted.deviceID.String(), accepted.result.receipt.id,
			accepted.result.receipt.collectedAt, accepted.result.receipt.acceptedAt, accepted.auditOutcome,
		)
		if err != nil {
			return ErrUnavailable
		}
		if err := service.appender.Append(ctx, tx, entry); err != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrInvalidInput), errors.Is(err, ErrInvalidTenantContext), errors.Is(err, ErrInvalidState), errors.Is(err, ErrConflict):
			return Result{}, err
		case errors.Is(err, ErrUnavailable):
			return Result{}, ErrUnavailable
		default:
			return Result{}, ErrUnavailable
		}
	}
	return result, nil
}

type acceptanceInput struct {
	sessionToken          []byte
	snapshot              protocol.HomebrewInventorySnapshotV2
	endpointUpdateVariant updatevariant.Variant
	collectedAt           time.Time
	packages              []byte
	catalogueMetadata     []byte
	compressed            []byte
	evidenceDigest        []byte
	observationID         uuid.UUID
	futureSkewSeconds     int64
	rawByteLength         int64
}

type acceptanceResult struct {
	result       Result
	deviceID     uuid.UUID
	auditOutcome audit.InventoryProjectionOutcome
	replayed     bool
}

func (service *Service) acceptTx(ctx context.Context, tx pgx.Tx, input acceptanceInput) (acceptanceResult, error) {
	queries := inventorydb.New(tx)
	locked, err := deviceauthority.ResolveActiveSession(ctx, tx, endpoint.SessionTokenDigest(input.sessionToken))
	if errors.Is(err, deviceauthority.ErrUnknownToken) {
		return acceptanceResult{}, ErrInvalidTenantContext
	}
	if errors.Is(err, deviceauthority.ErrUnauthorized) {
		return acceptanceResult{}, ErrInvalidState
	}
	if err != nil {
		return acceptanceResult{}, ErrUnavailable
	}
	deviceID, err := canonicalid.Read(locked.DeviceID)
	if err != nil {
		return acceptanceResult{}, ErrUnavailable
	}
	devicePG := pgconv.UUID(deviceID)
	var endpointUpdateVariant string
	if err := tx.QueryRow(ctx, `SELECT endpoint_update_variant FROM managed_endpoints WHERE id=$1`, deviceID).Scan(&endpointUpdateVariant); err != nil {
		return acceptanceResult{}, ErrUnavailable
	}
	if endpointUpdateVariant != string(input.endpointUpdateVariant) {
		return acceptanceResult{}, ErrInvalidState
	}
	instance, err := queries.LockInventoryInstance(ctx)
	if err != nil || !instance.Valid {
		return acceptanceResult{}, ErrUnavailable
	}
	head, headErr := queries.LockInventoryHead(ctx, devicePG)
	if headErr != nil && !errors.Is(headErr, pgx.ErrNoRows) {
		return acceptanceResult{}, ErrUnavailable
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return acceptanceResult{}, ErrUnavailable
	}
	if !locked.IdleExpiresAt.After(now) || !locked.AbsoluteExpiry.After(now) {
		return acceptanceResult{}, ErrInvalidState
	}

	existing, err := queries.GetInventoryObservation(ctx, inventorydb.GetInventoryObservationParams{DeviceID: devicePG, CollectedAt: pgconv.Timestamptz(input.collectedAt.UTC())})
	if err == nil {
		if equivalentObservation(existing, input.snapshot) {
			replay, err := replayResult(existing)
			if err != nil {
				return acceptanceResult{}, err
			}
			if _, err := deviceliveness.RecordAuthoritativeActivity(ctx, tx, deviceID.String()); err != nil {
				return acceptanceResult{}, ErrUnavailable
			}
			replay.deviceID = deviceID
			return replay, nil
		}
		return acceptanceResult{}, ErrConflict
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return acceptanceResult{}, ErrUnavailable
	}
	if input.collectedAt.After(now.Add(time.Duration(input.futureSkewSeconds) * time.Second)) {
		return acceptanceResult{}, ErrInvalidInput
	}

	outcome, err := projection(ctx, queries, devicePG, head, headErr, &input)
	if err != nil {
		return acceptanceResult{}, ErrUnavailable
	}
	becameCurrent := outcome != audit.InventoryProjectionOutOfOrder
	if err := queries.InsertInventoryEvidenceDescriptor(ctx, inventorydb.InsertInventoryEvidenceDescriptorParams{
		DeviceID: devicePG, EvidenceDigest: input.evidenceDigest, RawByteLength: input.rawByteLength, CreatedAt: pgconv.Timestamptz(now.UTC()),
	}); err != nil {
		return acceptanceResult{}, fmt.Errorf("insert inventory evidence descriptor: %w", ErrUnavailable)
	}
	descriptor, err := queries.GetInventoryEvidenceDescriptor(ctx, inventorydb.GetInventoryEvidenceDescriptorParams{DeviceID: devicePG, EvidenceDigest: input.evidenceDigest})
	if err != nil || descriptor.Codec != "gzip" || descriptor.RawByteLength != input.rawByteLength {
		return acceptanceResult{}, fmt.Errorf("read inventory evidence descriptor: %w", ErrUnavailable)
	}
	if err := queries.InsertInventoryEvidencePayload(ctx, inventorydb.InsertInventoryEvidencePayloadParams{
		DeviceID: devicePG, EvidenceDigest: input.evidenceDigest, CompressedPayload: input.compressed, CreatedAt: pgconv.Timestamptz(now.UTC()),
	}); err != nil {
		return acceptanceResult{}, fmt.Errorf("insert inventory evidence payload: %w", ErrUnavailable)
	}
	if err := queries.InsertInventoryObservation(ctx, inventorydb.InsertInventoryObservationParams{
		DeviceID: devicePG, ObservationID: pgconv.UUID(input.observationID), CollectedAt: pgconv.Timestamptz(input.collectedAt.UTC()), AcceptedAt: pgconv.Timestamptz(now.UTC()),
		AgentVersion: input.snapshot.AgentVersion, HomebrewVersion: input.snapshot.SourceVersions.HomebrewVersion,
		WorkbrewVersion: pgconv.OptionalText(input.snapshot.SourceVersions.WorkbrewVersion), ContentHash: input.snapshot.ContentHash,
		EvidenceDigest: input.evidenceDigest, BecameCurrent: becameCurrent, ProjectionOutcome: string(outcome),
	}); err != nil {
		return acceptanceResult{}, fmt.Errorf("insert inventory observation: %w", ErrUnavailable)
	}
	// Catalogue availability cannot be dated in the future. Keep the device
	// timestamp for inventory ordering, evidence and replay.
	catalogueTime := input.collectedAt
	if catalogueTime.After(now) {
		catalogueTime = now
	}
	if err := catalogue.RecordEndpointAvailability(ctx, tx, deviceID, input.observationID, input.snapshot.Content.CatalogueMetadata, catalogueTime, now, becameCurrent); err != nil {
		return acceptanceResult{}, fmt.Errorf("record catalogue availability: %w", ErrUnavailable)
	}
	if becameCurrent {
		metadata := make([]packagetaxonomy.PackageMetadata, 0, len(input.snapshot.Content.CatalogueMetadata))
		for _, entry := range input.snapshot.Content.CatalogueMetadata {
			// Protocol validation requires exactly tap owner/name/token.
			tap, token, _ := strings.Cut(entry.Identity, "/")
			name, token, _ := strings.Cut(token, "/")
			item := packagetaxonomy.PackageMetadata{Kind: string(entry.Kind), TapKey: tap + "/" + name, Token: token}
			if entry.Description != nil {
				item.Description = *entry.Description
			}
			if entry.Homepage != nil {
				item.Homepage = *entry.Homepage
			}
			metadata = append(metadata, item)
		}
		if err := packagetaxonomy.RecordCatalogueMetadata(ctx, tx, metadata); err != nil {
			return acceptanceResult{}, fmt.Errorf("record taxonomy: %w", ErrUnavailable)
		}
	}
	if err := applyProjection(ctx, queries, devicePG, input.observationID, input.collectedAt, now, input.snapshot.ContentHash, input.packages, input.catalogueMetadata, outcome, head, headErr); err != nil {
		return acceptanceResult{}, fmt.Errorf("apply inventory projection: %w", err)
	}
	if becameCurrent {
		if err := adoption.CaptureInventory(ctx, tx, deviceID, input.observationID); err != nil {
			return acceptanceResult{}, fmt.Errorf("capture package source transition: %w", ErrUnavailable)
		}
		if err := adoption.EvaluateRequirements(ctx, tx, deviceID, input.observationID); err != nil {
			return acceptanceResult{}, fmt.Errorf("evaluate required package adoption: %w", ErrUnavailable)
		}
	}
	receipt := Receipt{id: input.observationID.String(), collectedAt: input.collectedAt, acceptedAt: now.UTC(), becameCurrent: becameCurrent, packagesChanged: outcome == audit.InventoryProjectionBaseline || outcome == audit.InventoryProjectionAdvancedChanged}
	if _, err := deviceliveness.RecordAuthoritativeActivity(ctx, tx, deviceID.String()); err != nil {
		return acceptanceResult{}, ErrUnavailable
	}
	return acceptanceResult{result: Result{status: resultCommitted, receipt: receipt}, deviceID: deviceID, auditOutcome: outcome}, nil
}

func equivalentObservation(existing inventorydb.GetInventoryObservationRow, snapshot protocol.HomebrewInventorySnapshotV2) bool {
	return existing.ContentHash == snapshot.ContentHash && existing.AgentVersion == snapshot.AgentVersion &&
		existing.HomebrewVersion == snapshot.SourceVersions.HomebrewVersion &&
		((!existing.WorkbrewVersion.Valid && snapshot.SourceVersions.WorkbrewVersion == nil) ||
			(existing.WorkbrewVersion.Valid && snapshot.SourceVersions.WorkbrewVersion != nil && existing.WorkbrewVersion.String == *snapshot.SourceVersions.WorkbrewVersion))
}

func replayResult(existing inventorydb.GetInventoryObservationRow) (acceptanceResult, error) {
	if !existing.ObservationID.Valid || !existing.CollectedAt.Valid || !existing.AcceptedAt.Valid {
		return acceptanceResult{}, ErrUnavailable
	}
	return acceptanceResult{replayed: true, result: Result{status: resultReplayed, receipt: Receipt{
		id: uuid.UUID(existing.ObservationID.Bytes).String(), collectedAt: existing.CollectedAt.Time.UTC(),
		acceptedAt: existing.AcceptedAt.Time.UTC(), becameCurrent: existing.BecameCurrent,
	}}}, nil
}

func projection(ctx context.Context, queries *inventorydb.Queries, deviceID pgtype.UUID, head inventorydb.LockInventoryHeadRow, headErr error, input *acceptanceInput) (audit.InventoryProjectionOutcome, error) {
	if errors.Is(headErr, pgx.ErrNoRows) {
		return audit.InventoryProjectionBaseline, nil
	}
	if !input.collectedAt.After(head.CollectedAt.Time) {
		return audit.InventoryProjectionOutOfOrder, nil
	}
	if input.snapshot.ContentHash == head.ContentHash {
		return audit.InventoryProjectionAdvancedUnchanged, nil
	}
	// A different hash may reflect only catalogue metadata.
	changed, err := queries.InventoryPackagesChanged(ctx, inventorydb.InventoryPackagesChangedParams{DeviceID: deviceID, Packages: input.packages})
	if err != nil {
		return "", err
	}
	if !changed {
		return audit.InventoryProjectionAdvancedUnchanged, nil
	}
	return audit.InventoryProjectionAdvancedChanged, nil
}

func applyProjection(ctx context.Context, queries *inventorydb.Queries, deviceID pgtype.UUID, observationID uuid.UUID, collectedAt, now time.Time, contentHash string, packages, catalogueMetadata []byte, outcome audit.InventoryProjectionOutcome, head inventorydb.LockInventoryHeadRow, headErr error) error {
	currentParams := inventorydb.UpsertInventoryCurrentPackagesParams{
		DeviceID: deviceID, ObservationID: pgconv.UUID(observationID), FirstObservedAt: pgconv.Timestamptz(collectedAt.UTC()), Packages: packages,
	}
	historyObservationID := pgconv.UUID(observationID)
	switch outcome {
	case audit.InventoryProjectionBaseline:
		if err := queries.InsertInventoryHead(ctx, inventorydb.InsertInventoryHeadParams{DeviceID: deviceID, ObservationID: pgconv.UUID(observationID), CollectedAt: pgconv.Timestamptz(collectedAt.UTC()), ContentHash: contentHash, CatalogueMetadata: catalogueMetadata, AcceptedAt: pgconv.Timestamptz(now.UTC())}); err != nil {
			return ErrUnavailable
		}
		if err := queries.UpsertInventoryCurrentPackages(ctx, currentParams); err != nil {
			return ErrUnavailable
		}
	case audit.InventoryProjectionAdvancedChanged:
		if !head.ObservationID.Valid || !head.HistoryObservationID.Valid || headErr != nil {
			return ErrUnavailable
		}
		changes := inventorydb.InsertRemovedInventoryPackageChangesParams{DeviceID: deviceID, AfterObservationID: pgconv.UUID(observationID), BeforeObservationID: head.HistoryObservationID, Packages: packages}
		if err := queries.InsertRemovedInventoryPackageChanges(ctx, changes); err != nil {
			return ErrUnavailable
		}
		if err := queries.InsertAddedInventoryPackageChanges(ctx, inventorydb.InsertAddedInventoryPackageChangesParams{DeviceID: deviceID, AfterObservationID: pgconv.UUID(observationID), Packages: packages}); err != nil {
			return ErrUnavailable
		}
		if err := queries.InsertChangedInventoryPackageChanges(ctx, inventorydb.InsertChangedInventoryPackageChangesParams{DeviceID: deviceID, AfterObservationID: pgconv.UUID(observationID), BeforeObservationID: head.HistoryObservationID, Packages: packages}); err != nil {
			return ErrUnavailable
		}
		if err := queries.DeleteAbsentInventoryCurrentPackages(ctx, inventorydb.DeleteAbsentInventoryCurrentPackagesParams{DeviceID: deviceID, Packages: packages}); err != nil {
			return ErrUnavailable
		}
		if err := queries.UpsertInventoryCurrentPackages(ctx, currentParams); err != nil {
			return ErrUnavailable
		}
		fallthrough
	case audit.InventoryProjectionAdvancedUnchanged:
		if outcome == audit.InventoryProjectionAdvancedUnchanged {
			if !head.HistoryObservationID.Valid || headErr != nil {
				return ErrUnavailable
			}
			historyObservationID = head.HistoryObservationID
			advanced, err := queries.AdvanceInventoryHistoryLastSeen(ctx, inventorydb.AdvanceInventoryHistoryLastSeenParams{
				LastSeenCollectedAt: pgconv.Timestamptz(collectedAt.UTC()), LastSeenAcceptedAt: pgconv.Timestamptz(now.UTC()), DeviceID: deviceID, HistoryObservationID: historyObservationID,
			})
			if err != nil || advanced != 1 {
				return ErrUnavailable
			}
		}
		if err := queries.AdvanceInventoryHead(ctx, inventorydb.AdvanceInventoryHeadParams{ObservationID: pgconv.UUID(observationID), HistoryObservationID: historyObservationID, CollectedAt: pgconv.Timestamptz(collectedAt.UTC()), ContentHash: contentHash, CatalogueMetadata: catalogueMetadata, AcceptedAt: pgconv.Timestamptz(now.UTC()), DeviceID: deviceID}); err != nil {
			return ErrUnavailable
		}
	case audit.InventoryProjectionOutOfOrder:
	default:
		return ErrUnavailable
	}
	// Rollup as_of is the latest accepted observation referenced by current
	// package rows, not the time of the latest unchanged inventory report.
	// The rollups move by this device's delta only; the full rebuild statements
	// stay in the query file as the oracle and the repair path.
	acceptedAt := pgconv.Timestamptz(now.UTC())
	switch outcome {
	case audit.InventoryProjectionBaseline:
		if err := queries.ApplyAddedInventoryPackageRollups(ctx, inventorydb.ApplyAddedInventoryPackageRollupsParams{
			Baseline: true, DeviceID: deviceID, ObservationID: pgconv.UUID(observationID), AcceptedAt: acceptedAt,
		}); err != nil {
			return ErrUnavailable
		}
	case audit.InventoryProjectionAdvancedChanged:
		if err := queries.ApplyAddedInventoryPackageRollups(ctx, inventorydb.ApplyAddedInventoryPackageRollupsParams{
			Baseline: false, DeviceID: deviceID, ObservationID: pgconv.UUID(observationID), AcceptedAt: acceptedAt,
		}); err != nil {
			return ErrUnavailable
		}
		if err := queries.RecomputeChangedInventoryPackageRollups(ctx, inventorydb.RecomputeChangedInventoryPackageRollupsParams{
			DeviceID: deviceID, ObservationID: pgconv.UUID(observationID),
		}); err != nil {
			return ErrUnavailable
		}
		if err := queries.AdvanceInventoryPackageRollupAsOf(ctx, inventorydb.AdvanceInventoryPackageRollupAsOfParams{
			DeviceID: deviceID, AcceptedAt: acceptedAt,
		}); err != nil {
			return ErrUnavailable
		}
	}
	return nil
}

type persistedPackage struct {
	Kind    string          `json:"kind"`
	TapKey  string          `json:"tap_key"`
	Token   string          `json:"token"`
	Facts   json.RawMessage `json:"facts"`
	License *string         `json:"license"`
}

func normalizedPackages(snapshot protocol.HomebrewInventorySnapshotV2) ([]byte, error) {
	type formulaFacts struct {
		Installed      []protocol.HomebrewInventoryInstalledVersionV1 `json:"installed"`
		LinkedVersion  *string                                        `json:"linkedVersion"`
		KegOnly        bool                                           `json:"kegOnly"`
		Pinned         bool                                           `json:"pinned"`
		Outdated       bool                                           `json:"outdated"`
		CurrentVersion *string                                        `json:"currentVersion"`
		License        *string                                        `json:"license"`
	}
	type caskFacts struct {
		InstalledVersion string  `json:"installedVersion"`
		Pinned           bool    `json:"pinned"`
		PinnedVersion    *string `json:"pinnedVersion"`
		AutoUpdates      *bool   `json:"autoUpdates"`
		Outdated         bool    `json:"outdated"`
		CurrentVersion   *string `json:"currentVersion"`
	}
	current := map[string]string{}
	for _, record := range append(snapshot.Content.Outdated.Formulae, snapshot.Content.Outdated.Casks...) {
		current[packageKey(record.Identity)] = record.CurrentVersion
	}
	packages := make([]persistedPackage, 0, len(snapshot.Content.Installed.Formulae)+len(snapshot.Content.Installed.Casks))
	for _, formula := range snapshot.Content.Installed.Formulae {
		facts, err := json.Marshal(formulaFacts{Installed: formula.Installed, LinkedVersion: formula.LinkedVersion, KegOnly: formula.KegOnly, Pinned: formula.Pinned, Outdated: formula.Outdated, CurrentVersion: currentVersion(current, formula.Identity), License: formula.License})
		if err != nil {
			return nil, err
		}
		packages = append(packages, persistedPackage{Kind: string(formula.Identity.Kind), TapKey: tapKey(formula.Identity.Tap), Token: formula.Identity.Token, Facts: facts, License: formula.License})
	}
	for _, cask := range snapshot.Content.Installed.Casks {
		facts, err := json.Marshal(caskFacts{InstalledVersion: cask.InstalledVersion, Pinned: cask.Pinned, PinnedVersion: cask.PinnedVersion, AutoUpdates: cask.AutoUpdates, Outdated: cask.Outdated, CurrentVersion: currentVersion(current, cask.Identity)})
		if err != nil {
			return nil, err
		}
		packages = append(packages, persistedPackage{Kind: string(cask.Identity.Kind), TapKey: tapKey(cask.Identity.Tap), Token: cask.Identity.Token, Facts: facts})
	}
	return json.Marshal(packages)
}

func packageKey(identity protocol.HomebrewInventoryIdentityV1) string {
	return string(identity.Kind) + "\x00" + tapKey(identity.Tap) + "\x00" + identity.Token
}
func tapKey(tap *string) string {
	if tap == nil {
		return ""
	}
	return *tap
}
func currentVersion(values map[string]string, identity protocol.HomebrewInventoryIdentityV1) *string {
	if value, ok := values[packageKey(identity)]; ok {
		return &value
	}
	return nil
}

func gzipBytes(raw []byte) ([]byte, error) {
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write(raw); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return compressed.Bytes(), nil
}
