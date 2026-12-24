package catalogue

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/availabilityindex"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/cataloguedb"
)

// EmbeddedBaselineGeneratorFormat names the baseline snapshots published from the registry built
// into the binary (docs/embedded-availability-index.md). The registry is a derived availability
// index only: it never serves, mirrors or proxies an artefact.
const EmbeddedBaselineGeneratorFormat = "brewmdm-availability-index/1"

// Embedded publication outcomes.
const (
	EmbeddedBaselinePublished = "published"
	EmbeddedBaselineUnchanged = "unchanged"
	EmbeddedBaselineExpired   = "expired"
	EmbeddedBaselineInvalid   = "invalid"
)

// Freshness state reported by the baseline status read for an embedded snapshot whose registry
// has passed the expiry threshold while the process kept running.
const (
	baselineFreshnessExpired = "expired"
	baselineFreshnessInvalid = "invalid"
)

// embeddedUnusable reports whether an embedded snapshot is expired or invalid at now. Such a
// snapshot is no baseline anywhere it is read: authoring, reconciliation, compliance and the
// disagreement list.
func embeddedUnusable(snapshot cataloguedb.CatalogueAvailabilityBaselineSnapshot, now time.Time) bool {
	if snapshot.GeneratorFormat != EmbeddedBaselineGeneratorFormat {
		return false
	}
	state, _, ok := embeddedFreshnessAt(snapshot.SourceAsOf.Time, now)
	return ok && (state == baselineFreshnessExpired || state == baselineFreshnessInvalid)
}

func (service *AvailabilityService) now() time.Time {
	if service.clock != nil {
		return service.clock()
	}
	return time.Now()
}

// EmbeddedBaselineResult reports what startup did with the embedded registry. Skipped counts
// entries that have no catalogue identity (neither a bare name nor tap/name/identity) or that
// duplicate one that does.
type EmbeddedBaselineResult struct {
	Outcome  string
	State    availabilityindex.FreshnessState
	Snapshot BaselineSnapshot
	Skipped  int
}

// PublishEmbeddedRegistry publishes the embedded registry as the control-plane baseline once per
// registry digest and freshness state. The index states map to the baseline vocabulary: current to
// fresh and stale to stale. An expired or invalid registry is never activated, so authoring
// answers unknown for it. Nothing here touches the network.
func (service *AvailabilityService) PublishEmbeddedRegistry(ctx context.Context, registry *availabilityindex.Registry, now time.Time) (EmbeddedBaselineResult, error) {
	if service == nil || service.pool == nil || ctx == nil || registry == nil || now.IsZero() {
		return EmbeddedBaselineResult{}, ErrAvailabilityInvalid
	}
	freshness, err := registry.FreshnessAt(now)
	if err != nil {
		return EmbeddedBaselineResult{Outcome: EmbeddedBaselineInvalid}, service.retireEmbedded(ctx, registry)
	}
	result := EmbeddedBaselineResult{State: freshness.State}
	var baselineState string
	switch freshness.State {
	case availabilityindex.StateCurrent:
		baselineState = "fresh"
	case availabilityindex.StateStale:
		baselineState = "stale"
	default:
		result.Outcome = EmbeddedBaselineExpired
		return result, service.retireEmbedded(ctx, registry)
	}
	digest, err := hex.DecodeString(registry.Digest())
	if err != nil {
		return EmbeddedBaselineResult{Outcome: EmbeddedBaselineInvalid}, nil
	}
	current, err := service.currentSnapshotRow(ctx)
	if err != nil {
		return EmbeddedBaselineResult{}, err
	}
	var rows []BaselineAvailability
	var skipped int
	if current != nil && current.GeneratorFormat == EmbeddedBaselineGeneratorFormat &&
		bytes.Equal(current.PayloadDigest, digest) && current.FreshnessState == baselineState {
		if freshness.State == availabilityindex.StateStale {
			// A future registry's empty stand-in can have this same digest and state.
			// Only project the rows if we need to tell the stand-in from a real baseline.
			hasRows, err := cataloguedb.New(service.pool).HasCatalogueAvailabilityBaselineRows(ctx, current.ID)
			if err != nil {
				return EmbeddedBaselineResult{}, classifyAvailabilityError(err)
			}
			if !hasRows {
				rows, skipped = embeddedBaselineRows(registry.Entries())
			}
		}
		if len(rows) == 0 {
			result.Outcome = EmbeddedBaselineUnchanged
			result.Snapshot = baselineSnapshotFromRow(*current)
			return result, nil
		}
	}
	manifest := registry.Manifest()
	if rows == nil {
		rows, skipped = embeddedBaselineRows(registry.Entries())
	}
	snapshot, err := service.PublishBaseline(ctx, BaselineSnapshotInput{
		GeneratorFormat: EmbeddedBaselineGeneratorFormat, GeneratedAt: manifest.BuiltAt, SourceAsOf: manifest.SourceAsOf,
		PayloadDigest: digest, FreshnessState: baselineState, Rows: rows, Activate: true,
	})
	if err != nil {
		return EmbeddedBaselineResult{}, err
	}
	result.Outcome, result.Snapshot, result.Skipped = EmbeddedBaselinePublished, snapshot, skipped
	return result, nil
}

// PublishEmbeddedUnavailable is the startup path for a registry that cannot be loaded at all.
func (service *AvailabilityService) PublishEmbeddedUnavailable(ctx context.Context) error {
	return service.retireEmbedded(ctx, nil)
}

// retireEmbedded replaces a previously active embedded snapshot when this release's registry is
// expired, invalid or unloadable. The active-baseline state cannot be cleared (the table keeps a
// current snapshot and the application role may not delete it), so an empty activated snapshot
// stands in: it has no rows, so authoring reads unknown, reconciliation clears every embedded
// disagreement, and the status read keeps showing the embedded registry's own age and state.
// Another baseline format is never touched, and an existing stand-in for the same registry is kept.
func (service *AvailabilityService) retireEmbedded(ctx context.Context, registry *availabilityindex.Registry) error {
	current, err := service.currentSnapshotRow(ctx)
	if err != nil {
		return err
	}
	if current == nil || current.GeneratorFormat != EmbeddedBaselineGeneratorFormat {
		return nil
	}
	digest, builtAt, sourceAsOf := make([]byte, 32), time.Unix(0, 0).UTC(), time.Unix(0, 0).UTC()
	if registry != nil {
		manifest := registry.Manifest()
		decoded, err := hex.DecodeString(registry.Digest())
		if err != nil {
			return nil
		}
		digest, builtAt, sourceAsOf = decoded, manifest.BuiltAt, manifest.SourceAsOf
	}
	if bytes.Equal(current.PayloadDigest, digest) {
		return nil
	}
	_, err = service.PublishBaseline(ctx, BaselineSnapshotInput{
		GeneratorFormat: EmbeddedBaselineGeneratorFormat, GeneratedAt: builtAt, SourceAsOf: sourceAsOf,
		PayloadDigest: digest, FreshnessState: "stale", Activate: true,
	})
	return err
}

func (service *AvailabilityService) currentSnapshotRow(ctx context.Context) (*cataloguedb.CatalogueAvailabilityBaselineSnapshot, error) {
	var row *cataloguedb.CatalogueAvailabilityBaselineSnapshot
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		value, err := cataloguedb.New(tx).GetCurrentCatalogueAvailabilityBaseline(ctx)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		row = &value
		return nil
	})
	if err != nil {
		return nil, classifyAvailabilityError(err)
	}
	return row, nil
}

// embeddedCellTag is the placeholder stored for an embedded bottle cell, because the table
// requires a tag for a bottle and the registry keeps no real Homebrew tag (it is a status index,
// not an artefact coordinate). It is never reported as a bottle tag and never compared: reads
// hide it, and an endpoint cannot dispute such a cell (see reconcilePair).
const embeddedCellTag = "embedded-index"

func isEmbeddedCellTag(tag pgtype.Text) bool { return tag.Valid && tag.String == embeddedCellTag }

// baselineAnswer is the authoring value for one baseline row. An embedded snapshot applies the
// registry's freshness policy on every read: its state is recomputed from sourceAsOf, and once it
// has expired every package-specific claim reads unknown, as for an unactivated registry.
func (service *AvailabilityService) baselineAnswer(snapshot cataloguedb.CatalogueAvailabilityBaselineSnapshot, row cataloguedb.CatalogueAvailabilityBaselineRow) AvailabilityValue {
	if snapshot.GeneratorFormat == EmbeddedBaselineGeneratorFormat {
		now := service.now()
		if embeddedUnusable(snapshot, now) {
			return unknownAvailability(row.PackageKind, row.PackageIdentity, row.Platform, row.Architecture, AvailabilitySourceBaseline)
		}
		if state, _, ok := embeddedFreshnessAt(snapshot.SourceAsOf.Time, now); ok {
			snapshot.FreshnessState = state
		}
	}
	return baselineValue(snapshot, row)
}

var embeddedCells = [...]struct {
	cell                   availabilityindex.Cell
	platform, architecture string
}{
	{availabilityindex.CellMacOSArm64, "macos", "arm64"},
	{availabilityindex.CellMacOSX86_64, "macos", "x86_64"},
	{availabilityindex.CellLinuxArm64, "linux", "arm64"},
	{availabilityindex.CellLinuxX86_64, "linux", "x86_64"},
}

func embeddedCatalogueIdentity(kind availabilityindex.Kind, identity string) (string, bool) {
	switch strings.Count(identity, "/") {
	case 0:
		if kind == availabilityindex.KindCask {
			return "homebrew/cask/" + identity, true
		}
		return "homebrew/core/" + identity, true
	case 2:
		return identity, true
	}
	return "", false
}

// embeddedBaselineRows expands the compact masks into one row per known cell. An unknown cell has
// no row, so a baseline lookup for it reads unknown.
func embeddedBaselineRows(entries []availabilityindex.Entry) ([]BaselineAvailability, int) {
	rows := make([]BaselineAvailability, 0, len(entries)*2)
	seen := make(map[string]struct{}, len(entries))
	skipped := 0
	for _, entry := range entries {
		identity, ok := embeddedCatalogueIdentity(entry.Kind, entry.Identity)
		key := string(entry.Kind) + "\x00" + identity
		if _, duplicate := seen[key]; !ok || duplicate {
			skipped++
			continue
		}
		seen[key] = struct{}{}
		for _, cell := range embeddedCells {
			bit := uint8(1) << cell.cell
			if entry.KnownMask&bit == 0 {
				continue
			}
			row := BaselineAvailability{PackageKind: string(entry.Kind), PackageIdentity: identity, Platform: cell.platform, Architecture: cell.architecture, Status: AvailabilityNoBottle}
			switch {
			case entry.HardRefusedMask&bit != 0:
				row.Status = AvailabilityHardRefused
			case entry.BottleMask&bit != 0:
				tag := embeddedCellTag
				row.Status, row.BottleTag = AvailabilityBottle, &tag
			}
			rows = append(rows, row)
		}
	}
	return rows, skipped
}

// embeddedFreshnessAt recomputes the state of an embedded snapshot from sourceAsOf, so a process
// that outlives the registry still reports it as stale and then expired.
func embeddedFreshnessAt(sourceAsOf, now time.Time) (string, int64, bool) {
	limits, err := adminapi.AvailabilityIndexLimitsV1()
	if err != nil {
		return "", 0, false
	}
	age := now.Sub(sourceAsOf)
	state := "fresh"
	switch {
	case age < 0:
		// A future sourceAsOf is invalid, never age zero (docs/embedded-availability-index.md).
		state, age = baselineFreshnessInvalid, 0
	case age > limits.ExpiredAfter:
		state = baselineFreshnessExpired
	case age > limits.StaleAfter:
		state = "stale"
	}
	return state, int64(age / time.Second), true
}
