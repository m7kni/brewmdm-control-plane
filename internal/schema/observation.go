package schema

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// ApplyReport contains only observations from the validated source and existing
// locked application path. Its fields cannot be populated by a caller with an
// arbitrary stored digest or error. Fresh authoritative creation applies zero
// forward migration steps, even though its ledger records the whole chain.
type ApplyReport struct {
	before, after string
	steps         int
	duration      time.Duration
	observed      bool
	pendingAfter  string
	pendingSteps  int
}

// ApplyWithReport preserves ApplyWithBounds execution, transactions and bounds.
// Committed observations advance only after the existing commit succeeds, so a
// later failed segment never reports rolled-back steps as applied.
func ApplyWithReport(ctx context.Context, pool *pgxpool.Pool, source Source, bounds Bounds) (ApplyReport, error) {
	return ApplyWithAssetKeysReport(ctx, pool, source, bounds, nil)
}

// ApplyWithAssetKeysReport supplies the asset-only keyring to the forward
// credential byte conversion. No key is needed to create an empty schema.
func ApplyWithAssetKeysReport(ctx context.Context, pool *pgxpool.Pool, source Source, bounds Bounds, keys brewcrypto.KeyCustody) (report ApplyReport, err error) {
	start := time.Now()
	report.before, report.after = "unknown", "unknown"
	defer func() { report.duration = time.Since(start) }()
	err = applyWithObservation(ctx, pool, source, bounds, &report, keys)
	return report, err
}

func (report *ApplyReport) observeBefore(source Source, digest string) {
	if report.observed {
		return
	}
	if digest != "" && digest != source.HexDigest() {
		if source.Steps == nil {
			return
		}
		if _, err := migrationPrefix(source.Steps, digest); err != nil {
			return
		}
	}
	if digest == "" {
		digest = "empty"
	}
	report.before, report.after = digest, digest
	report.observed = true
}
func (report *ApplyReport) committed() {
	if report.pendingAfter != "" {
		report.after = report.pendingAfter
		report.steps += report.pendingSteps
	}
	report.pendingAfter = ""
	report.pendingSteps = 0
}

// Record emits one bounded summary. A forged database digest is represented as
// unknown, never printed; duration includes source validation, acquisition,
// lock wait and the existing transaction/commit work.
func (report ApplyReport) Record(ctx context.Context) {
	before, after := report.before, report.after
	if before == "" {
		before = "unknown"
	}
	if after == "" {
		after = "unknown"
	}
	obs.Logger(ctx).InfoContext(ctx, "brewmdmd schema application", "schema.before", before, "schema.after", after, "schema.steps", report.steps, "schema.duration_seconds", report.duration.Seconds())
}
