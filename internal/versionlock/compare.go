package versionlock

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"

	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// FormulaVersion is the exact authored version and revision, not an upgrade recommendation.
type FormulaVersion struct {
	Version  string `json:"version"`
	Revision uint64 `json:"revision,string"` // Preserve the full integer in browser JSON.
}

// ManifestComparison contains only formula identity and version/revision differences.
type ManifestComparison struct {
	Identity string          `json:"identity"`
	Kind     string          `json:"kind"`
	From     *FormulaVersion `json:"from"`
	To       *FormulaVersion `json:"to"`
}

// CompareManifests reads two immutable manifests in the same authorised snapshot.
func (service *VisibilityService) CompareManifests(ctx context.Context, session auth.Session, from, to string) ([]ManifestComparison, error) {
	var items []ManifestComparison
	err := service.read(ctx, session, func(tx pgx.Tx) error {
		limit := adminapi.VersionLockSignedDocumentBytes()
		before, err := loadComparisonManifest(ctx, tx, from, limit)
		if err != nil {
			return err
		}
		after := before
		if from != to {
			after, err = loadComparisonManifest(ctx, tx, to, limit)
			if err != nil {
				return err
			}
		}
		items = compareFormulaVersions(before.Formulae, after.Formulae)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return items, nil
}

func loadComparisonManifest(ctx context.Context, tx pgx.Tx, selected string, limit int64) (Manifest, error) {
	key, err := hex.DecodeString(selected)
	if err != nil || len(key) != sha256.Size || hex.EncodeToString(key) != selected {
		return Manifest{}, ErrUnavailable
	}
	// The size predicate keeps oversized legacy documents out of the result,
	// rather than transferring them and only then checking their size.
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT canonical_document FROM version_lock_manifests
		WHERE manifest_digest=$1 AND octet_length(canonical_document) <= $2::bigint`, key, limit).Scan(&raw); err != nil {
		return Manifest{}, ErrUnavailable
	}
	manifest, err := DecodeManifest(raw)
	if err != nil {
		return Manifest{}, ErrUnavailable
	}
	canonical, actual, err := CanonicalManifest(manifest)
	if err != nil || actual != selected || !bytes.Equal(canonical, raw) {
		return Manifest{}, ErrUnavailable
	}
	return manifest, nil
}

// Both slices were verified in canonical identity order. Walk them without
// comparing dependencies, bottles, or the relative magnitude of versions.
func compareFormulaVersions(from, to []Formula) []ManifestComparison {
	items := []ManifestComparison{}
	for len(from) != 0 || len(to) != 0 {
		switch {
		case len(to) == 0 || len(from) != 0 && from[0].Identity < to[0].Identity:
			old := from[0]
			items = append(items, ManifestComparison{Identity: old.Identity, Kind: "removed", From: &FormulaVersion{Version: old.Version, Revision: old.Revision}})
			from = from[1:]
		case len(from) == 0 || to[0].Identity < from[0].Identity:
			next := to[0]
			items = append(items, ManifestComparison{Identity: next.Identity, Kind: "added", To: &FormulaVersion{Version: next.Version, Revision: next.Revision}})
			to = to[1:]
		default:
			old, next := from[0], to[0]
			if old.Version != next.Version || old.Revision != next.Revision {
				items = append(items, ManifestComparison{Identity: old.Identity, Kind: "changed", From: &FormulaVersion{Version: old.Version, Revision: old.Revision}, To: &FormulaVersion{Version: next.Version, Revision: next.Revision}})
			}
			from, to = from[1:], to[1:]
		}
	}
	return items
}
