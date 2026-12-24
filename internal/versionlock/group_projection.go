package versionlock

import (
	"bytes"
	"context"
	"encoding/hex"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// GroupProjection is advisory intent, not evidence of issuance or application.
// Only an evaluated GroupNone represents absence. The zero value cannot withdraw.
type GroupProjection struct {
	State          GroupProjectionState
	ManifestDigest string
	SnapshotID     string
}

// GroupProjectionState distinguishes a conflict from a withdrawal.
type GroupProjectionState string

const (
	GroupNone     GroupProjectionState = "none"
	GroupAssigned GroupProjectionState = "assigned"
	GroupConflict GroupProjectionState = "conflict"
)

// ResolveGroupProjection evaluates the current committed memberships in one
// statement in the caller's policy transaction. It never consults a previous
// assignment: otherwise that assignment could mask a subsequent withdrawal.
// A lock already in place outlives an edit to its Brewfile: SetGroupLock refuses
// a stale manifest, and the manifest is checked against its own recorded source.
// Missing or corrupt evidence is unavailable, never an absent lock.
func ResolveGroupProjection(ctx context.Context, tx pgx.Tx, endpoint uuid.UUID) (GroupProjection, error) {
	if tx == nil || endpoint == uuid.Nil {
		return GroupProjection{}, ErrUnavailable
	}
	rows, err := groupProjectionRows(ctx, tx, endpoint)
	if err != nil {
		return GroupProjection{}, ErrUnavailable
	}
	defer rows.Close()
	var result GroupProjection
	for rows.Next() {
		var digest, source, document []byte
		var id *uuid.UUID
		var snapshot *string
		if rows.Scan(&digest, &id, &source, &snapshot, &document) != nil {
			return GroupProjection{}, ErrUnavailable
		}
		if digest == nil {
			result = GroupProjection{State: GroupNone}
			continue
		}
		// Validate even the last contributor to a conflict. Missing or corrupt
		// coordinates are not a valid conflict, nor permission to pick a winner.
		if id == nil || snapshot == nil {
			return GroupProjection{}, ErrUnavailable
		}
		if _, err := checkedManifest(document, digest, *id, source, *snapshot); err != nil {
			return GroupProjection{}, err
		}
		if result.State == "" {
			result = GroupProjection{State: GroupAssigned, ManifestDigest: hex.EncodeToString(digest), SnapshotID: *snapshot}
		} else {
			result = GroupProjection{State: GroupConflict}
		}
	}
	if rows.Err() != nil || result.State == "" {
		return GroupProjection{}, ErrUnavailable
	}
	return result, nil
}

// Compare with the immutable source at generation, not today's editable Brewfile.
func checkedManifest(document, digest []byte, id uuid.UUID, source []byte, snapshot string) (Manifest, error) {
	manifest, err := DecodeManifest(document)
	if err != nil || manifest.ManifestID != id.String() || manifest.BrewfileSourceDigest != hex.EncodeToString(source) || manifest.Snapshot.ID != snapshot {
		return Manifest{}, ErrUnavailable
	}
	canonical, actual, err := CanonicalManifest(manifest)
	if err != nil || actual != hex.EncodeToString(digest) || !bytes.Equal(canonical, document) {
		return Manifest{}, ErrUnavailable
	}
	return manifest, nil
}
