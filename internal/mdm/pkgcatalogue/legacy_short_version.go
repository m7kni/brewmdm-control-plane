package pkgcatalogue

import (
	"bytes"
	"context"
	"crypto/sha256"
	"os"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

type legacyRevision struct {
	ID                     uuid.UUID
	Digest                 []byte
	Size                   int64
	Verified               time.Time
	Team                   string
	Leaf                   []byte
	Bundle, Field, Version string
}

// openRevisionObject shares the digest-checked file with the legacy metadata
// reader. Verify uses ReadAt, so the download still starts at byte zero.
func (s *Service) openRevisionObject(ctx context.Context, item, revision uuid.UUID, digest [sha256.Size]byte, size int64) (*os.File, error) {
	file, err := s.store.open(ctx, digest, size)
	if err != nil {
		return nil, err
	}
	if revision == uuid.Nil {
		return file, nil
	}
	if err := s.fillShortVersions(ctx, s.pool, item, revision, file); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

// A Mac may already have a package it never downloaded from this server. Read
// all approved builds of the item before comparing inventory: two builds may
// share a short version, in which case the list alone proves neither.
func (s *Service) prepareBuilds(ctx context.Context, tx pgx.Tx, item catalogueItem) error {
	if item.retired || item.versionField != flatpkg.BundleVersionField || s.store == nil {
		return nil
	}
	return s.fillShortVersions(ctx, tx, item.id, uuid.Nil, nil)
}

func (s *Service) fillShortVersions(ctx context.Context, db mdmdb.DBTX, item, revision uuid.UUID, opened *os.File) error {
	rows, err := db.Query(ctx, `SELECT r.id,r.package_sha256,r.package_size,r.verified_at,r.signer_team_id,r.signer_leaf_sha256,
 i.target_bundle_identifier,i.target_version_field,r.target_version
 FROM mdm_package_catalogue_revisions r JOIN mdm_package_catalogue_items i ON i.id=r.item_id
 WHERE i.id=$1 AND i.retired_at IS NULL AND i.delivery_route<>'definitions'
 AND r.retired_at IS NULL AND r.definition_files IS NULL AND r.target_short_version IS NULL
 AND (r.id=$2 OR ($2::uuid IS NULL AND r.approved_at IS NOT NULL)) ORDER BY r.id`, item, pgconv.ZeroToNullUUID(revision))
	if err != nil {
		return err
	}
	missing, err := pgx.CollectRows(rows, pgx.RowToStructByPos[legacyRevision])
	if err != nil {
		return err
	}
	for _, r := range missing {
		short := s.storedShortVersion(ctx, r, opened)
		if short == "" {
			continue
		}
		if _, err := db.Exec(ctx, `UPDATE mdm_package_catalogue_revisions r SET target_short_version=$2
 WHERE r.id=$1 AND r.target_short_version IS NULL AND r.retired_at IS NULL
 AND EXISTS (SELECT 1 FROM mdm_package_catalogue_items WHERE id=r.item_id AND retired_at IS NULL FOR SHARE)`, r.ID, short); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) storedShortVersion(ctx context.Context, r legacyRevision, file *os.File) string {
	if len(r.Digest) != sha256.Size {
		return ""
	}
	if file == nil {
		var err error
		file, err = s.store.open(ctx, [sha256.Size]byte(r.Digest), r.Size)
		if err != nil {
			return ""
		}
		defer func() { _ = file.Close() }()
	}
	// Replay verification at admission time against the recorded signer, not
	// today's list of publishers. This cannot admit or approve a package.
	policy := s.policy
	policy.Teams = map[string]bool{r.Team: true}
	target := flatpkg.Target{BundleIdentifier: r.Bundle, VersionField: r.Field}
	v, err := flatpkg.Verify(file, r.Size, policy, target, r.Verified)
	if err != nil || v.TargetVersion != r.Version || !bytes.Equal(v.SignerLeafSHA256[:], r.Leaf) {
		return ""
	}
	return v.TargetShortVersion
}
