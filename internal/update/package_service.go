package update

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-protocol/go/endpointupdate"
)

// PackageDownload is a validated immutable package stream. Size is copied
// from the verified signed manifest, never derived from a request header.
type PackageDownload struct {
	Body io.ReadCloser
	Size int64
}

// PackageService owns package custody without adding upload or download
// authority to the manifest-verification service.
type PackageService struct {
	pool     *pgxpool.Pool
	packages *PackageStore
}

func NewPackageService(pool *pgxpool.Pool, packages *PackageStore) *PackageService {
	return &PackageService{pool: pool, packages: packages}
}

// StorePackage accepts bytes only for an already verified release manifest.
// The upload lasts as long as its sender and the bucket take, so no transaction
// is open during it: the session and the manifest are checked before it and
// again with the metadata write. It publishes the immutable file before that
// write commits, so a failure can at most leave an inert, unreferenced blob.
func (service *PackageService) StorePackage(ctx context.Context, session auth.Session, manifestID string, source io.Reader) error {
	manifest, manifestOK := canonicalid.Parse(manifestID)
	if service == nil || service.pool == nil || service.packages == nil || ctx == nil || source == nil || !manifestOK {
		return ErrInvalidInput
	}
	var target uploadTarget
	if err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.Serializable}, func(tx pgx.Tx) error {
		var err error
		target, err = authorizeUpload(ctx, tx, session, manifest)
		return err
	}); err != nil {
		return mapStoreError(err)
	}
	if err := service.packages.Store(target.expected, source); err != nil {
		return mapStoreError(err)
	}
	if err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.Serializable}, func(tx pgx.Tx) error {
		current, err := authorizeUpload(ctx, tx, session, manifest)
		if err != nil {
			return err
		}
		if current != target {
			return ErrConflict
		}
		return recordPackage(ctx, tx, manifest, target)
	}); err != nil {
		return mapStoreError(err)
	}
	return nil
}

// uploadTarget is what a stored manifest says its package must be.
type uploadTarget struct {
	releaseID uuid.UUID
	variant   string
	expected  packageMaterial
}

// authorizeUpload checks the session's current authority and locks the
// manifest the upload is for.
func authorizeUpload(ctx context.Context, tx pgx.Tx, session auth.Session, manifest uuid.UUID) (uploadTarget, error) {
	now, err := databaseNow(ctx, tx)
	if err != nil {
		return uploadTarget{}, err
	}
	if _, err := authorizeFresh(ctx, tx, session, now, authz.EndpointUpdateManage); err != nil {
		return uploadTarget{}, err
	}
	var target uploadTarget
	var raw []byte
	err = tx.QueryRow(ctx, `SELECT release_id, endpoint_update_variant, signed_manifest
		FROM endpoint_update_release_manifests
		WHERE manifest_id = $1
		FOR UPDATE`, manifest).Scan(&target.releaseID, &target.variant, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return uploadTarget{}, ErrNotFound
	}
	if err != nil {
		return uploadTarget{}, ErrUnavailable
	}
	parsed, err := endpointupdate.DecodeManifestV1(raw)
	if err != nil || parsed.ManifestID != manifest.String() {
		return uploadTarget{}, ErrUnavailable
	}
	if target.expected, err = packageMaterialFromManifest(parsed); err != nil {
		return uploadTarget{}, ErrUnavailable
	}
	return target, nil
}

// recordPackage names the stored bytes as the manifest's package. A replay
// must match the row that is there.
func recordPackage(ctx context.Context, tx pgx.Tx, manifest uuid.UUID, target uploadTarget) error {
	signedSize := int64(target.expected.size) // #nosec G115 -- generated package maximum is below int64.
	if _, err := tx.Exec(ctx, `INSERT INTO endpoint_update_packages (
		release_id, manifest_id, endpoint_update_variant, package_sha256, signed_size
	) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (manifest_id) DO NOTHING`, target.releaseID, manifest, target.variant, target.expected.digest[:], signedSize); err != nil {
		return ErrUnavailable
	}
	var storedRelease uuid.UUID
	var storedVariant string
	var storedDigest []byte
	var storedSize int64
	if err := tx.QueryRow(ctx, `SELECT release_id, endpoint_update_variant, package_sha256, signed_size
		FROM endpoint_update_packages WHERE manifest_id = $1`, manifest).Scan(&storedRelease, &storedVariant, &storedDigest, &storedSize); err != nil {
		return ErrUnavailable
	}
	if storedRelease != target.releaseID || storedVariant != target.variant || storedSize < int64(endpointupdate.EndpointUpdateV1MinimumPackageSizeBytes) || uint64(storedSize) != target.expected.size || !equalDigest(storedDigest, target.expected.digest[:]) {
		return ErrConflict
	}
	if auth.RecordAgentResource(ctx, tx, manifest.String()) != nil {
		return ErrUnavailable
	}
	return nil
}

// OpenPackage reauthorizes the endpoint in a transaction and permits package
// bytes only for its exact nonterminal forward assignment or an active,
// verified rollback destination from that assignment.
func (service *PackageService) OpenPackage(ctx context.Context, digest endpoint.SessionTokenDigest, manifestID string) (PackageDownload, error) {
	manifest, manifestOK := canonicalid.Parse(manifestID)
	if service == nil || service.pool == nil || service.packages == nil || ctx == nil || !validDigest(digest) || !manifestOK {
		return PackageDownload{}, ErrUnauthorized
	}
	var material packageMaterial
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.Serializable}, func(tx pgx.Tx) error {
		authority, err := resolveUpdateAuthority(ctx, tx, digest)
		if err != nil {
			return err
		}
		deviceID, variant := authority.deviceID, authority.variant
		var assignmentRelease, assignmentManifest uuid.UUID
		var assignmentState string
		err = tx.QueryRow(ctx, `SELECT release_id, manifest_id, state
			FROM endpoint_update_assignments
			WHERE device_id = $1 AND endpoint_update_variant = $2
			ORDER BY updated_at DESC, release_id DESC
			LIMIT 1
			FOR UPDATE`, deviceID, variant).Scan(&assignmentRelease, &assignmentManifest, &assignmentState)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrForbidden
		}
		if err != nil {
			return ErrUnavailable
		}
		var packageDigest []byte
		var packageSize int64
		if assignmentManifest == manifest && (assignmentState == "assigned" || assignmentState == "staged") {
			err = tx.QueryRow(ctx, `SELECT package_sha256, signed_size
				FROM endpoint_update_packages
				WHERE release_id = $1 AND manifest_id = $2 AND endpoint_update_variant = $3`,
				assignmentRelease, assignmentManifest, variant).Scan(&packageDigest, &packageSize)
		} else if assignmentState == "assigned" || assignmentState == "staged" || assignmentState == "applied" {
			err = tx.QueryRow(ctx, `SELECT package.package_sha256, package.signed_size
				FROM endpoint_update_release_manifests AS source_manifest
				JOIN endpoint_update_rollback_directives AS directive
				  ON directive.from_manifest_digest = source_manifest.manifest_digest
				 AND directive.endpoint_update_variant = source_manifest.endpoint_update_variant
				JOIN endpoint_update_release_manifests AS destination_manifest
				  ON destination_manifest.manifest_digest = directive.to_manifest_digest
				 AND destination_manifest.endpoint_update_variant = source_manifest.endpoint_update_variant
				JOIN endpoint_update_packages AS package
				  ON package.release_id = destination_manifest.release_id
				 AND package.manifest_id = destination_manifest.manifest_id
				 AND package.endpoint_update_variant = destination_manifest.endpoint_update_variant
				WHERE source_manifest.release_id = $1
				  AND source_manifest.manifest_id = $2
				  AND source_manifest.endpoint_update_variant = $3
				  AND destination_manifest.manifest_id = $4
				  AND directive.issued_at <= clock_timestamp()
				  AND directive.expires_at > clock_timestamp()
				LIMIT 1`, assignmentRelease, assignmentManifest, variant, manifest).Scan(&packageDigest, &packageSize)
		} else {
			return ErrForbidden
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrForbidden
		}
		if err != nil || packageSize < int64(endpointupdate.EndpointUpdateV1MinimumPackageSizeBytes) || uint64(packageSize) > endpointupdate.EndpointUpdateV1MaximumPackageSizeBytes || len(packageDigest) != sha256.Size {
			return ErrUnavailable
		}
		copy(material.digest[:], packageDigest)
		material.size = uint64(packageSize)
		return nil
	})
	if err != nil {
		return PackageDownload{}, mapStoreError(err)
	}
	body, err := service.packages.Open(ctx, material)
	if err != nil {
		return PackageDownload{}, mapStoreError(err)
	}
	return PackageDownload{Body: body, Size: int64(material.size)}, nil // #nosec G115 -- generated package limit is below int64.
}
