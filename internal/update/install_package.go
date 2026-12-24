package update

import (
	"context"
	"crypto/sha256"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-protocol/go/endpointupdate"
)

// InstallPackage is the agent package a newly enrolled Mac installs: the bytes
// of a release an Owner is rolling out, under the manifest digest they were
// verified against.
type InstallPackage struct {
	Version string
	Variant string
	SHA256  [sha256.Size]byte
	Size    int64
}

func (value InstallPackage) material() packageMaterial {
	return packageMaterial{digest: value.SHA256, size: uint64(value.Size)} // #nosec G115 -- bounded by the manifest limits when read.
}

// InstallPackage answers the release package a person may install from the
// enrolment page. It prefers the production variant, then the widest ring a
// release has reached, then the newest release; a halted release is never
// offered. ErrNotFound means no release has a stored package.
func (service *PackageService) InstallPackage(ctx context.Context) (InstallPackage, error) {
	if service == nil || service.pool == nil {
		return InstallPackage{}, ErrUnavailable
	}
	return service.installPackage(ctx, service.pool)
}

// InstallPackageInTx uses the caller's transaction while it holds current
// enrolment authority. It does not take a second pool connection.
func (service *PackageService) InstallPackageInTx(ctx context.Context, tx pgx.Tx) (InstallPackage, error) {
	return service.installPackage(ctx, tx)
}

func (service *PackageService) installPackage(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) (InstallPackage, error) {
	if service == nil || service.packages == nil || ctx == nil || db == nil {
		return InstallPackage{}, ErrUnavailable
	}
	var result InstallPackage
	var digest []byte
	err := db.QueryRow(ctx, `SELECT release.release_version, package.endpoint_update_variant, package.package_sha256, package.signed_size
		FROM endpoint_update_packages AS package
		JOIN endpoint_update_releases AS release ON release.id = package.release_id
		JOIN endpoint_update_release_manifests AS manifest ON manifest.manifest_id = package.manifest_id AND manifest.release_id = package.release_id
		JOIN endpoint_update_rollout_rings AS ring ON ring.release_id = release.id AND ring.ring = manifest.ring
		WHERE release.halted_at IS NULL AND ring.state IN ('active', 'complete')
		ORDER BY package.endpoint_update_variant = 'production' DESC,
			CASE manifest.ring WHEN 'broad' THEN 3 WHEN 'early' THEN 2 ELSE 1 END DESC,
			release.created_at DESC, release.id DESC
		LIMIT 1`).Scan(&result.Version, &result.Variant, &digest, &result.Size)
	if errors.Is(err, pgx.ErrNoRows) {
		return InstallPackage{}, ErrNotFound
	}
	if err != nil || result.Size < int64(endpointupdate.EndpointUpdateV1MinimumPackageSizeBytes) || uint64(result.Size) > endpointupdate.EndpointUpdateV1MaximumPackageSizeBytes || len(digest) != sha256.Size {
		return InstallPackage{}, ErrUnavailable
	}
	copy(result.SHA256[:], digest)
	return result, nil
}

// OpenInstallPackage opens the bytes of a package InstallPackage chose. It can
// wait minutes for the bucket, so call it with no transaction open. The caller
// owns the returned stream.
func (service *PackageService) OpenInstallPackage(ctx context.Context, chosen InstallPackage) (PackageDownload, error) {
	if service == nil || service.packages == nil || ctx == nil {
		return PackageDownload{}, ErrUnavailable
	}
	body, err := service.packages.Open(ctx, chosen.material())
	if err != nil {
		return PackageDownload{}, mapStoreError(err)
	}
	return PackageDownload{Body: body, Size: chosen.Size}, nil
}
