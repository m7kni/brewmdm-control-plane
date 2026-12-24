package update

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceliveness"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
	"github.com/m7kni/brewmdm-control-plane/internal/updatevariant"
	"github.com/m7kni/brewmdm-protocol/go/endpointupdate"
)

const resolveRetryAttempts = 2

func (service *Service) Resolve(ctx context.Context, digest endpoint.SessionTokenDigest) (Resolution, error) {
	if service == nil || service.pool == nil || ctx == nil || !validDigest(digest) {
		return Resolution{}, ErrUnauthorized
	}
	for attempt := 0; attempt < resolveRetryAttempts; attempt++ {
		result := Resolution{PollAfterSeconds: service.limits.AssignmentPollIntervalFloorSeconds}
		err := service.resolveAttempt(ctx, digest, &result)
		if err == nil {
			return result, nil
		}
		if !resolveRetryableTransactionError(err) {
			return Resolution{}, mapStoreError(err)
		}
		if attempt+1 == resolveRetryAttempts {
			_ = obs.RecordEndpointUpdateResolveRetry(ctx, resolveRetryCause(err), true)
			return Resolution{}, &resolveRetryExhaustedError{cause: err}
		}
		_ = obs.RecordEndpointUpdateResolveRetry(ctx, resolveRetryCause(err), false)
		if err := waitForResolveRetry(ctx); err != nil {
			return Resolution{}, unavailableResolve("retry delay", err)
		}
	}
	return Resolution{}, ErrUnavailable
}

func (service *Service) resolveAttempt(ctx context.Context, digest endpoint.SessionTokenDigest, result *Resolution) error {
	return store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.Serializable}, func(tx pgx.Tx) error {
		authority, err := resolveUpdateAuthority(ctx, tx, digest)
		if err != nil {
			if errors.Is(err, ErrUnauthorized) {
				return ErrUnauthorized
			}
			return unavailableResolve("authority", err)
		}
		deviceID, ringText, variantText := authority.deviceID, authority.ring, authority.variant
		if _, err := deviceliveness.RecordAuthoritativeActivity(ctx, tx, deviceID.String()); err != nil {
			return ErrUnavailable
		}
		// Every release is a macOS package. A Linux device is offered none.
		switch err := targetplatform.RequireNoLinux(ctx, tx, []uuid.UUID{deviceID}); {
		case errors.Is(err, targetplatform.ErrLinux):
			return nil
		case err != nil:
			return unavailableResolve("platform", err)
		}
		ring := Ring(ringText)
		deviceVariant, variantOK := updatevariant.Parse(variantText)
		if !knownRing(ring) || !variantOK {
			return ErrUnavailable
		}
		var currentAssignmentRelease, currentAssignmentManifest uuid.UUID
		var currentAssignmentState string
		err = tx.QueryRow(ctx, `SELECT release_id, manifest_id, state
			FROM endpoint_update_assignments
			WHERE device_id = $1 AND endpoint_update_variant = $2
			ORDER BY updated_at DESC, release_id DESC
			LIMIT 1
			FOR UPDATE`, deviceID, deviceVariant).Scan(&currentAssignmentRelease, &currentAssignmentManifest, &currentAssignmentState)
		hasCurrentAssignment := err == nil
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return unavailableResolve("current assignment", err)
		}
		var rollback, rollbackDestinationManifest, rollbackPackageDigest []byte
		var rollbackDestinationManifestID uuid.UUID
		var rollbackSignedSize int64
		if hasCurrentAssignment && (currentAssignmentState == "assigned" || currentAssignmentState == "staged" || currentAssignmentState == "applied") {
			err = tx.QueryRow(ctx, `SELECT directive.signed_directive, destination_manifest.manifest_id,
				destination_manifest.signed_manifest, package.package_sha256, package.signed_size
			FROM endpoint_update_assignments AS assignment
			JOIN endpoint_update_release_manifests AS source_manifest ON source_manifest.manifest_id = assignment.manifest_id
			JOIN endpoint_update_rollback_directives AS directive ON directive.from_manifest_digest = source_manifest.manifest_digest
			JOIN endpoint_update_release_manifests AS destination_manifest ON destination_manifest.manifest_digest = directive.to_manifest_digest AND destination_manifest.endpoint_update_variant = assignment.endpoint_update_variant
			JOIN endpoint_update_packages AS package
			  ON package.release_id = destination_manifest.release_id
			 AND package.manifest_id = destination_manifest.manifest_id
			 AND package.endpoint_update_variant = destination_manifest.endpoint_update_variant
			WHERE assignment.release_id = $1
			  AND assignment.device_id = $2
			  AND assignment.manifest_id = $3
			  AND assignment.endpoint_update_variant = $4
			  AND directive.endpoint_update_variant = assignment.endpoint_update_variant
			  AND assignment.state = $5
			  AND directive.issued_at <= clock_timestamp()
			  AND directive.expires_at > clock_timestamp()
			LIMIT 1
			FOR UPDATE OF assignment, directive`, currentAssignmentRelease, deviceID, currentAssignmentManifest, deviceVariant, currentAssignmentState).Scan(
				&rollback, &rollbackDestinationManifestID, &rollbackDestinationManifest, &rollbackPackageDigest, &rollbackSignedSize,
			)
		} else {
			err = pgx.ErrNoRows
		}
		if err == nil {
			if !manifestMatchesPackageMetadata(rollbackDestinationManifest, rollbackDestinationManifestID, rollbackPackageDigest, rollbackSignedSize) {
				return ErrUnavailable
			}
			result.RollbackDirective = append(SignedRollbackDirective(nil), rollback...)
			result.RollbackDestinationManifest = append(SignedManifest(nil), rollbackDestinationManifest...)
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return unavailableResolve("rollback assignment", err)
		}
		if len(rollback) != 0 || len(rollbackDestinationManifest) != 0 {
			return ErrUnavailable
		}
		var releaseID uuid.UUID
		var manifestID uuid.UUID
		var releaseVersion string
		var manifest, packageDigest []byte
		var signedSize int64
		err = tx.QueryRow(ctx, `SELECT release.id, release.release_version, manifest.manifest_id,
				manifest.signed_manifest, package.package_sha256, package.signed_size
			FROM endpoint_update_releases AS release
			JOIN endpoint_update_rollout_rings AS rollout ON rollout.release_id = release.id AND rollout.ring = $1
			JOIN endpoint_update_release_manifests AS manifest ON manifest.release_id = release.id AND manifest.ring = rollout.ring
			JOIN endpoint_update_packages AS package
			  ON package.release_id = manifest.release_id
			 AND package.manifest_id = manifest.manifest_id
			 AND package.endpoint_update_variant = manifest.endpoint_update_variant
			WHERE rollout.state = 'active'
			  AND release.endpoint_update_variant = $2
			  AND manifest.endpoint_update_variant = release.endpoint_update_variant
			ORDER BY release.created_at DESC, release.id DESC
			LIMIT 1
			FOR UPDATE OF rollout`, ring, deviceVariant).Scan(&releaseID, &releaseVersion, &manifestID, &manifest, &packageDigest, &signedSize)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return unavailableResolve("active rollout", err)
		}
		if releaseVersion == "" || !manifestMatchesPackageMetadata(manifest, manifestID, packageDigest, signedSize) {
			return ErrUnavailable
		}
		rolloutRelease, err := pgRollout(ctx, tx, releaseID, false)
		if err != nil {
			return err
		}
		var currentVersion string
		err = tx.QueryRow(ctx, `SELECT observation.agent_version
			FROM device_homebrew_inventory_heads AS head
			JOIN homebrew_inventory_observations AS observation
			  ON observation.device_id = head.device_id AND observation.observation_id = head.observation_id
			WHERE head.device_id = $1`, deviceID).Scan(&currentVersion)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return unavailableResolve("inventory head", err)
		}
		// Read the assignment's state before anything else, because the primary
		// key is (release_id, device_id): if one exists in a terminal state and
		// this falls through to the assign path, the insert collides rather
		// than reassigning. Serving a terminal assignment as work to do is the
		// other half of the same defect -- OpenPackage refuses that manifest's
		// package for any state but assigned or staged, and terminal cleanup has
		// already discarded the endpoint's staged copy, so the device downloads
		// and is refused on every poll forever. See control-plane#56.
		var existingState string
		err = tx.QueryRow(ctx, `SELECT state FROM endpoint_update_assignments
			WHERE release_id = $1 AND device_id = $2 AND ring = $3 AND endpoint_update_variant = $4
			FOR UPDATE`, releaseID, deviceID, ring, deviceVariant).Scan(&existingState)
		switch {
		case err == nil && (existingState == "applied" || existingState == "failed"):
			// Terminal. There is nothing left to stage for this release, and a
			// rollback out of it is resolved earlier, above.
			return nil
		case err == nil, errors.Is(err, pgx.ErrNoRows):
		default:
			return unavailableResolve("release assignment", err)
		}
		var existingManifest, existingPackageDigest []byte
		var existingManifestID uuid.UUID
		var existingSignedSize int64
		err = tx.QueryRow(ctx, `SELECT stored.manifest_id, stored.signed_manifest,
				package.package_sha256, package.signed_size
			FROM endpoint_update_assignments AS assignment
			JOIN endpoint_update_release_manifests AS stored ON stored.manifest_id = assignment.manifest_id
			JOIN endpoint_update_packages AS package
			  ON package.release_id = assignment.release_id
			 AND package.manifest_id = assignment.manifest_id
			 AND package.endpoint_update_variant = assignment.endpoint_update_variant
			WHERE assignment.release_id = $1 AND assignment.device_id = $2 AND assignment.ring = $3
			  AND assignment.endpoint_update_variant = $4 AND stored.endpoint_update_variant = assignment.endpoint_update_variant
			  AND assignment.state IN ('assigned', 'staged')`, releaseID, deviceID, ring, deviceVariant).Scan(
			&existingManifestID, &existingManifest, &existingPackageDigest, &existingSignedSize,
		)
		if err == nil {
			if !manifestMatchesPackageMetadata(existingManifest, existingManifestID, existingPackageDigest, existingSignedSize) {
				return ErrUnavailable
			}
			result.Manifest = append(SignedManifest(nil), existingManifest...)
			result.Assigned = true
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return unavailableResolve("existing assignment", err)
		}
		var unresolved uint64
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM endpoint_update_assignments WHERE release_id = $1 AND ring = $2 AND state IN ('assigned', 'staged')`, releaseID, ring).Scan(&unresolved); err != nil {
			return unavailableResolve("assignment count", err)
		}
		manifests := RingManifests{}
		switch ring {
		case RingCanary:
			manifests.Canary = manifest
		case RingEarly:
			manifests.Early = manifest
		case RingBroad:
			manifests.Broad = manifest
		}
		assignment, assigned, err := ResolveAssignment(AssignmentInput{
			Rollout: rolloutRelease.Rollout, DeviceRing: ring, CurrentVersion: currentVersion,
			DeviceVariant: deviceVariant, ReleaseVariant: rolloutRelease.Variant,
			ReleaseVersion: releaseVersion, Manifests: manifests, UnresolvedAssignments: unresolved, Limits: service.limits,
		})
		if err != nil {
			return ErrUnavailable
		}
		if !assigned {
			return nil
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return unavailableResolve("database time", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO endpoint_update_assignments (release_id, device_id, ring, manifest_id, endpoint_update_variant, state, assigned_at, updated_at) VALUES ($1, $2, $3, $4, $5, 'assigned', $6, $6)`, releaseID, deviceID, ring, manifestID, deviceVariant, now); err != nil {
			return resolveAssignmentInsertError(err)
		}
		result.Manifest = assignment.Manifest
		result.Assigned = true
		return nil
	})
}

type resolveUnavailableError struct {
	stage string
	cause error
}

func (err *resolveUnavailableError) Error() string {
	return fmt.Sprintf("%s: %s", ErrUnavailable, err.stage)
}

func (err *resolveUnavailableError) Unwrap() []error {
	if err.cause == nil {
		return []error{ErrUnavailable}
	}
	return []error{ErrUnavailable, err.cause}
}

func unavailableResolve(stage string, cause error) error {
	return &resolveUnavailableError{stage: stage, cause: cause}
}

type resolveRetryExhaustedError struct{ cause error }

func (err *resolveRetryExhaustedError) Error() string {
	return "endpoint update resolve serialization retry budget exhausted"
}

func (err *resolveRetryExhaustedError) Unwrap() []error {
	return []error{ErrUnavailable, err.cause}
}

func resolveRetryableTransactionError(err error) bool {
	var postgresError *pgconn.PgError
	return errors.As(err, &postgresError) && (postgresError.Code == "40001" || postgresError.Code == "40P01")
}

func resolveRetryCause(err error) obs.EndpointUpdateResolveRetryCause {
	var postgresError *pgconn.PgError
	if errors.As(err, &postgresError) && postgresError.Code == "40P01" {
		return obs.EndpointUpdateResolveRetryDeadlock
	}
	return obs.EndpointUpdateResolveRetrySerialization
}

func resolveAssignmentInsertError(err error) error {
	var postgresError *pgconn.PgError
	if errors.As(err, &postgresError) && postgresError.Code == "23505" {
		return ErrConflict
	}
	return unavailableResolve("create assignment", err)
}

func waitForResolveRetry(ctx context.Context) error {
	var random [1]byte
	delay := 5 * time.Millisecond
	if _, err := rand.Read(random[:]); err == nil {
		delay += time.Duration(random[0]%6) * time.Millisecond
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func manifestMatchesPackageMetadata(raw []byte, manifestID uuid.UUID, packageDigest []byte, signedSize int64) bool {
	manifest, err := endpointupdate.DecodeManifestV1(raw)
	if err != nil || manifest.ManifestID != manifestID.String() || signedSize < 0 {
		return false
	}
	expected, err := packageMaterialFromManifest(manifest)
	return err == nil && uint64(signedSize) == expected.size && equalDigest(packageDigest, expected.digest[:])
}
