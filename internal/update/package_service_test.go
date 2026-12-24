package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/endpointupdate"
)

func TestPackageServiceAuthorizesExactUploadAndRejectsMismatches(t *testing.T) {
	t.Parallel()
	harness := startEndpointUpdateServiceSchema(t)
	ctx := context.Background()
	owner := seedUpdateHumanSession(ctx, t, harness, authz.Owner)
	operator := seedUpdateHumanSession(ctx, t, harness, authz.Operator)
	contents := []byte("package custody upload")
	manifests := packageManifests(t, "7.0.0", contents)
	rollouts := NewService(harness.ApplicationPool(), audit.NewPostgresAppender(), acceptUpdateManifest, acceptUpdateRollback)
	release, err := rollouts.CreateRelease(ctx, owner, VariantTest, manifests)
	if err != nil {
		t.Fatalf("create release: %v", err)
	}
	_ = release
	packages := newTestPackageService(t, harness)
	manifest := packageManifest(t, manifests.Canary)
	if err := packages.StorePackage(ctx, operator, manifest.ManifestID, bytes.NewReader(contents)); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator upload error = %v, want %v", err, ErrForbidden)
	}
	if err := packages.StorePackage(ctx, owner, manifest.ManifestID, bytes.NewReader(contents)); err != nil {
		t.Fatalf("upload package: %v", err)
	}
	if err := packages.StorePackage(ctx, owner, manifest.ManifestID, bytes.NewReader(contents)); err != nil {
		t.Fatalf("identical upload replay: %v", err)
	}
	conflictingDigest := sha256.Sum256([]byte("conflicting package metadata"))
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE endpoint_update_packages SET package_sha256 = $2 WHERE manifest_id = $1`, manifest.ManifestID, conflictingDigest[:]); err != nil {
		t.Fatalf("seed conflicting metadata replay: %v", err)
	}
	if err := packages.StorePackage(ctx, owner, manifest.ManifestID, bytes.NewReader(contents)); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflicting metadata replay error = %v, want %v", err, ErrConflict)
	}
	if err := packages.StorePackage(ctx, owner, manifest.ManifestID, bytes.NewReader(append(contents, 'x'))); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("conflicting upload replay error = %v, want %v", err, ErrInvalidInput)
	}
	var rows int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM endpoint_update_packages WHERE manifest_id = $1`, manifest.ManifestID).Scan(&rows); err != nil {
		t.Fatalf("read package metadata: %v", err)
	}
	if rows != 1 {
		t.Fatalf("package metadata rows = %d, want 1", rows)
	}
}

func TestPackageServiceAuthorizesForwardAndRollbackDownloads(t *testing.T) {
	t.Parallel()
	harness := startEndpointUpdateServiceSchema(t)
	ctx := context.Background()
	owner := seedUpdateHumanSession(ctx, t, harness, authz.Owner)
	device := seedUpdateDevice(ctx, t, harness)
	forwardContents := []byte("forward package")
	rollbackContents := []byte("rollback package")
	manifests := packageManifestsWithContents(t, "7.1.0", forwardContents, rollbackContents, []byte("broad package"))
	rollouts := NewService(harness.ApplicationPool(), audit.NewPostgresAppender(), acceptUpdateManifest, acceptUpdateRollback)
	release, err := rollouts.CreateRelease(ctx, owner, VariantTest, manifests)
	if err != nil {
		t.Fatalf("create release: %v", err)
	}
	if err := rollouts.AssignRing(ctx, owner, device.id, RingCanary); err != nil {
		t.Fatalf("assign canary ring: %v", err)
	}
	packages := newTestPackageService(t, harness)
	canary := packageManifest(t, manifests.Canary)
	early := packageManifest(t, manifests.Early)
	if err := packages.StorePackage(ctx, owner, canary.ManifestID, bytes.NewReader(forwardContents)); err != nil {
		t.Fatalf("store forward package: %v", err)
	}
	if _, err := rollouts.Resolve(ctx, endpoint.SessionTokenDigest(device.tokenDigest)); err != nil {
		t.Fatalf("create forward assignment: %v", err)
	}
	if err := packages.StorePackage(ctx, owner, early.ManifestID, bytes.NewReader(rollbackContents)); err != nil {
		t.Fatalf("store rollback package: %v", err)
	}
	forward, err := packages.OpenPackage(ctx, endpoint.SessionTokenDigest(device.tokenDigest), canary.ManifestID)
	if err != nil {
		t.Fatalf("open forward package: %v", err)
	}
	assertPackageDownload(t, forward, forwardContents)
	if _, err := packages.OpenPackage(ctx, endpoint.SessionTokenDigest(device.tokenDigest), early.ManifestID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("unoffered rollback destination error = %v, want %v", err, ErrForbidden)
	}
	if err := rollouts.StoreRollbackDirective(ctx, owner, updateRollbackDirective(t, updateManifestDigest(t, manifests.Canary), updateManifestDigest(t, manifests.Early))); err != nil {
		t.Fatalf("store rollback directive: %v", err)
	}
	rollback, err := packages.OpenPackage(ctx, endpoint.SessionTokenDigest(device.tokenDigest), early.ManifestID)
	if err != nil {
		t.Fatalf("open rollback package: %v", err)
	}
	assertPackageDownload(t, rollback, rollbackContents)
	if _, err := packages.OpenPackage(ctx, endpoint.SessionTokenDigest([]byte(uuid.NewString())), canary.ManifestID); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("invalid device session error = %v, want %v", err, ErrUnauthorized)
	}
	_ = release
}

func TestPackageServiceRejectsPackagesFromSupersededAssignments(t *testing.T) {
	t.Parallel()
	harness := startEndpointUpdateServiceSchema(t)
	ctx := context.Background()
	owner := seedUpdateHumanSession(ctx, t, harness, authz.Owner)
	device := seedUpdateDevice(ctx, t, harness)
	rollouts := NewService(harness.ApplicationPool(), audit.NewPostgresAppender(), acceptUpdateManifest, acceptUpdateRollback)
	packages := newTestPackageService(t, harness)

	oldForward := []byte("superseded forward package")
	oldRollback := []byte("superseded rollback package")
	oldManifests := packageManifestsWithContents(t, "7.2.0", oldForward, oldRollback, []byte("old broad package"))
	oldRelease, err := rollouts.CreateRelease(ctx, owner, VariantTest, oldManifests)
	if err != nil {
		t.Fatalf("create old release: %v", err)
	}
	if err := rollouts.AssignRing(ctx, owner, device.id, RingCanary); err != nil {
		t.Fatalf("assign canary ring: %v", err)
	}
	oldCanary := packageManifest(t, oldManifests.Canary)
	oldEarly := packageManifest(t, oldManifests.Early)
	if err := packages.StorePackage(ctx, owner, oldCanary.ManifestID, bytes.NewReader(oldForward)); err != nil {
		t.Fatalf("store old forward package: %v", err)
	}
	if err := packages.StorePackage(ctx, owner, oldEarly.ManifestID, bytes.NewReader(oldRollback)); err != nil {
		t.Fatalf("store old rollback package: %v", err)
	}
	if _, err := rollouts.Resolve(ctx, endpoint.SessionTokenDigest(device.tokenDigest)); err != nil {
		t.Fatalf("create old assignment: %v", err)
	}
	if err := rollouts.StoreRollbackDirective(ctx, owner, updateRollbackDirective(t, updateManifestDigest(t, oldManifests.Canary), updateManifestDigest(t, oldManifests.Early))); err != nil {
		t.Fatalf("store old rollback directive: %v", err)
	}
	if _, err := rollouts.Halt(ctx, owner, oldRelease.ID); err != nil {
		t.Fatalf("halt old release: %v", err)
	}

	currentContents := []byte("current forward package")
	currentManifests := packageManifests(t, "7.3.0", currentContents)
	currentRelease, err := rollouts.CreateRelease(ctx, owner, VariantTest, currentManifests)
	if err != nil {
		t.Fatalf("create current release: %v", err)
	}
	currentCanary := packageManifest(t, currentManifests.Canary)
	if err := packages.StorePackage(ctx, owner, currentCanary.ManifestID, bytes.NewReader(currentContents)); err != nil {
		t.Fatalf("store current forward package: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO endpoint_update_assignments (
		release_id, device_id, ring, manifest_id, endpoint_update_variant, state, assigned_at, updated_at
	) VALUES ($1, $2, 'canary', $3, $4, 'assigned', clock_timestamp(), clock_timestamp() + interval '1 second')`,
		currentRelease.ID, device.id, currentCanary.ManifestID, VariantTest); err != nil {
		t.Fatalf("seed current assignment: %v", err)
	}

	for name, manifestID := range map[string]string{"forward": oldCanary.ManifestID, "rollback": oldEarly.ManifestID} {
		if _, err := packages.OpenPackage(ctx, endpoint.SessionTokenDigest(device.tokenDigest), manifestID); !errors.Is(err, ErrForbidden) {
			t.Fatalf("superseded %s package error = %v, want %v", name, err, ErrForbidden)
		}
	}
	current, err := packages.OpenPackage(ctx, endpoint.SessionTokenDigest(device.tokenDigest), currentCanary.ManifestID)
	if err != nil {
		t.Fatalf("open current package: %v", err)
	}
	assertPackageDownload(t, current, currentContents)
}

func newTestPackageService(t *testing.T, harness *testdb.Harness) *PackageService {
	t.Helper()
	store, err := NewPackageStore(t.TempDir())
	if err != nil {
		t.Fatalf("new package store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return NewPackageService(harness.ApplicationPool(), store)
}

func assertPackageDownload(t *testing.T, download PackageDownload, want []byte) {
	t.Helper()
	got, readErr := io.ReadAll(download.Body)
	closeErr := download.Body.Close()
	if readErr != nil || closeErr != nil || !bytes.Equal(got, want) || download.Size != int64(len(want)) {
		t.Fatalf("download = bytes %q size %d read=%v close=%v", got, download.Size, readErr, closeErr)
	}
}

func packageManifests(t *testing.T, version string, contents []byte) RingManifests {
	t.Helper()
	return packageManifestsWithContents(t, version, contents, contents, contents)
}

func packageManifestsWithContents(t *testing.T, version string, canary, early, broad []byte) RingManifests {
	t.Helper()
	return RingManifests{
		Canary: packageUpdateManifest(t, version, RingCanary, canary),
		Early:  packageUpdateManifest(t, version, RingEarly, early),
		Broad:  packageUpdateManifest(t, version, RingBroad, broad),
	}
}

func packageUpdateManifest(t *testing.T, version string, ring Ring, contents []byte) SignedManifest {
	t.Helper()
	digest := sha256.Sum256(contents)
	now := time.Now().UTC()
	raw, err := json.Marshal(endpointupdate.ManifestV1{
		SchemaID:                "urn:brewmdm:protocol:endpoint-update-manifest:v1",
		ProtocolVersion:         uint8(endpointupdate.EndpointUpdateV1ProtocolVersion),
		ManifestID:              uuid.NewString(),
		ProjectTrustRootID:      endpointupdate.ProjectReleaseTestTrustRootIDV1,
		PackageIdentifier:       "dev.brewmdm.agent",
		DeveloperTeamIdentifier: "BREWMDM001",
		ReleaseVersion:          version,
		PackageSizeBytes:        uint64(len(contents)),
		PackageSHA256:           base64.RawURLEncoding.EncodeToString(digest[:]),
		Compatibility: endpointupdate.CompatibilityV1{
			MinimumAgentVersion: "0.1.0", MaximumAgentVersion: "9.9.9", MinimumMacOSVersion: "13.0", MaximumMacOSVersion: "99.0",
		},
		Channel: endpointupdate.ChannelV1Stable, RolloutRing: endpointupdate.RolloutRingV1(ring),
		IssuedAt: uint64(now.Add(-time.Minute).Unix()), ExpiresAt: uint64(now.Add(time.Hour).Unix()), // #nosec G115 -- fixed contemporary test time.
		Signature: base64.RawURLEncoding.EncodeToString(make([]byte, endpointupdate.EndpointUpdateV1SignatureBytes)),
	})
	if err != nil {
		t.Fatalf("encode %s manifest: %v", ring, err)
	}
	return SignedManifest(raw)
}

func packageManifest(t *testing.T, raw SignedManifest) endpointupdate.ManifestV1 {
	t.Helper()
	manifest, err := endpointupdate.DecodeManifestV1(raw)
	if err != nil {
		t.Fatalf("decode package manifest: %v", err)
	}
	return manifest
}
