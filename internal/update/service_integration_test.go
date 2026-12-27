package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceliveness"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/endpointupdate"
)

func TestServiceAssignRingRequiresFreshAuthorityAndAppendsAuditAtomically(t *testing.T) {
	t.Parallel()
	harness := startEndpointUpdateServiceSchema(t)
	ctx := context.Background()

	owner := seedUpdateHumanSession(ctx, t, harness, authz.Owner)
	operator := seedUpdateHumanSession(ctx, t, harness, authz.Operator)
	device := seedUpdateDevice(ctx, t, harness)
	appender := &updateAuditAppender{delegate: audit.NewPostgresAppender()}
	service := NewService(harness.ApplicationPool(), appender, acceptUpdateManifest, acceptUpdateRollback)

	if err := service.AssignRing(ctx, owner, device.id, RingEarly); err != nil {
		t.Fatalf("assign owner ring: %v (audit invoked=%t error=%v)", err, appender.invoked, appender.err)
	}
	if err := service.AssignRing(ctx, operator, device.id, RingBroad); !errors.Is(err, ErrForbidden) {
		t.Fatalf("assign operator ring error = %v, want %v", err, ErrForbidden)
	}

	var ring, eventType, actorID, subjectID, auditRing string
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT endpoint_record.update_ring, audit_event.event_type, audit_event.actor_user_id::text,
		       audit_event.subject_id::text, audit_event.data->>'ring'
		FROM managed_endpoints AS endpoint_record
		JOIN audit_events AS audit_event ON audit_event.subject_id = endpoint_record.id
		WHERE endpoint_record.id = $1`, device.id).Scan(&ring, &eventType, &actorID, &subjectID, &auditRing); err != nil {
		t.Fatalf("read assignment and audit: %v", err)
	}
	if ring != string(RingEarly) || eventType != "device.update-ring.assigned" || actorID != owner.UserID || subjectID != device.id || auditRing != string(RingEarly) {
		t.Fatalf("assignment/audit = ring=%q type=%q actor=%q subject=%q auditRing=%q", ring, eventType, actorID, subjectID, auditRing)
	}
}

func TestServiceCreatesPromotesAndAutomaticallyHaltsVerifiedRelease(t *testing.T) {
	t.Parallel()
	harness := startEndpointUpdateServiceSchema(t)
	ctx := context.Background()

	owner := seedUpdateHumanSession(ctx, t, harness, authz.Owner)
	failedDevice := seedUpdateDevice(ctx, t, harness)
	mismatchedDevice := seedUpdateDevice(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender(), acceptUpdateManifest, acceptUpdateRollback)
	manifests := updateManifests(t, "1.2.3")

	release, err := service.CreateRelease(ctx, owner, VariantTest, manifests)
	if err != nil {
		t.Fatalf("create release: %v", err)
	}
	if release.Version != "1.2.3" || release.Rollout.Rings != (RingStates{Canary: StateActive, Early: StatePending, Broad: StatePending}) {
		t.Fatalf("created release = %#v", release)
	}
	promoted, err := service.Promote(ctx, owner, release.ID)
	if err != nil {
		t.Fatalf("promote release: %v", err)
	}
	if promoted.Rollout.Rings != (RingStates{Canary: StateComplete, Early: StateActive, Broad: StatePending}) {
		t.Fatalf("promoted rollout = %#v", promoted.Rollout)
	}
	for range []Ring{RingEarly, RingBroad} {
		if _, err := service.Promote(ctx, owner, release.ID); err != nil {
			t.Fatalf("complete promoted release: %v", err)
		}
	}

	automatic := updateManifests(t, "2.0.0")
	automaticRelease, err := service.CreateRelease(ctx, owner, VariantTest, automatic)
	if err != nil {
		t.Fatalf("create automatic-halt release: %v", err)
	}
	var canaryManifestID string
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT manifest_id::text FROM endpoint_update_release_manifests
		WHERE release_id = $1 AND ring = $2`, automaticRelease.ID, RingCanary).Scan(&canaryManifestID); err != nil {
		t.Fatalf("read canary manifest id: %v", err)
	}
	var broadManifestID string
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT manifest_id::text FROM endpoint_update_release_manifests
		WHERE release_id = $1 AND ring = $2`, automaticRelease.ID, RingBroad).Scan(&broadManifestID); err != nil {
		t.Fatalf("read broad manifest id: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO endpoint_update_assignments (
			release_id, device_id, ring, manifest_id, endpoint_update_variant, state, failure_stage, failure_cause, assigned_at, updated_at
		) VALUES ($1, $2, $3, $4, 'test', 'failed', 'apply', 'installer-failed', clock_timestamp(), clock_timestamp())`, automaticRelease.ID, mismatchedDevice.id, RingCanary, broadManifestID); err == nil {
		t.Fatal("database accepted a manifest from a different rollout ring")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO endpoint_update_assignments (
			release_id, device_id, ring, manifest_id, endpoint_update_variant, state, failure_stage, failure_cause, assigned_at, updated_at
		) VALUES ($1, $2, $3, $4, 'test', 'failed', 'apply', 'installer-failed', clock_timestamp(), clock_timestamp())`, automaticRelease.ID, failedDevice.id, RingCanary, canaryManifestID); err != nil {
		t.Fatalf("seed failed assignment: %v", err)
	}
	if endpointupdate.EndpointUpdateRolloutV1AutomaticHaltFailureRatioBasisPoints >= endpointupdate.EndpointUpdateRolloutV1FailureRatioBasisPointsDenominator {
		t.Fatal("generated automatic-halt threshold must be below its generated denominator")
	}
	halted, err := service.EvaluateAutomaticHalt(ctx, automaticRelease.ID)
	if err != nil {
		t.Fatalf("evaluate automatic halt: %v", err)
	}
	if !halted {
		t.Fatal("all-failed rollout above generated threshold did not halt")
	}
	var reason string
	var actorID *string
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT reason, actor_user_id::text
		FROM endpoint_update_promotion_history
		WHERE release_id = $1 AND reason = 'automatic-failure-threshold'
		ORDER BY occurred_at, id LIMIT 1`, automaticRelease.ID).Scan(&reason, &actorID); err != nil {
		t.Fatalf("read automatic halt history: %v", err)
	}
	if reason != "automatic-failure-threshold" || actorID != nil {
		t.Fatalf("automatic halt history = reason=%q actor=%v", reason, actorID)
	}
}

func TestServiceRefusesReleaseWhoseRootEligibilityDoesNotMatchVariant(t *testing.T) {
	t.Parallel()
	harness := startEndpointUpdateServiceSchema(t)
	ctx := context.Background()
	owner := seedUpdateHumanSession(ctx, t, harness, authz.Owner)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender(), acceptUpdateManifest, acceptUpdateRollback)

	if _, err := service.CreateRelease(ctx, owner, VariantProduction, updateManifests(t, "4.1.0")); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("production release with test-only roots = %v, want invalid input", err)
	}
	var releases int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM endpoint_update_releases`).Scan(&releases); err != nil {
		t.Fatal(err)
	}
	if releases != 0 {
		t.Fatalf("mismatched root eligibility persisted %d releases", releases)
	}
}

func TestServiceAllowsIndependentConcurrentVariantRollouts(t *testing.T) {
	t.Parallel()
	harness := startEndpointUpdateServiceSchema(t)
	ctx := context.Background()
	owner := seedUpdateHumanSession(ctx, t, harness, authz.Owner)
	productionReleaseID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO endpoint_update_releases (id, release_version, endpoint_update_variant, created_by_user_id, created_at)
		VALUES ($1, '6.0.0', 'production', $2, clock_timestamp())`, productionReleaseID, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO endpoint_update_rollout_rings (release_id, ring, state, updated_at)
		SELECT $1, ring, CASE WHEN ring = 'canary' THEN 'active' ELSE 'pending' END, clock_timestamp()
		FROM unnest(ARRAY['canary', 'early', 'broad']::text[]) AS ring`, productionReleaseID); err != nil {
		t.Fatal(err)
	}
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender(), acceptUpdateManifest, acceptUpdateRollback)
	created, err := service.CreateRelease(ctx, owner, VariantTest, updateManifests(t, "6.0.0"))
	if err != nil {
		t.Fatalf("create test rollout alongside production rollout: %v", err)
	}
	if created.Variant != VariantTest {
		t.Fatalf("created release variant = %q", created.Variant)
	}
}

func TestServiceResolveDoesNotCreateAssignmentBeforePackageMetadataExists(t *testing.T) {
	t.Parallel()
	harness := startEndpointUpdateServiceSchema(t)
	ctx := context.Background()

	owner := seedUpdateHumanSession(ctx, t, harness, authz.Owner)
	device := seedUpdateDevice(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender(), acceptUpdateManifest, acceptUpdateRollback)
	release, err := service.CreateRelease(ctx, owner, VariantTest, updateManifests(t, "2.9.0"))
	if err != nil {
		t.Fatalf("create release: %v", err)
	}
	if err := service.AssignRing(ctx, owner, device.id, RingCanary); err != nil {
		t.Fatalf("assign canary device: %v", err)
	}

	resolution, err := service.Resolve(ctx, endpoint.SessionTokenDigest(device.tokenDigest))
	if err != nil {
		t.Fatalf("resolve before package upload: %v", err)
	}
	if resolution.Assigned || resolution.Manifest != nil {
		t.Fatalf("resolution before package upload = %#v, want no assignment", resolution)
	}
	var assignments int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM endpoint_update_assignments WHERE release_id = $1 AND device_id = $2`, release.ID, device.id).Scan(&assignments); err != nil {
		t.Fatalf("count assignments: %v", err)
	}
	if assignments != 0 {
		t.Fatalf("assignments before package upload = %d, want 0", assignments)
	}
}

func TestServiceResolveRetriesSerializableEndpointContention(t *testing.T) {
	t.Parallel()
	harness := startEndpointUpdateServiceSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	owner := seedUpdateHumanSession(ctx, t, harness, authz.Owner)
	device := seedUpdateDevice(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender(), acceptUpdateManifest, acceptUpdateRollback)
	var logs bytes.Buffer
	ctx = obs.WithLogger(ctx, slog.New(slog.NewJSONHandler(&logs, nil)))
	manifests := updateManifests(t, "6.3.0")
	release, err := service.CreateRelease(ctx, owner, VariantTest, manifests)
	if err != nil {
		t.Fatalf("create release: %v", err)
	}
	seedUpdatePackageMetadata(ctx, t, harness, release.ID, VariantTest, manifests.Canary)
	if err := service.AssignRing(ctx, owner, device.id, RingCanary); err != nil {
		t.Fatalf("assign canary ring: %v", err)
	}

	blocker, err := harness.ApplicationPool().BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		t.Fatalf("begin blocker transaction: %v", err)
	}
	defer func() { _ = blocker.Rollback(ctx) }()
	if _, err := deviceliveness.RecordAuthoritativeActivity(ctx, blocker, device.id); err != nil {
		t.Fatalf("record competing authoritative activity: %v", err)
	}

	type resolveResult struct {
		resolution Resolution
		err        error
	}
	resolved := make(chan resolveResult, 1)
	go func() {
		resolution, err := service.Resolve(ctx, endpoint.SessionTokenDigest(device.tokenDigest))
		resolved <- resolveResult{resolution: resolution, err: err}
	}()
	waitForResolveEndpointLock(ctx, t, harness)
	if err := blocker.Commit(ctx); err != nil {
		t.Fatalf("commit blocker transaction: %v", err)
	}

	result := <-resolved
	if result.err != nil {
		t.Fatalf("resolve after serializable endpoint contention: %v", result.err)
	}
	if !result.resolution.Assigned || len(result.resolution.Manifest) == 0 {
		t.Fatalf("resolve after serializable endpoint contention = %#v, want assigned manifest", result.resolution)
	}
	var assignments int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM endpoint_update_assignments WHERE release_id = $1 AND device_id = $2`, release.ID, device.id).Scan(&assignments); err != nil {
		t.Fatalf("count assignments: %v", err)
	}
	if assignments != 1 {
		t.Fatalf("assignments = %d, want exactly one", assignments)
	}
	if !strings.Contains(logs.String(), `"error.type":"serialization"`) || !strings.Contains(logs.String(), `"db.sqlstate":"40001"`) {
		t.Fatalf("retry log = %s, want SQLSTATE 40001 serialization classification", logs.String())
	}
}

func TestServiceResolveDoesNotRetryManifestPackageIntegrityFailure(t *testing.T) {
	t.Parallel()
	harness := startEndpointUpdateServiceSchema(t)
	ctx := context.Background()

	owner := seedUpdateHumanSession(ctx, t, harness, authz.Owner)
	device := seedUpdateDevice(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender(), acceptUpdateManifest, acceptUpdateRollback)
	manifests := updateManifests(t, "6.3.1")
	release, err := service.CreateRelease(ctx, owner, VariantTest, manifests)
	if err != nil {
		t.Fatalf("create release: %v", err)
	}
	seedUpdatePackageMetadata(ctx, t, harness, release.ID, VariantTest, manifests.Canary)
	if err := service.AssignRing(ctx, owner, device.id, RingCanary); err != nil {
		t.Fatalf("assign canary ring: %v", err)
	}
	manifest := updateManifestValue(t, manifests.Canary)
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE endpoint_update_packages SET package_sha256 = $2 WHERE manifest_id = $1`, manifest.ManifestID, make([]byte, sha256.Size)); err != nil {
		t.Fatalf("tamper package metadata: %v", err)
	}
	var logs bytes.Buffer
	ctx = obs.WithLogger(ctx, slog.New(slog.NewJSONHandler(&logs, nil)))

	if _, err := service.Resolve(ctx, endpoint.SessionTokenDigest(device.tokenDigest)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("resolve with manifest/package divergence = %v, want %v", err, ErrUnavailable)
	}
	if strings.Contains(logs.String(), `"event.kind":"endpoint_update.resolve.retry"`) {
		t.Fatalf("integrity failure emitted retry log: %s", logs.String())
	}
	if !strings.Contains(logs.String(), `"event.kind":"store.transaction.failed"`) || strings.Contains(logs.String(), "package_sha256") {
		t.Fatalf("integrity failure transaction log is missing or exposed detail: %s", logs.String())
	}
}

func waitForResolveEndpointLock(ctx context.Context, t *testing.T, harness *testdb.Harness) {
	t.Helper()
	for {
		var waiting bool
		if err := harness.AdminPool().QueryRow(ctx, `SELECT EXISTS (
			SELECT 1
			FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock'
			  AND query LIKE '%managed_endpoints%'
			  AND query LIKE '%FOR UPDATE%'
		)`).Scan(&waiting); err != nil {
			t.Fatalf("inspect resolver lock wait: %v", err)
		}
		if waiting {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("resolver did not wait for endpoint lock: %v", ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func TestServiceResolveRejectsPackageMetadataThatDoesNotMatchSignedManifest(t *testing.T) {
	t.Parallel()
	tests := map[string]func(*packageMaterial){
		"digest": func(metadata *packageMaterial) { metadata.digest[0] ^= 0xff },
		"size":   func(metadata *packageMaterial) { metadata.size++ },
	}
	for name, tamper := range tests {
		t.Run(name, func(t *testing.T) {
			harness := startEndpointUpdateServiceSchema(t)
			ctx := context.Background()

			owner := seedUpdateHumanSession(ctx, t, harness, authz.Owner)
			device := seedUpdateDevice(ctx, t, harness)
			service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender(), acceptUpdateManifest, acceptUpdateRollback)
			manifests := updateManifests(t, "2.9.1")
			release, err := service.CreateRelease(ctx, owner, VariantTest, manifests)
			if err != nil {
				t.Fatalf("create release: %v", err)
			}
			if err := service.AssignRing(ctx, owner, device.id, RingCanary); err != nil {
				t.Fatalf("assign canary device: %v", err)
			}
			manifest := updateManifestValue(t, manifests.Canary)
			metadata, err := packageMaterialFromManifest(manifest)
			if err != nil {
				t.Fatalf("derive signed package metadata: %v", err)
			}
			tamper(&metadata)
			signedSize := int64(metadata.size) // #nosec G115 -- test values derive from a generated-bounded manifest.
			if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO endpoint_update_packages (
				release_id, manifest_id, endpoint_update_variant, package_sha256, signed_size
			) VALUES ($1, $2, $3, $4, $5)`, release.ID, manifest.ManifestID, VariantTest, metadata.digest[:], signedSize); err != nil {
				t.Fatalf("seed tampered package metadata: %v", err)
			}

			if _, err := service.Resolve(ctx, endpoint.SessionTokenDigest(device.tokenDigest)); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("resolve with tampered %s error = %v, want %v", name, err, ErrUnavailable)
			}
			var assignments int
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM endpoint_update_assignments WHERE release_id = $1 AND device_id = $2`, release.ID, device.id).Scan(&assignments); err != nil {
				t.Fatalf("count assignments: %v", err)
			}
			if assignments != 0 {
				t.Fatalf("assignments with tampered %s = %d, want 0", name, assignments)
			}
		})
	}
}

func TestServiceResolveReauthenticatesAndNeverLeaksInactiveRingManifest(t *testing.T) {
	t.Parallel()
	harness := startEndpointUpdateServiceSchema(t)
	ctx := context.Background()

	owner := seedUpdateHumanSession(ctx, t, harness, authz.Owner)
	canaryDevice := seedUpdateDevice(ctx, t, harness)
	earlyDevice := seedUpdateDevice(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender(), acceptUpdateManifest, acceptUpdateRollback)
	manifests := updateManifests(t, "3.0.0")
	release, err := service.CreateRelease(ctx, owner, VariantTest, manifests)
	if err != nil {
		t.Fatalf("create release: %v", err)
	}
	seedUpdatePackageMetadata(ctx, t, harness, release.ID, VariantTest, manifests.Canary)
	if err := service.AssignRing(ctx, owner, canaryDevice.id, RingCanary); err != nil {
		t.Fatalf("assign canary device: %v", err)
	}
	if err := service.AssignRing(ctx, owner, earlyDevice.id, RingEarly); err != nil {
		t.Fatalf("assign early device: %v", err)
	}

	resolution, err := service.Resolve(ctx, endpoint.SessionTokenDigest(canaryDevice.tokenDigest))
	if err != nil {
		t.Fatalf("resolve active canary: %v", err)
	}
	if !resolution.Assigned || !bytes.Equal(resolution.Manifest, manifests.Canary) || resolution.PollAfterSeconds != endpointupdate.EndpointUpdateRolloutV1AssignmentPollIntervalFloorSeconds {
		t.Fatalf("canary resolution = %#v", resolution)
	}
	inactive, err := service.Resolve(ctx, endpoint.SessionTokenDigest(earlyDevice.tokenDigest))
	if err != nil {
		t.Fatalf("resolve inactive early: %v", err)
	}
	if inactive.Assigned || inactive.Manifest != nil || inactive.PollAfterSeconds != endpointupdate.EndpointUpdateRolloutV1AssignmentPollIntervalFloorSeconds {
		t.Fatalf("inactive early resolution leaked an offer: %#v", inactive)
	}
	if _, err := service.Resolve(ctx, endpoint.SessionTokenDigest([]byte(uuid.NewString()))); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("resolve invalid session error = %v, want %v", err, ErrUnauthorized)
	}
	_ = release // CreateRelease must remain in the setup path for Resolve.
}

func TestServiceResolveDoesNotServeExistingAssignmentAfterPackageMetadataDiverges(t *testing.T) {
	t.Parallel()
	harness := startEndpointUpdateServiceSchema(t)
	ctx := context.Background()

	owner := seedUpdateHumanSession(ctx, t, harness, authz.Owner)
	device := seedUpdateDevice(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender(), acceptUpdateManifest, acceptUpdateRollback)
	manifests := updateManifests(t, "3.1.0")
	release, err := service.CreateRelease(ctx, owner, VariantTest, manifests)
	if err != nil {
		t.Fatalf("create release: %v", err)
	}
	seedUpdatePackageMetadata(ctx, t, harness, release.ID, VariantTest, manifests.Canary)
	if err := service.AssignRing(ctx, owner, device.id, RingCanary); err != nil {
		t.Fatalf("assign canary device: %v", err)
	}
	if _, err := service.Resolve(ctx, endpoint.SessionTokenDigest(device.tokenDigest)); err != nil {
		t.Fatalf("create assignment: %v", err)
	}
	manifest := updateManifestValue(t, manifests.Canary)
	divergentDigest := sha256.Sum256([]byte("divergent stored package metadata"))
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE endpoint_update_packages SET package_sha256 = $2 WHERE manifest_id = $1`, manifest.ManifestID, divergentDigest[:]); err != nil {
		t.Fatalf("tamper package metadata: %v", err)
	}

	if _, err := service.Resolve(ctx, endpoint.SessionTokenDigest(device.tokenDigest)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("resolve existing assignment with divergent package metadata = %v, want %v", err, ErrUnavailable)
	}
}

func TestServiceTerminalFailureHaltsCurrentAssignmentAndReplaysIdempotently(t *testing.T) {
	t.Parallel()
	harness := startEndpointUpdateServiceSchema(t)
	ctx := context.Background()

	owner := seedUpdateHumanSession(ctx, t, harness, authz.Owner)
	device := seedUpdateDevice(ctx, t, harness)
	otherDevice := seedUpdateDevice(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender(), acceptUpdateManifest, acceptUpdateRollback)
	manifests := updateManifests(t, "4.0.0")
	release, err := service.CreateRelease(ctx, owner, VariantTest, manifests)
	if err != nil {
		t.Fatalf("create release: %v", err)
	}
	seedUpdatePackageMetadata(ctx, t, harness, release.ID, VariantTest, manifests.Canary)
	if err := service.AssignRing(ctx, owner, device.id, RingCanary); err != nil {
		t.Fatalf("assign canary ring: %v", err)
	}
	if _, err := service.Resolve(ctx, endpoint.SessionTokenDigest(device.tokenDigest)); err != nil {
		t.Fatalf("resolve assignment: %v", err)
	}
	var manifestID string
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT manifest_id::text FROM endpoint_update_assignments
		WHERE release_id = $1 AND device_id = $2`, release.ID, device.id).Scan(&manifestID); err != nil {
		t.Fatalf("read assignment: %v", err)
	}
	report := TerminalOutcomeReport{ManifestID: manifestID, Outcome: TerminalOutcomeFailed, Failure: &endpointupdate.FailureV1{Stage: endpointupdate.FailureStageV1Apply, Cause: endpointupdate.FailureCauseV1InstallerFailed}}
	if err := service.ReportTerminalOutcome(ctx, endpoint.SessionTokenDigest(device.tokenDigest), report); err != nil {
		t.Fatalf("report failed outcome: %v", err)
	}
	if err := service.ReportTerminalOutcome(ctx, endpoint.SessionTokenDigest(device.tokenDigest), report); err != nil {
		t.Fatalf("replay failed outcome: %v", err)
	}
	if err := service.ReportTerminalOutcome(ctx, endpoint.SessionTokenDigest(otherDevice.tokenDigest), report); !errors.Is(err, ErrConflict) {
		t.Fatalf("cross-device outcome error = %v, want %v", err, ErrConflict)
	}
	if err := service.ReportTerminalOutcome(ctx, endpoint.SessionTokenDigest(device.tokenDigest), TerminalOutcomeReport{ManifestID: manifestID, Outcome: TerminalOutcomeFailed, Failure: &endpointupdate.FailureV1{Stage: endpointupdate.FailureStageV1Apply, Cause: endpointupdate.FailureCauseV1ApplyAttemptsExhausted}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflicting failed replay error = %v, want %v", err, ErrConflict)
	}
	if err := service.ReportTerminalOutcome(ctx, endpoint.SessionTokenDigest(device.tokenDigest), TerminalOutcomeReport{ManifestID: manifestID, Outcome: TerminalOutcomeApplied}); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflicting outcome replay error = %v, want %v", err, ErrConflict)
	}

	var state, ringState, reason, failureStage, failureCause string
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT assignment.state, rollout.state, history.reason, assignment.failure_stage, assignment.failure_cause
		FROM endpoint_update_assignments AS assignment
		JOIN endpoint_update_rollout_rings AS rollout ON rollout.release_id = assignment.release_id AND rollout.ring = assignment.ring
		JOIN endpoint_update_promotion_history AS history ON history.release_id = assignment.release_id AND history.reason = 'automatic-failure-threshold'
		WHERE assignment.release_id = $1 AND assignment.device_id = $2`, release.ID, device.id).Scan(&state, &ringState, &reason, &failureStage, &failureCause); err != nil {
		t.Fatalf("read terminal state and automatic halt: %v", err)
	}
	if state != "failed" || ringState != string(StateHalted) || reason != "automatic-failure-threshold" || failureStage != "apply" || failureCause != "installer-failed" {
		t.Fatalf("terminal state = assignment=%q ring=%q reason=%q failure=%q/%q", state, ringState, reason, failureStage, failureCause)
	}
}

// macos-agent#47: an admission refusal must make an assigned endpoint
// distinguishable from one that has simply not attempted the assignment.
func TestServiceMacOSAgent47AdmissionRefusalIsStuckAndOverwritable(t *testing.T) {
	t.Parallel()
	harness := startEndpointUpdateServiceSchema(t)
	ctx := context.Background()
	owner := seedUpdateHumanSession(ctx, t, harness, authz.Owner)
	refusing := seedUpdateDevice(ctx, t, harness)
	quiet := seedUpdateDevice(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender(), acceptUpdateManifest, acceptUpdateRollback)
	manifests := updateManifests(t, "4.0.1")
	release, err := service.CreateRelease(ctx, owner, VariantTest, manifests)
	if err != nil {
		t.Fatalf("create release: %v", err)
	}
	seedUpdatePackageMetadata(ctx, t, harness, release.ID, VariantTest, manifests.Canary)
	for _, deviceID := range []string{refusing.id, quiet.id} {
		if err := service.AssignRing(ctx, owner, deviceID, RingCanary); err != nil {
			t.Fatalf("assign ring: %v", err)
		}
	}
	if _, err := service.Resolve(ctx, endpoint.SessionTokenDigest(refusing.tokenDigest)); err != nil {
		t.Fatalf("resolve refusing assignment: %v", err)
	}
	var manifestID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT manifest_id::text FROM endpoint_update_assignments WHERE release_id = $1 AND device_id = $2`, release.ID, refusing.id).Scan(&manifestID); err != nil {
		t.Fatalf("read assignment: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO endpoint_update_assignments
		(release_id, device_id, ring, manifest_id, endpoint_update_variant, state, assigned_at, updated_at)
		VALUES ($1, $2, 'canary', $3, 'test', 'assigned', clock_timestamp(), clock_timestamp())`, release.ID, quiet.id, manifestID); err != nil {
		t.Fatalf("seed untouched assignment: %v", err)
	}
	report := RefusalReport{ManifestID: manifestID, Stage: endpointupdate.FailureStageV1Admission, Cause: endpointupdate.FailureCauseV1SignatureMismatch}
	if err := service.ReportRefusal(ctx, endpoint.SessionTokenDigest(refusing.tokenDigest), report); err != nil {
		t.Fatalf("report refusal: %v", err)
	}
	var first time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT first_refused_at FROM endpoint_update_assignments WHERE release_id = $1 AND device_id = $2`, release.ID, refusing.id).Scan(&first); err != nil {
		t.Fatalf("read first refusal: %v", err)
	}
	if err := service.ReportRefusal(ctx, endpoint.SessionTokenDigest(refusing.tokenDigest), report); err != nil {
		t.Fatalf("replay refusal: %v", err)
	}
	var count int64
	var refusalStage, refusalCause string
	var preservedFirst time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT refusal_count, first_refused_at, last_refusal_stage, last_refusal_cause FROM endpoint_update_assignments WHERE release_id = $1 AND device_id = $2`, release.ID, refusing.id).Scan(&count, &preservedFirst, &refusalStage, &refusalCause); err != nil {
		t.Fatalf("read refusal state: %v", err)
	}
	if count != 2 || !preservedFirst.Equal(first) || refusalStage != "admission" || refusalCause != "signature-mismatch" {
		t.Fatalf("refusal count=%d first=%s attribution=%q/%q want count=2 first=%s admission/signature-mismatch", count, preservedFirst, refusalStage, refusalCause, first)
	}
	var stuck, untouched int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FILTER (WHERE state = 'assigned' AND refusal_count > 0), count(*) FILTER (WHERE state = 'assigned' AND refusal_count = 0) FROM endpoint_update_assignments WHERE release_id = $1`, release.ID).Scan(&stuck, &untouched); err != nil {
		t.Fatalf("query stuck assignments: %v", err)
	}
	if stuck != 1 || untouched != 1 {
		t.Fatalf("stuck=%d untouched=%d, want 1 and 1", stuck, untouched)
	}
	if err := service.ReportRefusal(ctx, endpoint.SessionTokenDigest(refusing.tokenDigest), RefusalReport{ManifestID: uuid.NewString(), Stage: endpointupdate.FailureStageV1Admission, Cause: endpointupdate.FailureCauseV1SignatureMismatch}); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale manifest refusal = %v, want %v", err, ErrConflict)
	}
	if err := service.ReportTerminalOutcome(ctx, endpoint.SessionTokenDigest(refusing.tokenDigest), TerminalOutcomeReport{ManifestID: manifestID, Outcome: TerminalOutcomeApplied}); err != nil {
		t.Fatalf("report applied: %v", err)
	}
	var appliedFailureStage, appliedFailureCause *string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT failure_stage, failure_cause FROM endpoint_update_assignments WHERE release_id = $1 AND device_id = $2`, release.ID, refusing.id).Scan(&appliedFailureStage, &appliedFailureCause); err != nil {
		t.Fatalf("read applied failure attribution: %v", err)
	}
	if appliedFailureStage != nil || appliedFailureCause != nil {
		t.Fatalf("applied failure attribution = %v/%v, want nil/nil", appliedFailureStage, appliedFailureCause)
	}
	if err := service.ReportRefusal(ctx, endpoint.SessionTokenDigest(refusing.tokenDigest), report); !errors.Is(err, ErrConflict) {
		t.Fatalf("terminal refusal = %v, want %v", err, ErrConflict)
	}
}

func TestServiceRecordsCurrentAssignmentStageAndReplaysIdempotently(t *testing.T) {
	t.Parallel()
	harness := startEndpointUpdateServiceSchema(t)
	ctx := context.Background()

	owner := seedUpdateHumanSession(ctx, t, harness, authz.Owner)
	device := seedUpdateDevice(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender(), acceptUpdateManifest, acceptUpdateRollback)
	manifests := updateManifests(t, "4.1.0")
	release, err := service.CreateRelease(ctx, owner, VariantTest, manifests)
	if err != nil {
		t.Fatalf("create release: %v", err)
	}
	seedUpdatePackageMetadata(ctx, t, harness, release.ID, VariantTest, manifests.Canary)
	if err := service.AssignRing(ctx, owner, device.id, RingCanary); err != nil {
		t.Fatalf("assign canary ring: %v", err)
	}
	if _, err := service.Resolve(ctx, endpoint.SessionTokenDigest(device.tokenDigest)); err != nil {
		t.Fatalf("resolve assignment: %v", err)
	}
	detail, err := service.GetRelease(ctx, owner, release.ID)
	if err != nil || detail.Rings.Canary.Counts.Assigned != 1 {
		t.Fatalf("assigned read-back = detail=%#v err=%v", detail, err)
	}
	manifest, err := endpointupdate.DecodeManifestV1(manifests.Canary)
	if err != nil {
		t.Fatalf("decode assigned manifest: %v", err)
	}
	manifestID := manifest.ManifestID
	report := StageReport{ManifestID: manifestID}
	if err := service.ReportStaged(ctx, endpoint.SessionTokenDigest(device.tokenDigest), report); err != nil {
		t.Fatalf("report staged: %v", err)
	}
	if err := service.ReportStaged(ctx, endpoint.SessionTokenDigest(device.tokenDigest), report); err != nil {
		t.Fatalf("replay staged: %v", err)
	}
	detail, err = service.GetRelease(ctx, owner, release.ID)
	if err != nil || detail.Rings.Canary.Counts.Assigned != 0 || detail.Rings.Canary.Counts.Staged != 1 {
		t.Fatalf("staged read-back = detail=%#v err=%v", detail, err)
	}
}

func TestServiceResolveDoesNotServeRollbackDestinationBeforePackageMetadataExists(t *testing.T) {
	t.Parallel()
	harness := startEndpointUpdateServiceSchema(t)
	ctx := context.Background()

	owner := seedUpdateHumanSession(ctx, t, harness, authz.Owner)
	device := seedUpdateDevice(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender(), acceptUpdateManifest, acceptUpdateRollback)
	manifests := updateManifests(t, "4.9.0")
	release, err := service.CreateRelease(ctx, owner, VariantTest, manifests)
	if err != nil {
		t.Fatalf("create release: %v", err)
	}
	seedUpdatePackageMetadata(ctx, t, harness, release.ID, VariantTest, manifests.Canary)
	if err := service.AssignRing(ctx, owner, device.id, RingCanary); err != nil {
		t.Fatalf("assign canary ring: %v", err)
	}
	if _, err := service.Resolve(ctx, endpoint.SessionTokenDigest(device.tokenDigest)); err != nil {
		t.Fatalf("resolve first assignment: %v", err)
	}
	manifest := updateManifestValue(t, manifests.Canary)
	if err := service.ReportTerminalOutcome(ctx, endpoint.SessionTokenDigest(device.tokenDigest), TerminalOutcomeReport{ManifestID: manifest.ManifestID, Outcome: TerminalOutcomeApplied}); err != nil {
		t.Fatalf("report applied assignment: %v", err)
	}
	directive := updateRollbackDirective(t, updateManifestDigest(t, manifests.Canary), updateManifestDigest(t, manifests.Early))
	if err := service.StoreRollbackDirective(ctx, owner, directive); err != nil {
		t.Fatalf("store rollback directive: %v", err)
	}

	resolution, err := service.Resolve(ctx, endpoint.SessionTokenDigest(device.tokenDigest))
	if err != nil {
		t.Fatalf("resolve before rollback package upload: %v", err)
	}
	if len(resolution.RollbackDirective) != 0 || len(resolution.RollbackDestinationManifest) != 0 {
		t.Fatalf("rollback resolution before destination package upload = %#v, want no rollback", resolution)
	}
}

func TestServiceResolveDoesNotServeRollbackFromSupersededAssignment(t *testing.T) {
	t.Parallel()
	harness := startEndpointUpdateServiceSchema(t)
	ctx := context.Background()

	owner := seedUpdateHumanSession(ctx, t, harness, authz.Owner)
	device := seedUpdateDevice(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender(), acceptUpdateManifest, acceptUpdateRollback)
	oldManifests := updateManifests(t, "4.9.1")
	oldRelease, err := service.CreateRelease(ctx, owner, VariantTest, oldManifests)
	if err != nil {
		t.Fatalf("create old release: %v", err)
	}
	seedUpdatePackageMetadata(ctx, t, harness, oldRelease.ID, VariantTest, oldManifests.Canary)
	seedUpdatePackageMetadata(ctx, t, harness, oldRelease.ID, VariantTest, oldManifests.Early)
	if err := service.AssignRing(ctx, owner, device.id, RingCanary); err != nil {
		t.Fatalf("assign canary ring: %v", err)
	}
	if _, err := service.Resolve(ctx, endpoint.SessionTokenDigest(device.tokenDigest)); err != nil {
		t.Fatalf("create old assignment: %v", err)
	}
	oldManifest := updateManifestValue(t, oldManifests.Canary)
	if err := service.ReportTerminalOutcome(ctx, endpoint.SessionTokenDigest(device.tokenDigest), TerminalOutcomeReport{ManifestID: oldManifest.ManifestID, Outcome: TerminalOutcomeApplied}); err != nil {
		t.Fatalf("apply old assignment: %v", err)
	}
	oldDirective := updateRollbackDirective(t, updateManifestDigest(t, oldManifests.Canary), updateManifestDigest(t, oldManifests.Early))
	if err := service.StoreRollbackDirective(ctx, owner, oldDirective); err != nil {
		t.Fatalf("store old rollback directive: %v", err)
	}
	if _, err := service.Halt(ctx, owner, oldRelease.ID); err != nil {
		t.Fatalf("halt old release: %v", err)
	}

	currentManifests := updateManifests(t, "4.9.2")
	currentRelease, err := service.CreateRelease(ctx, owner, VariantTest, currentManifests)
	if err != nil {
		t.Fatalf("create current release: %v", err)
	}
	seedUpdatePackageMetadata(ctx, t, harness, currentRelease.ID, VariantTest, currentManifests.Canary)
	currentManifest := updateManifestValue(t, currentManifests.Canary)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO endpoint_update_assignments (
		release_id, device_id, ring, manifest_id, endpoint_update_variant, state, assigned_at, updated_at
	) VALUES ($1, $2, 'canary', $3, $4, 'assigned', clock_timestamp(), clock_timestamp() + interval '1 second')`,
		currentRelease.ID, device.id, currentManifest.ManifestID, VariantTest); err != nil {
		t.Fatalf("seed newer current assignment: %v", err)
	}

	resolution, err := service.Resolve(ctx, endpoint.SessionTokenDigest(device.tokenDigest))
	if err != nil {
		t.Fatalf("resolve current assignment: %v", err)
	}
	if len(resolution.RollbackDirective) != 0 || len(resolution.RollbackDestinationManifest) != 0 || !resolution.Assigned || !bytes.Equal(resolution.Manifest, currentManifests.Canary) {
		t.Fatalf("resolution with superseded rollback = %#v, want current forward assignment only", resolution)
	}
}

func TestServiceServesExactRollbackDirectiveOnlyForMatchingCurrentManifest(t *testing.T) {
	t.Parallel()
	harness := startEndpointUpdateServiceSchema(t)
	ctx := context.Background()

	owner := seedUpdateHumanSession(ctx, t, harness, authz.Owner)
	device := seedUpdateDevice(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender(), acceptUpdateManifest, acceptUpdateRollback)
	firstManifests := updateManifests(t, "5.0.0")
	first, err := service.CreateRelease(ctx, owner, VariantTest, firstManifests)
	if err != nil {
		t.Fatalf("create first release: %v", err)
	}
	seedUpdatePackageMetadata(ctx, t, harness, first.ID, VariantTest, firstManifests.Canary)
	if err := service.AssignRing(ctx, owner, device.id, RingCanary); err != nil {
		t.Fatalf("assign canary ring: %v", err)
	}
	if _, err := service.Resolve(ctx, endpoint.SessionTokenDigest(device.tokenDigest)); err != nil {
		t.Fatalf("resolve first assignment: %v", err)
	}
	var firstManifestID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT manifest_id::text FROM endpoint_update_assignments WHERE release_id = $1 AND device_id = $2`, first.ID, device.id).Scan(&firstManifestID); err != nil {
		t.Fatalf("read first assignment: %v", err)
	}
	if err := service.ReportTerminalOutcome(ctx, endpoint.SessionTokenDigest(device.tokenDigest), TerminalOutcomeReport{ManifestID: firstManifestID, Outcome: TerminalOutcomeApplied}); err != nil {
		t.Fatalf("report applied first assignment: %v", err)
	}
	fromDigest := updateManifestDigest(t, firstManifests.Canary)
	toDigest := updateManifestDigest(t, firstManifests.Early)
	directive := updateRollbackDirective(t, fromDigest, toDigest)
	if err := service.StoreRollbackDirective(ctx, owner, directive); err != nil {
		t.Fatalf("store rollback directive: %v", err)
	}
	seedUpdatePackageMetadata(ctx, t, harness, first.ID, VariantTest, firstManifests.Early)
	resolution, err := service.Resolve(ctx, endpoint.SessionTokenDigest(device.tokenDigest))
	if err != nil {
		t.Fatalf("resolve applicable directive: %v", err)
	}
	if !bytes.Equal(resolution.RollbackDirective, directive) || !bytes.Equal(resolution.RollbackDestinationManifest, firstManifests.Early) {
		t.Fatalf("served rollback assignment = directive %q manifest %q, want exact %q and %q", resolution.RollbackDirective, resolution.RollbackDestinationManifest, directive, firstManifests.Early)
	}

}

func TestServiceDoesNotServeRollbackDirectiveForDifferentCurrentManifest(t *testing.T) {
	t.Parallel()
	harness := startEndpointUpdateServiceSchema(t)
	ctx := context.Background()

	owner := seedUpdateHumanSession(ctx, t, harness, authz.Owner)
	device := seedUpdateDevice(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender(), acceptUpdateManifest, acceptUpdateRollback)
	manifests := updateManifests(t, "5.1.0")
	release, err := service.CreateRelease(ctx, owner, VariantTest, manifests)
	if err != nil {
		t.Fatalf("create release: %v", err)
	}
	seedUpdatePackageMetadata(ctx, t, harness, release.ID, VariantTest, manifests.Canary)
	if err := service.AssignRing(ctx, owner, device.id, RingCanary); err != nil {
		t.Fatalf("assign canary ring: %v", err)
	}
	if _, err := service.Resolve(ctx, endpoint.SessionTokenDigest(device.tokenDigest)); err != nil {
		t.Fatalf("resolve assignment: %v", err)
	}
	var manifestID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT manifest_id::text FROM endpoint_update_assignments WHERE release_id = $1 AND device_id = $2`, release.ID, device.id).Scan(&manifestID); err != nil {
		t.Fatalf("read assignment: %v", err)
	}
	if err := service.ReportTerminalOutcome(ctx, endpoint.SessionTokenDigest(device.tokenDigest), TerminalOutcomeReport{ManifestID: manifestID, Outcome: TerminalOutcomeApplied}); err != nil {
		t.Fatalf("report applied assignment: %v", err)
	}
	mismatch := updateRollbackDirective(t, updateManifestDigest(t, manifests.Early), updateManifestDigest(t, manifests.Broad))
	if err := service.StoreRollbackDirective(ctx, owner, mismatch); err != nil {
		t.Fatalf("store mismatched directive: %v", err)
	}
	resolution, err := service.Resolve(ctx, endpoint.SessionTokenDigest(device.tokenDigest))
	if err != nil {
		t.Fatalf("resolve mismatched directive: %v", err)
	}
	// What this test is about -- a directive whose `from` digest is not the
	// manifest the device holds is not served -- is unchanged.
	if len(resolution.RollbackDirective) != 0 || len(resolution.RollbackDestinationManifest) != 0 {
		t.Fatalf("mismatched resolution = %#v, want no rollback served", resolution)
	}
	// This half used to assert `Assigned` with the canary manifest, which was
	// the control-plane#56 defect written down as an expectation: the device has
	// applied this release, so there is nothing left to stage for it. Changed
	// deliberately, not loosened to fit.
	if resolution.Assigned || len(resolution.Manifest) != 0 {
		t.Fatalf("mismatched resolution = %#v, want no forward assignment after applied", resolution)
	}
}

func TestServiceRejectsExpiredAndAmbiguousRollbackDirectives(t *testing.T) {
	t.Parallel()
	harness := startEndpointUpdateServiceSchema(t)
	ctx := context.Background()

	owner := seedUpdateHumanSession(ctx, t, harness, authz.Owner)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender(), acceptUpdateManifest, acceptUpdateRollback)
	manifests := updateManifests(t, "5.2.0")
	if _, err := service.CreateRelease(ctx, owner, VariantTest, manifests); err != nil {
		t.Fatalf("create release: %v", err)
	}
	from := updateManifestDigest(t, manifests.Canary)
	to := updateManifestDigest(t, manifests.Early)
	now := time.Now().UTC()
	if err := service.StoreRollbackDirective(ctx, owner, updateRollbackDirectiveAt(t, from, to, now.Add(-2*time.Hour), now.Add(-time.Hour))); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expired rollback directive error = %v, want %v", err, ErrInvalidInput)
	}
	directive := updateRollbackDirective(t, from, to)
	if err := service.StoreRollbackDirective(ctx, owner, directive); err != nil {
		t.Fatalf("store rollback directive: %v", err)
	}
	if err := service.StoreRollbackDirective(ctx, owner, directive); !errors.Is(err, ErrConflict) {
		t.Fatalf("ambiguous rollback directive error = %v, want %v", err, ErrConflict)
	}
}

func TestServiceRefusesRollbackAcrossReleaseVariants(t *testing.T) {
	t.Parallel()
	harness := startEndpointUpdateServiceSchema(t)
	ctx := context.Background()
	owner := seedUpdateHumanSession(ctx, t, harness, authz.Owner)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender(), acceptUpdateManifest, acceptUpdateRollback)
	manifests := updateManifests(t, "5.3.0")
	if _, err := service.CreateRelease(ctx, owner, VariantTest, manifests); err != nil {
		t.Fatal(err)
	}
	toDigestBytes := sha256.Sum256([]byte("production destination manifest"))
	productionReleaseID, productionManifestID := uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO endpoint_update_releases (id, release_version, endpoint_update_variant, created_by_user_id, created_at)
		VALUES ($1, '5.3.1', 'production', $2, clock_timestamp())`, productionReleaseID, owner.UserID); err != nil {
		t.Fatalf("seed production release: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO endpoint_update_release_manifests (release_id, ring, endpoint_update_variant, manifest_id, manifest_digest, signed_manifest, verified_at)
		VALUES ($1, 'canary', 'production', $2, $3, '{}'::bytea, clock_timestamp())`, productionReleaseID, productionManifestID, toDigestBytes[:]); err != nil {
		t.Fatalf("seed production manifest: %v", err)
	}
	directive := updateRollbackDirective(t, updateManifestDigest(t, manifests.Canary), base64.RawURLEncoding.EncodeToString(toDigestBytes[:]))
	if err := service.StoreRollbackDirective(ctx, owner, directive); !errors.Is(err, ErrConflict) {
		t.Fatalf("cross-variant rollback = %v, want conflict", err)
	}
	var directives int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM endpoint_update_rollback_directives`).Scan(&directives); err != nil {
		t.Fatal(err)
	}
	if directives != 0 {
		t.Fatalf("cross-variant rollback persisted %d directives", directives)
	}
}

func acceptUpdateManifest(endpointupdate.ManifestV1) (bool, error) { return true, nil }

func acceptUpdateRollback(endpointupdate.RollbackDirectiveV1) (bool, error) { return true, nil }

func updateManifestDigest(t *testing.T, raw SignedManifest) string {
	t.Helper()
	manifest, err := endpointupdate.DecodeManifestV1(raw)
	if err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	digest, err := endpointupdate.ManifestDigestV1(manifest)
	if err != nil {
		t.Fatalf("digest manifest: %v", err)
	}
	return digest
}

func updateRollbackDirective(t *testing.T, from, to string) SignedRollbackDirective {
	t.Helper()
	now := time.Now().UTC()
	return updateRollbackDirectiveAt(t, from, to, now.Add(-time.Minute), now.Add(time.Hour))
}

func updateRollbackDirectiveAt(t *testing.T, from, to string, issuedAt, expiresAt time.Time) SignedRollbackDirective {
	t.Helper()
	signature := base64.RawURLEncoding.EncodeToString(make([]byte, endpointupdate.EndpointUpdateV1SignatureBytes))
	encoded, err := json.Marshal(endpointupdate.RollbackDirectiveV1{
		SchemaID:            "urn:brewmdm:protocol:rollback-directive:v1",
		ProtocolVersion:     uint8(endpointupdate.EndpointUpdateV1ProtocolVersion),
		DirectiveID:         uuid.NewString(),
		RollbackTrustRootID: endpointupdate.RollbackTestTrustRootIDV1,
		FromManifestDigest:  from,
		ToManifestDigest:    to,
		RollbackFloor:       0,
		IssuedAt:            uint64(issuedAt.Unix()),  // #nosec G115 -- fixed contemporary test time.
		ExpiresAt:           uint64(expiresAt.Unix()), // #nosec G115 -- fixed contemporary test time.
		Signature:           signature,
	})
	if err != nil {
		t.Fatalf("encode rollback directive: %v", err)
	}
	return SignedRollbackDirective(encoded)
}

func updateManifests(t *testing.T, version string) RingManifests {
	t.Helper()
	return RingManifests{
		Canary: updateManifest(t, version, RingCanary),
		Early:  updateManifest(t, version, RingEarly),
		Broad:  updateManifest(t, version, RingBroad),
	}
}

func updateManifestValue(t *testing.T, raw SignedManifest) endpointupdate.ManifestV1 {
	t.Helper()
	manifest, err := endpointupdate.DecodeManifestV1(raw)
	if err != nil {
		t.Fatalf("decode update manifest: %v", err)
	}
	return manifest
}

func seedUpdatePackageMetadata(ctx context.Context, t *testing.T, harness *testdb.Harness, releaseID string, variant Variant, raw SignedManifest) {
	t.Helper()
	manifest := updateManifestValue(t, raw)
	metadata, err := packageMaterialFromManifest(manifest)
	if err != nil {
		t.Fatalf("derive signed package metadata: %v", err)
	}
	signedSize := int64(metadata.size) // #nosec G115 -- test values derive from a generated-bounded manifest.
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO endpoint_update_packages (
		release_id, manifest_id, endpoint_update_variant, package_sha256, signed_size
	) VALUES ($1, $2, $3, $4, $5)`, releaseID, manifest.ManifestID, variant, metadata.digest[:], signedSize); err != nil {
		t.Fatalf("seed package metadata: %v", err)
	}
}

func updateManifest(t *testing.T, version string, ring Ring) SignedManifest {
	t.Helper()
	digest := sha256.Sum256([]byte("package-" + string(ring)))
	signature := base64.RawURLEncoding.EncodeToString(make([]byte, endpointupdate.EndpointUpdateV1SignatureBytes))
	now := time.Now().UTC()
	encoded, err := json.Marshal(endpointupdate.ManifestV1{
		SchemaID:                "urn:brewmdm:protocol:endpoint-update-manifest:v1",
		ProtocolVersion:         uint8(endpointupdate.EndpointUpdateV1ProtocolVersion),
		ManifestID:              uuid.NewString(),
		ProjectTrustRootID:      endpointupdate.ProjectReleaseTestTrustRootIDV1,
		PackageIdentifier:       "dev.brewmdm.agent",
		DeveloperTeamIdentifier: "BREWMDM001",
		ReleaseVersion:          version,
		PackageSizeBytes:        endpointupdate.EndpointUpdateV1MinimumPackageSizeBytes,
		PackageSHA256:           base64.RawURLEncoding.EncodeToString(digest[:]),
		Compatibility: endpointupdate.CompatibilityV1{
			MinimumAgentVersion: "0.1.0",
			MaximumAgentVersion: "9.9.9",
			MinimumMacOSVersion: "13.0",
			MaximumMacOSVersion: "99.0",
		},
		Channel:       endpointupdate.ChannelV1Stable,
		RolloutRing:   endpointupdate.RolloutRingV1(ring),
		RollbackFloor: 0,
		IssuedAt:      uint64(now.Add(-time.Minute).Unix()), // #nosec G115 -- fixed contemporary test time.
		ExpiresAt:     uint64(now.Add(time.Hour).Unix()),    // #nosec G115 -- fixed contemporary test time.
		Signature:     signature,
	})
	if err != nil {
		t.Fatalf("encode %s manifest: %v", ring, err)
	}
	return SignedManifest(encoded)
}

type updateDeviceFixture struct {
	id          string
	tokenDigest []byte
}

type updateAuditAppender struct {
	delegate audit.Appender
	invoked  bool
	err      error
}

func (appender *updateAuditAppender) Append(ctx context.Context, tx audit.Transaction, entry audit.Entry) error {
	appender.invoked = true
	appender.err = appender.delegate.Append(ctx, tx, entry)
	return appender.err
}

func seedUpdateHumanSession(ctx context.Context, t *testing.T, harness *testdb.Harness, role authz.Role) auth.Session {
	t.Helper()
	userID, sessionID := uuid.NewString(), uuid.NewString()
	token := sha256.Sum256([]byte("update-browser-token-" + sessionID))
	csrf := sha256.Sum256([]byte("update-browser-csrf-" + sessionID))
	if _, err := harness.ApplicationPool().Exec(ctx, `
		WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
			INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		t.Fatalf("seed %s user: %v", role, err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO sessions (
			id, user_id, scope, token_digest, csrf_digest, fresh_at,
			created_at, last_seen_at, idle_expires_at, absolute_expires_at
		) VALUES ($1, $2, 'general', $3, $4, clock_timestamp(), clock_timestamp(),
			clock_timestamp(), 'infinity'::timestamptz, 'infinity'::timestamptz)`, sessionID, userID, token[:], csrf[:]); err != nil {
		t.Fatalf("seed %s session: %v", role, err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	return auth.Session{ID: sessionID, UserID: userID, Scope: authz.GeneralSession}
}

func seedUpdateDevice(ctx context.Context, t *testing.T, harness *testdb.Harness) updateDeviceFixture {
	t.Helper()
	deviceID, keyID, challengeID, sessionID := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	token := sha256.Sum256([]byte("update-device-token-" + sessionID))
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, created_at, enrollment_approving_owner_user_id, platform, homebrew_prefix)
		VALUES ($1, $2, 'test', 'active', clock_timestamp(), gen_random_uuid(), 'macos', '/opt/homebrew')`, deviceID, "update device "+deviceID); err != nil {
		t.Fatalf("seed device: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at)
		VALUES ($1, $2, 1, $3, 'active', clock_timestamp())`, keyID, deviceID, []byte("update-device-key-"+keyID)); err != nil {
		t.Fatalf("seed device key: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_authentication_challenges (
			id, device_id, key_id, challenge_digest, body_digest, purpose, status, issued_at, expires_at, consumed_at
		) VALUES ($1, $2, $3, $4, $5, 'device-session', 'consumed', clock_timestamp(),
			clock_timestamp() + interval '1 hour', clock_timestamp())`, challengeID, deviceID, keyID, []byte("update-challenge-"+challengeID), []byte("update-body-"+challengeID)); err != nil {
		t.Fatalf("seed device challenge: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_sessions (
			id, device_id, key_id, authentication_challenge_id, token_digest, status,
			created_at, last_seen_at, idle_expires_at, absolute_expires_at
		) VALUES ($1, $2, $3, $4, $5, 'active', clock_timestamp(), clock_timestamp(),
			clock_timestamp() + interval '1 hour', clock_timestamp() + interval '2 hours')`, sessionID, deviceID, keyID, challengeID, token[:]); err != nil {
		t.Fatalf("seed device session: %v", err)
	}
	return updateDeviceFixture{id: deviceID, tokenDigest: token[:]}
}

func startEndpointUpdateServiceSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

// A device that has reported a terminal outcome has nothing left to do for that
// release. Resolve used to keep handing the manifest back -- `applied` was in
// its forward-assignment predicate -- while OpenPackage refused to serve that
// manifest's package for any state but `assigned` or `staged`. Since terminal
// cleanup deliberately discards the staged package once the outcome is
// reported, the device downloaded again on every poll and was refused every
// time, forever, on a correctly up-to-date machine. Observed live twice on
// 2026-08-10, the second time on an endpoint one second after it had
// successfully self-replaced. See control-plane#56.
func TestServiceStopsAssigningAfterATerminalOutcome(t *testing.T) {
	t.Parallel()
	// `failed` is seeded directly rather than reported. A single device failing
	// is a 100% failure ratio, which trips the automatic halt and takes the ring
	// out of `active` -- masking the resolve behaviour entirely. The state this
	// exercises is a device that failed while the fleet ratio stayed under the
	// halt threshold, which is the only way a `failed` assignment coexists with
	// an active ring.
	for _, outcome := range []TerminalOutcome{TerminalOutcomeApplied, TerminalOutcomeFailed} {
		t.Run(string(outcome), func(t *testing.T) {
			harness := startEndpointUpdateServiceSchema(t)
			ctx := context.Background()

			owner := seedUpdateHumanSession(ctx, t, harness, authz.Owner)
			device := seedUpdateDevice(ctx, t, harness)
			service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender(), acceptUpdateManifest, acceptUpdateRollback)
			manifests := updateManifests(t, "7.3.0")
			release, err := service.CreateRelease(ctx, owner, VariantTest, manifests)
			if err != nil {
				t.Fatalf("create release: %v", err)
			}
			seedUpdatePackageMetadata(ctx, t, harness, release.ID, VariantTest, manifests.Canary)
			if err := service.AssignRing(ctx, owner, device.id, RingCanary); err != nil {
				t.Fatalf("assign canary ring: %v", err)
			}
			first, err := service.Resolve(ctx, endpoint.SessionTokenDigest(device.tokenDigest))
			if err != nil || !first.Assigned {
				t.Fatalf("first resolve = %#v err %v, want an assignment", first, err)
			}
			manifest := updateManifestValue(t, manifests.Canary)
			if outcome == TerminalOutcomeApplied {
				if err := service.ReportTerminalOutcome(ctx, endpoint.SessionTokenDigest(device.tokenDigest), TerminalOutcomeReport{ManifestID: manifest.ManifestID, Outcome: outcome}); err != nil {
					t.Fatalf("report %s outcome: %v", outcome, err)
				}
			} else if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE endpoint_update_assignments SET state = 'failed', failure_stage = 'apply', failure_cause = 'installer-failed' WHERE release_id = $1 AND device_id = $2`, release.ID, device.id); err != nil {
				t.Fatalf("seed failed assignment: %v", err)
			}

			// The ring must still be active, or this proves nothing.
			var ringState string
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state FROM endpoint_update_rollout_rings WHERE release_id = $1 AND ring = 'canary'`, release.ID).Scan(&ringState); err != nil {
				t.Fatalf("read canary ring: %v", err)
			}
			if ringState != "active" {
				t.Fatalf("canary ring = %q after %s outcome, want active", ringState, outcome)
			}

			// The device polls again while the ring is still active. Twice,
			// because the loop this guards against repeats every 300 seconds.
			for attempt := range 2 {
				resolution, err := service.Resolve(ctx, endpoint.SessionTokenDigest(device.tokenDigest))
				if err != nil {
					t.Fatalf("resolve %d after %s outcome: %v", attempt, outcome, err)
				}
				if resolution.Assigned || len(resolution.Manifest) != 0 {
					t.Fatalf("resolve %d after %s outcome = %#v, want no forward assignment", attempt, outcome, resolution)
				}
			}

			// The terminal state is preserved, not overwritten by a fresh
			// assignment. The primary key is (release_id, device_id), so a
			// fall-through insert would collide rather than duplicate.
			var state string
			var rows int
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*), max(state) FROM endpoint_update_assignments WHERE release_id = $1 AND device_id = $2`, release.ID, device.id).Scan(&rows, &state); err != nil {
				t.Fatalf("read assignment: %v", err)
			}
			if rows != 1 || state != string(outcome) {
				t.Fatalf("assignment rows = %d state = %q, want 1 row still %q", rows, state, outcome)
			}
		})
	}
}

func TestAccessGroupRing(t *testing.T) {
	h := startEndpointUpdateServiceSchema(t)
	ctx := t.Context()
	owner := seedUpdateHumanSession(ctx, t, h, authz.Owner)
	actor := seedUpdateHumanSession(ctx, t, h, authz.Operator)
	device := seedUpdateDevice(ctx, t, h)
	s := NewService(h.ApplicationPool(), &updateAuditAppender{delegate: audit.NewPostgresAppender()}, acceptUpdateManifest, acceptUpdateRollback)
	testdb.AssignCustomRole(t, h, owner.UserID, actor.UserID, "fleet.read", "fleet.ring.read", "fleet.ring.manage")
	root := testdb.DeviceAccessGroup(t, h, owner.UserID, actor.UserID, device.id)
	testdb.SetAccessRule(t, h, owner.UserID, root, `{"predicate":{"fact":"ring","op":"equals","value":"broad"}}`)
	if err := s.AssignRing(ctx, actor, device.id, RingEarly); !errors.Is(err, ErrForbidden) {
		t.Errorf("assign ring = %v, want forbidden", err)
	}
	if err := s.AssignRing(ctx, owner, device.id, RingEarly); err != nil {
		t.Fatalf("fleet-wide assignment: %v", err)
	}
}

func TestAccessGroupRingLease(t *testing.T) {
	h := startEndpointUpdateServiceSchema(t)
	owner := seedUpdateHumanSession(t.Context(), t, h, authz.Owner)
	device := seedUpdateDevice(t.Context(), t, h)
	s := NewService(h.ApplicationPool(), &updateAuditAppender{delegate: audit.NewPostgresAppender()}, acceptUpdateManifest, acceptUpdateRollback)
	if err := testdb.BehindGroupWriter(t, h, nil, func(ctx context.Context) error { return s.AssignRing(ctx, owner, device.id, RingEarly) }); err != nil {
		t.Fatal(err)
	}
}
