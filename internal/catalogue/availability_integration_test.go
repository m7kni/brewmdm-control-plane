package catalogue

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/store/retentiondb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestTypedAvailabilitySupersessionUsesSeparateProvenanceForeignKeys(t *testing.T) {
	t.Parallel()
	harness := startAvailabilitySchema(t)
	ctx := context.Background()

	now := time.Now().UTC().Truncate(time.Microsecond)
	deviceID := uuid.New()
	if _, err := harness.MigrationPool().Exec(ctx, `
		INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix)
		VALUES ($1, 'Availability provenance endpoint', 'test', 'active', gen_random_uuid(), $2, 'macos', '/opt/homebrew')`, deviceID, now); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}

	observationIDs := []uuid.UUID{uuid.New(), uuid.New()}
	for index, observationID := range observationIDs {
		digest := make([]byte, 32)
		digest[0] = byte(index + 1)
		if _, err := harness.MigrationPool().Exec(ctx, `
			INSERT INTO homebrew_inventory_evidence_descriptors (device_id, evidence_digest, codec, raw_byte_length, created_at)
			VALUES ($1, $2, 'gzip', 1, $3)`, deviceID, digest, now); err != nil {
			t.Fatalf("seed evidence descriptor %d: %v", index, err)
		}
		if _, err := harness.MigrationPool().Exec(ctx, `
			INSERT INTO homebrew_inventory_observations (
				device_id, observation_id, collected_at, accepted_at, last_seen_collected_at, last_seen_accepted_at,
				agent_version, homebrew_version, content_hash, evidence_digest, became_current, projection_outcome
			) VALUES ($1, $2, $3, $3, $3, $3, 'test-agent', 'test-homebrew', $4, $5, true, 'baseline')`,
			deviceID, observationID, now.Add(time.Duration(index)*time.Minute), "content-"+observationID.String(), digest); err != nil {
			t.Fatalf("seed observation %d: %v", index, err)
		}
	}

	snapshotIDs := []uuid.UUID{uuid.New(), uuid.New()}
	for index, snapshotID := range snapshotIDs {
		digest := make([]byte, 32)
		digest[0] = byte(index + 10)
		if _, err := harness.MigrationPool().Exec(ctx, `
			INSERT INTO catalogue_availability_baseline_snapshots (
				id, generator_format, generated_at, source_as_of, payload_digest, freshness_state, complete, activated_at
			) VALUES ($1, 'test-baseline-v1', $2, $2, $3, 'fresh', true, $2)`, snapshotID, now.Add(time.Duration(index)*time.Minute), digest); err != nil {
			t.Fatalf("seed baseline snapshot %d: %v", index, err)
		}
	}

	seedEvent := func(eventID, observationID, snapshotID uuid.UUID) {
		t.Helper()
		if _, err := harness.MigrationPool().Exec(ctx, `
			INSERT INTO catalogue_availability_disagreement_events (
				id, device_id, package_kind, package_identity, platform, architecture,
				endpoint_observation_id, baseline_snapshot_id, endpoint_status, baseline_status, baseline_bottle_tag, detected_at
			) VALUES ($1, $2, 'formula', 'homebrew/core/jq', 'macos', 'arm64', $3, $4, 'no-bottle', 'bottle', 'arm64_tahoe', $5)`,
			eventID, deviceID, observationID, snapshotID, now); err != nil {
			t.Fatalf("seed disagreement event %s: %v", eventID, err)
		}
	}

	eventByEvent, eventByObservation, eventByBaseline, replacementEvent, mutualExclusionEvent := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	seedEvent(eventByEvent, observationIDs[0], snapshotIDs[0])
	seedEvent(eventByObservation, observationIDs[0], snapshotIDs[0])
	seedEvent(eventByBaseline, observationIDs[0], snapshotIDs[0])
	seedEvent(replacementEvent, observationIDs[0], snapshotIDs[0])
	seedEvent(mutualExclusionEvent, observationIDs[0], snapshotIDs[0])

	if _, err := harness.MigrationPool().Exec(ctx, `
		UPDATE catalogue_availability_disagreement_events
		SET superseded_by_disagreement_event_id = $1
		WHERE id = $2`, replacementEvent, eventByEvent); err != nil {
		t.Fatalf("supersede by disagreement event: %v", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `
		UPDATE catalogue_availability_disagreement_events
		SET superseded_by_inventory_observation_id = $1
		WHERE id = $2`, observationIDs[1], eventByObservation); err != nil {
		t.Fatalf("supersede by inventory observation: %v", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `
		UPDATE catalogue_availability_disagreement_events
		SET superseded_by_baseline_snapshot_id = $1
		WHERE id = $2`, snapshotIDs[1], eventByBaseline); err != nil {
		t.Fatalf("supersede by baseline snapshot: %v", err)
	}

	var eventRef, observationRef, baselineRef *uuid.UUID
	if err := harness.MigrationPool().QueryRow(ctx, `
		SELECT superseded_by_disagreement_event_id, superseded_by_inventory_observation_id, superseded_by_baseline_snapshot_id
		FROM catalogue_availability_disagreement_events WHERE id = $1`, eventByEvent).Scan(&eventRef, &observationRef, &baselineRef); err != nil {
		t.Fatalf("read typed event provenance: %v", err)
	}
	if eventRef == nil || *eventRef != replacementEvent || observationRef != nil || baselineRef != nil {
		t.Fatalf("event provenance = event:%v observation:%v baseline:%v", eventRef, observationRef, baselineRef)
	}

	invalidEvent := uuid.New()
	if _, err := harness.MigrationPool().Exec(ctx, `
		UPDATE catalogue_availability_disagreement_events
		SET superseded_by_inventory_observation_id = $1
		WHERE id = $2`, invalidEvent, replacementEvent); err == nil {
		t.Fatal("invalid inventory-observation provenance was accepted")
	}
	if _, err := harness.MigrationPool().Exec(ctx, `
		UPDATE catalogue_availability_disagreement_events
		SET superseded_by_disagreement_event_id = $1,
		    superseded_by_baseline_snapshot_id = $2
		WHERE id = $3`, replacementEvent, snapshotIDs[1], mutualExclusionEvent); err == nil {
		t.Fatal("multiple supersession provenance types were accepted")
	}
}

func TestAvailabilityRetentionPreservesReferencedInventoryObservation(t *testing.T) {
	t.Parallel()
	harness := startAvailabilitySchema(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	deviceID, observationID := uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix)
		VALUES ($1, 'Availability retention endpoint', 'test', 'active', gen_random_uuid(), $2, 'macos', '/opt/homebrew')`, deviceID, now); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	digest := []byte("availability-retention-evidence")
	acceptedAt := now.Add(-2 * time.Hour)
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO homebrew_inventory_evidence_descriptors (device_id, evidence_digest, codec, raw_byte_length, created_at)
		VALUES ($1, $2, 'gzip', 1, $3)`, deviceID, digest, acceptedAt); err != nil {
		t.Fatalf("seed evidence descriptor: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO homebrew_inventory_observations (
			device_id, observation_id, collected_at, accepted_at, last_seen_collected_at, last_seen_accepted_at,
			agent_version, homebrew_version, content_hash, evidence_digest, became_current, projection_outcome
		) VALUES ($1, $2, $3, $3, $3, $3, 'test-agent', 'test-homebrew', 'availability-retention-hash', $4, false, 'out-of-order')`,
		deviceID, observationID, acceptedAt, digest); err != nil {
		t.Fatalf("seed observation: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO catalogue_availability_endpoint_rows (
			device_id, observation_id, package_kind, package_identity, platform, architecture,
			status, collected_at, accepted_at
		) VALUES ($1, $2, 'formula', 'homebrew/core/jq', 'macos', 'arm64', 'no-bottle', $3, $3)`,
		deviceID, observationID, acceptedAt); err != nil {
		t.Fatalf("seed availability row: %v", err)
	}

	deleted, err := retentiondb.New(harness.MigrationPool()).DeleteUnreferencedExpiredInventoryObservations(ctx, retentiondb.DeleteUnreferencedExpiredInventoryObservationsParams{
		CutoffAt: pgtype.Timestamptz{Time: now.Add(-time.Hour), Valid: true}, BatchSize: 10,
	})
	if err != nil {
		t.Fatalf("delete expired observations: %v", err)
	}
	if deleted != 0 {
		t.Fatalf("deleted observations = %d, want referenced observation retained", deleted)
	}
	var observations, availabilityRows int
	if err := harness.MigrationPool().QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM homebrew_inventory_observations WHERE (device_id, observation_id) = ($1, $2)),
			(SELECT count(*) FROM catalogue_availability_endpoint_rows WHERE (device_id, observation_id) = ($1, $2))`,
		deviceID, observationID).Scan(&observations, &availabilityRows); err != nil {
		t.Fatalf("read retained availability evidence: %v", err)
	}
	if observations != 1 || availabilityRows != 1 {
		t.Fatalf("retained observation=%d availability rows=%d, want 1/1", observations, availabilityRows)
	}
}

func TestAvailabilityReconciliationPreservesPartialBaselineAndOutOfOrderCurrentState(t *testing.T) {
	t.Parallel()
	harness := startAvailabilitySchema(t)
	ctx := context.Background()
	service, err := NewAvailabilityService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	deviceID := seedAvailabilityEndpoint(ctx, t, harness, "Availability reconciliation endpoint")
	firstObservationID := uuid.New()
	firstCollectedAt, firstAcceptedAt := now.Add(-10*time.Minute), now.Add(-9*time.Minute)
	seedAvailabilityObservation(ctx, t, harness, deviceID, firstObservationID, firstCollectedAt, firstAcceptedAt, "baseline")
	baselineID := uuid.New()
	if _, err := service.PublishBaseline(ctx, BaselineSnapshotInput{
		ID: baselineID, GeneratorFormat: "test-baseline-v1", GeneratedAt: now, SourceAsOf: now,
		PayloadDigest: availabilityDigest(1), FreshnessState: "fresh", Activate: true,
		Rows: []BaselineAvailability{{PackageKind: "formula", PackageIdentity: "homebrew/core/jq", Platform: "macos", Architecture: "arm64", Status: AvailabilityBottle, BottleTag: stringPointer("arm64_tahoe")}},
	}); err != nil {
		t.Fatalf("publish active baseline: %v", err)
	}
	if err := recordAvailabilityObservation(ctx, harness, deviceID, firstObservationID, firstCollectedAt, firstAcceptedAt, true, availabilityMetadata("formula", "homebrew/core/jq", "macos", "arm64", AvailabilityNoBottle, nil)); err != nil {
		t.Fatalf("record current endpoint availability: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_homebrew_inventory_heads (device_id, observation_id, history_observation_id, collected_at, content_hash, catalogue_metadata, accepted_at)
		VALUES ($1, $2, $2, $3, 'current-availability-head', '[]'::jsonb, $4)`, deviceID, firstObservationID, firstCollectedAt, firstAcceptedAt); err != nil {
		t.Fatalf("seed current inventory head: %v", err)
	}
	staleDeviceID := seedAvailabilityEndpoint(ctx, t, harness, "Availability stale projection endpoint")
	staleObservationID := uuid.New()
	staleCollectedAt, staleAcceptedAt := now.Add(-6*time.Minute), now.Add(-5*time.Minute)
	seedAvailabilityObservation(ctx, t, harness, staleDeviceID, staleObservationID, staleCollectedAt, staleAcceptedAt, "baseline")
	if err := recordAvailabilityObservation(ctx, harness, staleDeviceID, staleObservationID, staleCollectedAt, staleAcceptedAt, true, availabilityMetadata("formula", "homebrew/core/jq", "macos", "arm64", AvailabilityNoBottle, nil)); err != nil {
		t.Fatalf("record stale projection endpoint availability: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_homebrew_inventory_heads (device_id, observation_id, history_observation_id, collected_at, content_hash, catalogue_metadata, accepted_at)
		VALUES ($1, $2, $2, $3, 'stale-projection-head', '[]'::jsonb, $4)`, staleDeviceID, staleObservationID, staleCollectedAt, staleAcceptedAt); err != nil {
		t.Fatalf("seed stale projection inventory head: %v", err)
	}
	staleCurrentObservationID := uuid.New()
	staleCurrentCollectedAt, staleCurrentAcceptedAt := now.Add(-4*time.Minute), now.Add(-3*time.Minute)
	seedAvailabilityObservation(ctx, t, harness, staleDeviceID, staleCurrentObservationID, staleCurrentCollectedAt, staleCurrentAcceptedAt, "advanced-changed")
	if _, err := harness.ApplicationPool().Exec(ctx, `
		UPDATE device_homebrew_inventory_heads
		SET observation_id = $2, history_observation_id = $2, collected_at = $3,
		    content_hash = 'stale-projection-empty-head', catalogue_metadata = '[]'::jsonb, accepted_at = $4
		WHERE device_id = $1`, staleDeviceID, staleCurrentObservationID, staleCurrentCollectedAt, staleCurrentAcceptedAt); err != nil {
		t.Fatalf("advance stale projection inventory head: %v", err)
	}

	partialID := uuid.New()
	if _, err := service.PublishBaseline(ctx, BaselineSnapshotInput{
		ID: partialID, GeneratorFormat: "test-baseline-v1", GeneratedAt: now.Add(time.Minute), SourceAsOf: now.Add(time.Minute),
		PayloadDigest: availabilityDigest(2), FreshnessState: "partial", Rows: nil, Activate: true,
	}); !errors.Is(err, ErrAvailabilityInvalid) {
		t.Fatalf("activating partial baseline error = %v, want invalid input", err)
	}
	if _, err := service.PublishBaseline(ctx, BaselineSnapshotInput{
		ID: partialID, GeneratorFormat: "test-baseline-v1", GeneratedAt: now.Add(time.Minute), SourceAsOf: now.Add(time.Minute),
		PayloadDigest: availabilityDigest(2), FreshnessState: "partial", Rows: nil, Activate: false,
	}); err != nil {
		t.Fatalf("publish partial baseline: %v", err)
	}
	currentBaseline, err := service.Authoring(ctx, "formula", "homebrew/core/jq", "macos", "arm64")
	if err != nil {
		t.Fatalf("read authoring baseline after partial refresh: %v", err)
	}
	if currentBaseline.SnapshotID == nil || *currentBaseline.SnapshotID != baselineID.String() || currentBaseline.Status != AvailabilityBottle {
		t.Fatalf("authoring baseline after partial refresh = %#v", currentBaseline)
	}

	ownerSession := authSessionForAvailability(ctx, t, harness, "owner")
	if _, err := service.CurrentBaseline(ctx, ownerSession); err != nil {
		t.Fatalf("authorized baseline readback: %v", err)
	}
	operatorSession := authSessionForAvailability(ctx, t, harness, "operator")
	if _, err := service.CurrentBaseline(ctx, operatorSession); !errors.Is(err, ErrForbidden) {
		t.Fatalf("unauthorized baseline readback = %v, want forbidden", err)
	}
	if _, err := service.ListDisagreements(ctx, operatorSession, 10); !errors.Is(err, ErrForbidden) {
		t.Fatalf("unauthorized disagreement readback = %v, want forbidden", err)
	}
	firstDisagreements, err := service.ListDisagreements(ctx, ownerSession, 10)
	if err != nil || len(firstDisagreements) != 2 {
		t.Fatalf("initial disagreement readback = %#v, %v", firstDisagreements, err)
	}
	firstEventID := ""
	for _, disagreement := range firstDisagreements {
		if disagreement.DeviceID == deviceID.String() {
			firstEventID = disagreement.ID
			break
		}
	}
	if firstEventID == "" {
		t.Fatalf("initial disagreement readback omitted primary device %s: %#v", deviceID, firstDisagreements)
	}
	outOfOrderID := uuid.New()
	outOfOrderCollectedAt, outOfOrderAcceptedAt := now.Add(-20*time.Minute), now.Add(-8*time.Minute)
	seedAvailabilityObservation(ctx, t, harness, deviceID, outOfOrderID, outOfOrderCollectedAt, outOfOrderAcceptedAt, "out-of-order")
	if err := recordAvailabilityObservation(ctx, harness, deviceID, outOfOrderID, outOfOrderCollectedAt, outOfOrderAcceptedAt, false, availabilityMetadata("formula", "homebrew/core/jq", "macos", "arm64", AvailabilityBottle, stringPointer("arm64_tahoe"))); err != nil {
		t.Fatalf("record out-of-order endpoint availability: %v", err)
	}
	currentDisagreements, err := service.ListDisagreements(ctx, ownerSession, 10)
	primaryStillCurrent := false
	for _, disagreement := range currentDisagreements {
		if disagreement.ID == firstEventID {
			primaryStillCurrent = true
			break
		}
	}
	if err != nil || len(currentDisagreements) != 2 || !primaryStillCurrent {
		t.Fatalf("out-of-order disagreement projection = %#v, %v; want original event", currentDisagreements, err)
	}

	resolvedBaselineID := uuid.New()
	if _, err := service.PublishBaseline(ctx, BaselineSnapshotInput{
		ID: resolvedBaselineID, GeneratorFormat: "test-baseline-v1", GeneratedAt: now.Add(2 * time.Minute), SourceAsOf: now.Add(2 * time.Minute),
		PayloadDigest: availabilityDigest(3), FreshnessState: "fresh", Activate: true,
		Rows: []BaselineAvailability{{PackageKind: "formula", PackageIdentity: "homebrew/core/jq", Platform: "macos", Architecture: "arm64", Status: AvailabilityNoBottle}},
	}); err != nil {
		t.Fatalf("publish resolving baseline: %v", err)
	}
	currentDisagreements, err = service.ListDisagreements(ctx, ownerSession, 10)
	if err != nil || len(currentDisagreements) != 0 {
		t.Fatalf("resolved disagreement projection = %#v, %v", currentDisagreements, err)
	}
	var staleSupersededByBaseline *uuid.UUID
	if err := harness.MigrationPool().QueryRow(ctx, `
		SELECT superseded_by_baseline_snapshot_id
		FROM catalogue_availability_disagreement_events
		WHERE device_id = $1 AND endpoint_observation_id = $2`, staleDeviceID, staleObservationID).Scan(&staleSupersededByBaseline); err != nil {
		t.Fatalf("read zero-current-row supersession cause: %v", err)
	}
	if staleSupersededByBaseline == nil || *staleSupersededByBaseline != resolvedBaselineID {
		t.Fatalf("zero-current-row supersession cause = %v, want baseline %s", staleSupersededByBaseline, resolvedBaselineID)
	}
	var supersededByBaseline, supersededByObservation, supersededByEvent *uuid.UUID
	if err := harness.MigrationPool().QueryRow(ctx, `
		SELECT superseded_by_baseline_snapshot_id, superseded_by_inventory_observation_id, superseded_by_disagreement_event_id
		FROM catalogue_availability_disagreement_events WHERE id = $1`, firstEventID).Scan(&supersededByBaseline, &supersededByObservation, &supersededByEvent); err != nil {
		t.Fatalf("read baseline supersession cause: %v", err)
	}
	if supersededByBaseline == nil || *supersededByBaseline != resolvedBaselineID || supersededByObservation != nil || supersededByEvent != nil {
		t.Fatalf("baseline supersession cause = baseline:%v observation:%v event:%v", supersededByBaseline, supersededByObservation, supersededByEvent)
	}
}

func TestEndpointComplianceUsesEndpointPrecedenceAndFrozenAvailabilityCopy(t *testing.T) {
	t.Parallel()
	harness := startAvailabilitySchema(t)
	ctx := context.Background()
	service, err := NewAvailabilityService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	if _, err := service.PublishBaseline(ctx, BaselineSnapshotInput{
		ID: uuid.New(), GeneratorFormat: "test-baseline-v1", GeneratedAt: now, SourceAsOf: now,
		PayloadDigest: availabilityDigest(4), FreshnessState: "fresh", Activate: true,
		Rows: []BaselineAvailability{
			{PackageKind: "formula", PackageIdentity: "homebrew/core/jq", Platform: "macos", Architecture: "arm64", Status: AvailabilityBottle, BottleTag: stringPointer("arm64_tahoe")},
			{PackageKind: "cask", PackageIdentity: "homebrew/cask/firefox", Platform: "linux", Architecture: "x86_64", Status: AvailabilityNoBottle},
		},
	}); err != nil {
		t.Fatalf("publish compliance baseline: %v", err)
	}
	macDeviceID := seedAvailabilityEndpoint(ctx, t, harness, "Availability compliance macOS endpoint")
	macObservationID := uuid.New()
	macCollectedAt, macAcceptedAt := now.Add(-5*time.Minute), now.Add(-4*time.Minute)
	seedAvailabilityObservation(ctx, t, harness, macDeviceID, macObservationID, macCollectedAt, macAcceptedAt, "baseline")
	if err := recordAvailabilityObservation(ctx, harness, macDeviceID, macObservationID, macCollectedAt, macAcceptedAt, true, availabilityMetadata("formula", "homebrew/core/jq", "macos", "arm64", AvailabilityNoBottle, nil)); err != nil {
		t.Fatalf("record macOS endpoint availability: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_homebrew_inventory_heads (device_id, observation_id, history_observation_id, collected_at, content_hash, catalogue_metadata, accepted_at)
		VALUES ($1, $2, $3, $4, 'compliance-head', '[]'::jsonb, $5)`, macDeviceID, macObservationID, macObservationID, macCollectedAt, macAcceptedAt); err != nil {
		t.Fatalf("seed macOS compliance head: %v", err)
	}
	result, err := service.EndpointCompliance(ctx, macDeviceID, "formula", "homebrew/core/jq")
	if err != nil {
		t.Fatalf("no-bottle endpoint compliance: %v", err)
	}
	if result.Endpoint == nil || result.Baseline == nil || result.EffectiveSource != AvailabilitySourceEndpoint || result.Disposition != "not-evaluated" || result.Reason != "no-prebuilt-binary" || !result.Disagreement {
		t.Fatalf("no-bottle endpoint compliance = %#v", result)
	}
	if got := AvailabilityCopy(AvailabilityNoBottle); got != "No prebuilt binary is reported for this platform and architecture. This does not prove the package cannot be installed." {
		t.Fatalf("no-bottle copy = %q", got)
	}
	missing, err := service.EndpointCompliance(ctx, macDeviceID, "formula", "homebrew/core/missing")
	if err != nil || missing.Disposition != "unknown" || missing.EffectiveSource != AvailabilitySourceEndpoint || missing.Baseline != nil {
		t.Fatalf("missing endpoint confirmation = %#v, %v", missing, err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_homebrew_inventory_current_packages (device_id, kind, tap_key, token, observation_id, first_observed_at, facts)
		VALUES ($1, 'formula', 'homebrew/core', 'jq', $2, $3, '{}'::jsonb)`, macDeviceID, macObservationID, macCollectedAt); err != nil {
		t.Fatalf("seed installed package evidence: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_homebrew_inventory_package_changes (
			device_id, after_observation_id, kind, tap_key, token, change_kind, before_observation_id, after_facts, before_facts
		) VALUES ($1, $2, 'formula', 'homebrew/core', 'jq', 'added', NULL, '{}'::jsonb, NULL)`, macDeviceID, macObservationID); err != nil {
		t.Fatalf("seed installed package-change evidence: %v", err)
	}
	installed, err := service.EndpointCompliance(ctx, macDeviceID, "formula", "homebrew/core/jq")
	if err != nil || installed.Disposition != "installed" || installed.InstalledEvidence == nil || *installed.InstalledEvidence != macObservationID.String() {
		t.Fatalf("installed endpoint compliance = %#v, %v", installed, err)
	}
	var packageChanges int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT count(*) FROM device_homebrew_inventory_package_changes
		WHERE device_id = $1 AND after_observation_id = $2 AND kind = 'formula' AND tap_key = 'homebrew/core' AND token = 'jq'`, macDeviceID, macObservationID).Scan(&packageChanges); err != nil {
		t.Fatalf("read installed package-change evidence: %v", err)
	}
	if packageChanges != 1 {
		t.Fatalf("installed package-change evidence rows = %d, want one", packageChanges)
	}

	linuxDeviceID := seedAvailabilityEndpoint(ctx, t, harness, "Availability compliance Linux endpoint")
	linuxObservationID := uuid.New()
	linuxCollectedAt, linuxAcceptedAt := now.Add(-3*time.Minute), now.Add(-2*time.Minute)
	seedAvailabilityObservation(ctx, t, harness, linuxDeviceID, linuxObservationID, linuxCollectedAt, linuxAcceptedAt, "baseline")
	if err := recordAvailabilityObservation(ctx, harness, linuxDeviceID, linuxObservationID, linuxCollectedAt, linuxAcceptedAt, true, availabilityMetadata("cask", "homebrew/cask/firefox", "linux", "x86_64", AvailabilityHardRefused, nil)); err != nil {
		t.Fatalf("record Linux endpoint availability: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_homebrew_inventory_heads (device_id, observation_id, history_observation_id, collected_at, content_hash, catalogue_metadata, accepted_at)
		VALUES ($1, $2, $2, $3, 'linux-compliance-head', '[]'::jsonb, $4)`, linuxDeviceID, linuxObservationID, linuxCollectedAt, linuxAcceptedAt); err != nil {
		t.Fatalf("seed Linux compliance head: %v", err)
	}
	refused, err := service.EndpointCompliance(ctx, linuxDeviceID, "cask", "homebrew/cask/firefox")
	if err != nil || refused.Disposition != "not-applicable" || refused.Reason != "package-manager-refused" || refused.Endpoint == nil || refused.Endpoint.Status != AvailabilityHardRefused {
		t.Fatalf("hard-refused endpoint compliance = %#v, %v", refused, err)
	}
	if got := AvailabilityCopy(AvailabilityHardRefused); got != "This cask is refused on Linux." {
		t.Fatalf("hard-refused copy = %q", got)
	}
}

func TestAvailabilityReconciliationSerializesBaselineActivationAndEndpointConfirmation(t *testing.T) {
	t.Parallel()
	harness := startAvailabilitySchema(t)
	ctx := context.Background()
	service, err := NewAvailabilityService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	deviceID := seedAvailabilityEndpoint(ctx, t, harness, "Availability concurrency endpoint")
	initialBaselineID := uuid.New()
	if _, err := service.PublishBaseline(ctx, BaselineSnapshotInput{
		ID: initialBaselineID, GeneratorFormat: "test-baseline-v1", GeneratedAt: now, SourceAsOf: now,
		PayloadDigest: availabilityDigest(5), FreshnessState: "fresh", Activate: true,
		Rows: []BaselineAvailability{{PackageKind: "formula", PackageIdentity: "homebrew/core/jq", Platform: "macos", Architecture: "arm64", Status: AvailabilityBottle, BottleTag: stringPointer("arm64_tahoe")}},
	}); err != nil {
		t.Fatalf("publish initial baseline: %v", err)
	}
	initialObservationID := uuid.New()
	initialCollectedAt, initialAcceptedAt := now.Add(-10*time.Minute), now.Add(-9*time.Minute)
	seedAvailabilityObservation(ctx, t, harness, deviceID, initialObservationID, initialCollectedAt, initialAcceptedAt, "baseline")
	if err := recordAvailabilityObservation(ctx, harness, deviceID, initialObservationID, initialCollectedAt, initialAcceptedAt, true, availabilityMetadata("formula", "homebrew/core/jq", "macos", "arm64", AvailabilityNoBottle, nil)); err != nil {
		t.Fatalf("record initial endpoint availability: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_homebrew_inventory_heads (device_id, observation_id, history_observation_id, collected_at, content_hash, catalogue_metadata, accepted_at)
		VALUES ($1, $2, $2, $3, 'concurrency-initial-head', '[]'::jsonb, $4)`, deviceID, initialObservationID, initialCollectedAt, initialAcceptedAt); err != nil {
		t.Fatalf("seed initial inventory head: %v", err)
	}

	nextObservationID := uuid.New()
	nextCollectedAt, nextAcceptedAt := now.Add(-8*time.Minute), now.Add(-7*time.Minute)
	seedAvailabilityObservation(ctx, t, harness, deviceID, nextObservationID, nextCollectedAt, nextAcceptedAt, "advanced-changed")
	endpointTx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin endpoint confirmation: %v", err)
	}
	defer func() { _ = endpointTx.Rollback(ctx) }()
	if err := RecordEndpointAvailability(ctx, endpointTx, deviceID, nextObservationID, availabilityMetadata("formula", "homebrew/core/jq", "macos", "arm64", AvailabilityBottle, stringPointer("arm64_tahoe")), nextCollectedAt, nextAcceptedAt, true); err != nil {
		t.Fatalf("record next endpoint availability: %v", err)
	}
	if _, err := endpointTx.Exec(ctx, `
		UPDATE device_homebrew_inventory_heads
		SET observation_id = $2, history_observation_id = $2, collected_at = $3,
		    content_hash = 'concurrency-next-head', catalogue_metadata = '[]'::jsonb, accepted_at = $4
		WHERE device_id = $1`, deviceID, nextObservationID, nextCollectedAt, nextAcceptedAt); err != nil {
		t.Fatalf("advance endpoint inventory head: %v", err)
	}

	finalBaselineID := uuid.New()
	baselineDone := make(chan error, 1)
	go func() {
		_, publishErr := service.PublishBaseline(ctx, BaselineSnapshotInput{
			ID: finalBaselineID, GeneratorFormat: "test-baseline-v1", GeneratedAt: now.Add(time.Minute), SourceAsOf: now.Add(time.Minute),
			PayloadDigest: availabilityDigest(6), FreshnessState: "fresh", Activate: true,
			Rows: []BaselineAvailability{{PackageKind: "formula", PackageIdentity: "homebrew/core/jq", Platform: "macos", Architecture: "arm64", Status: AvailabilityNoBottle}},
		})
		baselineDone <- publishErr
	}()
	select {
	case publishErr := <-baselineDone:
		t.Fatalf("baseline activation completed while endpoint transaction held reconciliation lock: %v", publishErr)
	case <-time.After(500 * time.Millisecond):
	}
	if err := endpointTx.Commit(ctx); err != nil {
		t.Fatalf("commit endpoint confirmation: %v", err)
	}
	if publishErr := <-baselineDone; publishErr != nil {
		t.Fatalf("publish final baseline: %v", publishErr)
	}

	ownerSession := authSessionForAvailability(ctx, t, harness, "owner")
	disagreements, err := service.ListDisagreements(ctx, ownerSession, 10)
	if err != nil {
		t.Fatalf("read concurrent reconciliation disagreement: %v", err)
	}
	if len(disagreements) != 1 || disagreements[0].EndpointObservationID != nextObservationID.String() || disagreements[0].BaselineSnapshotID != finalBaselineID.String() {
		t.Fatalf("concurrent reconciliation = %#v, want endpoint %s and baseline %s", disagreements, nextObservationID, finalBaselineID)
	}
}

func seedAvailabilityEndpoint(ctx context.Context, t *testing.T, harness *testdb.Harness, name string) uuid.UUID {
	t.Helper()
	deviceID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix)
		VALUES ($1, $2, 'test', 'active', gen_random_uuid(), clock_timestamp(), 'macos', '/opt/homebrew')`, deviceID, name); err != nil {
		t.Fatalf("seed availability endpoint: %v", err)
	}
	return deviceID
}

func seedAvailabilityObservation(ctx context.Context, t *testing.T, harness *testdb.Harness, deviceID, observationID uuid.UUID, collectedAt, acceptedAt time.Time, projectionOutcome string) {
	t.Helper()
	digest := []byte("availability-observation-" + observationID.String())
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO homebrew_inventory_evidence_descriptors (device_id, evidence_digest, codec, raw_byte_length, created_at)
		VALUES ($1, $2, 'gzip', 1, $3)`, deviceID, digest, acceptedAt); err != nil {
		t.Fatalf("seed availability observation evidence: %v", err)
	}
	becameCurrent := projectionOutcome != "out-of-order"
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO homebrew_inventory_observations (
			device_id, observation_id, collected_at, accepted_at, last_seen_collected_at, last_seen_accepted_at,
			agent_version, homebrew_version, content_hash, evidence_digest, became_current, projection_outcome,
			package_changes_complete
		) VALUES ($1, $2, $3, $4, $3, $4, 'test-agent', 'test-homebrew', $5, $6, $7, $8, $9)`,
		deviceID, observationID, collectedAt, acceptedAt, "availability-content-"+observationID.String(), digest, becameCurrent, projectionOutcome, projectionOutcome != "advanced-changed"); err != nil {
		t.Fatalf("seed availability observation: %v", err)
	}
}

func recordAvailabilityObservation(ctx context.Context, harness *testdb.Harness, deviceID, observationID uuid.UUID, collectedAt, acceptedAt time.Time, becameCurrent bool, metadata []protocol.HomebrewInventoryCatalogueMetadataEntryV2) error {
	transaction, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = transaction.Rollback(ctx) }()
	if err := RecordEndpointAvailability(ctx, transaction, deviceID, observationID, metadata, collectedAt, acceptedAt, becameCurrent); err != nil {
		return err
	}
	return transaction.Commit(ctx)
}

func availabilityMetadata(kind, identity, platform, architecture, status string, bottleTag *string) []protocol.HomebrewInventoryCatalogueMetadataEntryV2 {
	return []protocol.HomebrewInventoryCatalogueMetadataEntryV2{{
		Kind: protocol.HomebrewInventoryPackageKindV1(kind), Identity: identity, DisplayName: "test package",
		Availability: protocol.HomebrewInventoryCatalogueAvailabilityV2{Platform: platform, Architecture: architecture, Status: status, BottleTag: bottleTag},
	}}
}

func availabilityDigest(value byte) []byte {
	digest := make([]byte, 32)
	digest[0] = value
	return digest
}

func authSessionForAvailability(ctx context.Context, t *testing.T, harness *testdb.Harness, role string) auth.Session {
	t.Helper()
	return seedCatalogueSession(ctx, t, harness, role)
}

func startAvailabilitySchema(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}
