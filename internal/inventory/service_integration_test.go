package inventory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/inventorydb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestServiceAcceptCommitsAndReplaysDecodedSnapshotWithoutRepeatingEffects(t *testing.T) {
	t.Parallel()
	harness := startInventorySchema(t)
	ctx := context.Background()
	tokenDigest := seedInventoryAuthority(ctx, t, harness)
	collectedAt := time.Now().UTC().Add(-time.Minute)
	raw := validInventorySnapshot(t, collectedAt, "1")
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())

	committed, err := service.Accept(ctx, endpoint.SessionTokenDigest(tokenDigest), raw)
	if err != nil || committed.Status() != "committed" || !committed.Receipt().BecameCurrent() {
		t.Fatalf("commit = %#v, %v", committed, err)
	}
	var formatted bytes.Buffer
	if err := json.Indent(&formatted, raw, "", "  "); err != nil {
		t.Fatalf("format replay candidate: %v", err)
	}
	replayed, err := service.Accept(ctx, endpoint.SessionTokenDigest(tokenDigest), formatted.Bytes())
	if err != nil || replayed.Status() != "replayed" || replayed.Receipt().ID() != committed.Receipt().ID() || replayed.Receipt().CollectedAt() != committed.Receipt().CollectedAt() || replayed.Receipt().AcceptedAt() != committed.Receipt().AcceptedAt() || replayed.Receipt().BecameCurrent() != committed.Receipt().BecameCurrent() {
		t.Fatalf("replay = %#v, %v", replayed, err)
	}

	var evidence, observations, current, auditEvents, outboxEvents int
	if err := harness.MigrationPool().QueryRow(ctx, `
		SELECT
		 (SELECT count(*) FROM homebrew_inventory_evidence_descriptors),
		 (SELECT count(*) FROM homebrew_inventory_observations),
		 (SELECT count(*) FROM device_homebrew_inventory_current_packages),
		 (SELECT count(*) FROM audit_events WHERE event_type = 'homebrew-inventory-observation-accepted'),
		 (SELECT count(*) FROM outbox_events WHERE topic = 'audit.event-recorded')`).Scan(&evidence, &observations, &current, &auditEvents, &outboxEvents); err != nil {
		t.Fatalf("read inventory effects: %v", err)
	}
	if evidence != 1 || observations != 1 || current != 1 || auditEvents != 1 || outboxEvents != 1 {
		t.Fatalf("replay effects evidence=%d observations=%d current=%d audit=%d outbox=%d", evidence, observations, current, auditEvents, outboxEvents)
	}
	var availabilityObservationID string
	var availabilityRows int
	if err := harness.MigrationPool().QueryRow(ctx, `
		SELECT count(*), coalesce((array_agg(observation_id))[1]::text, '')
		FROM catalogue_availability_endpoint_rows
		WHERE device_id = (SELECT device_id FROM homebrew_inventory_observations LIMIT 1)`).Scan(&availabilityRows, &availabilityObservationID); err != nil {
		t.Fatalf("read normalized catalogue availability: %v", err)
	}
	if availabilityRows != 1 || availabilityObservationID != committed.Receipt().ID() {
		t.Fatalf("normalized availability rows=%d observation=%q, want one row for %q", availabilityRows, availabilityObservationID, committed.Receipt().ID())
	}
}

func TestReceiptReportsWhetherPackagesChanged(t *testing.T) {
	t.Parallel()
	harness := startInventorySchema(t)
	ctx := context.Background()
	token := endpoint.SessionTokenDigest(seedInventoryAuthority(ctx, t, harness))
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	changedRaw := validInventorySnapshot(t, base.Add(2*time.Second), "2")
	for _, tc := range []struct {
		name string
		raw  []byte
		want bool
	}{
		{"baseline", validInventorySnapshot(t, base, "1"), true},
		{"unchanged", validInventorySnapshot(t, base.Add(time.Second), "1"), false},
		{"changed", changedRaw, true},
		{"replay", changedRaw, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, err := service.Accept(ctx, token, tc.raw)
			if err != nil {
				t.Fatal(err)
			}
			if got := result.Receipt().PackagesChanged(); got != tc.want {
				t.Fatalf("packages changed = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestUnchangedSnapshotLeavesPackageRollupsUntouched(t *testing.T) {
	t.Parallel()
	harness := startInventorySchema(t)
	ctx := context.Background()
	token := endpoint.SessionTokenDigest(seedInventoryAuthority(ctx, t, harness))
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	formula := inventoryFormula{token: "jq", version: "1"}
	baselineRaw := validInventorySnapshotForFormulae(t, base, formula)
	baseline, err := service.Accept(ctx, token, baselineRaw)
	if err != nil || baseline.Status() != "committed" || !baseline.Receipt().BecameCurrent() {
		t.Fatalf("baseline = %#v, %v", baseline, err)
	}
	pool := harness.ApplicationPool()
	if _, err := pool.Exec(ctx, `UPDATE homebrew_inventory_package_rollups SET devices_installed = devices_installed + 41, outdated_devices = 7`); err != nil {
		t.Fatalf("corrupt counts: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE homebrew_inventory_package_installation_rollups SET installation = 'transitive'`); err != nil {
		t.Fatalf("corrupt classification: %v", err)
	}
	var countXmin, installationXmin string
	var asOf time.Time
	if err := pool.QueryRow(ctx, `SELECT r.xmin::text, i.xmin::text, r.as_of FROM homebrew_inventory_package_rollups r JOIN homebrew_inventory_package_installation_rollups i USING (kind, tap_key, token) WHERE r.token = 'jq'`).Scan(&countXmin, &installationXmin, &asOf); err != nil {
		t.Fatalf("read corrupted rollups: %v", err)
	}
	assertUntouched := func(label string) {
		t.Helper()
		var count, outdated int
		var classification, countVersion, installationVersion string
		var timestamp time.Time
		if err := pool.QueryRow(ctx, `SELECT r.devices_installed, r.outdated_devices, i.installation, r.xmin::text, i.xmin::text, r.as_of FROM homebrew_inventory_package_rollups r JOIN homebrew_inventory_package_installation_rollups i USING (kind, tap_key, token) WHERE r.token = 'jq'`).Scan(&count, &outdated, &classification, &countVersion, &installationVersion, &timestamp); err != nil {
			t.Fatalf("%s read rollups: %v", label, err)
		}
		if count != 42 || outdated != 7 || classification != "transitive" || countVersion != countXmin || installationVersion != installationXmin || !timestamp.Equal(asOf) {
			t.Fatalf("%s rewrote rollups: count=%d outdated=%d classification=%s versions=%s/%s as_of=%s", label, count, outdated, classification, countVersion, installationVersion, timestamp)
		}
	}
	older, err := service.Accept(ctx, token, validInventorySnapshotForFormulae(t, base.Add(-time.Second), formula))
	if err != nil || older.Status() != "committed" || older.Receipt().BecameCurrent() {
		t.Fatalf("older = %#v, %v", older, err)
	}
	assertUntouched("out of order")
	replay, err := service.Accept(ctx, token, baselineRaw)
	if err != nil || replay.Status() != "replayed" || replay.Receipt().ID() != baseline.Receipt().ID() || replay.Receipt().CollectedAt() != baseline.Receipt().CollectedAt() || replay.Receipt().AcceptedAt() != baseline.Receipt().AcceptedAt() || replay.Receipt().BecameCurrent() != baseline.Receipt().BecameCurrent() {
		t.Fatalf("replay = %#v, %v", replay, err)
	}
	assertUntouched("replay")
	concurrentRaw := validInventorySnapshotForFormulae(t, base.Add(time.Second), formula)
	results := make(chan Result, 2)
	errors := make(chan error, 2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result, acceptErr := service.Accept(ctx, token, concurrentRaw)
			results <- result
			errors <- acceptErr
		}()
	}
	wg.Wait()
	close(results)
	close(errors)
	for acceptErr := range errors {
		if acceptErr != nil {
			t.Fatalf("concurrent unchanged: %v", acceptErr)
		}
	}
	statuses := map[string]int{}
	for result := range results {
		statuses[result.Status()]++
		if !result.Receipt().BecameCurrent() {
			t.Fatalf("concurrent unchanged receipt = %#v", result.Receipt())
		}
	}
	if statuses["committed"] != 1 || statuses["replayed"] != 1 {
		t.Fatalf("concurrent unchanged statuses = %v", statuses)
	}
	assertUntouched("concurrent unchanged")
	unchanged, err := service.Accept(ctx, token, validInventorySnapshotForFormulae(t, base.Add(2*time.Second), formula))
	if err != nil || unchanged.Status() != "committed" || !unchanged.Receipt().BecameCurrent() {
		t.Fatalf("unchanged = %#v, %v", unchanged, err)
	}
	assertUntouched("unchanged")
	metadataOnly := validInventorySnapshotWithCatalogue(t, base.Add(3*time.Second), []inventoryFormula{formula}, []inventoryFormula{{token: "jq", version: "2"}})
	metadataResult, err := service.Accept(ctx, token, metadataOnly)
	if err != nil || metadataResult.Status() != "committed" || !metadataResult.Receipt().BecameCurrent() {
		t.Fatalf("metadata-only = %#v, %v", metadataResult, err)
	}
	assertUntouched("metadata-only")
	changed, err := service.Accept(ctx, token, validInventorySnapshotForFormulae(t, base.Add(4*time.Second), formula, inventoryFormula{token: "wget", version: "1"}))
	if err != nil || changed.Status() != "committed" || !changed.Receipt().BecameCurrent() {
		t.Fatalf("changed = %#v, %v", changed, err)
	}
	// A changed upload moves only this device's delta: the new package is
	// counted and the corrupted rows of the untouched package stay as they are.
	var jqCount, jqOutdated int
	var jqInstallation, jqInstallationVersion string
	var jqAsOf time.Time
	if err := pool.QueryRow(ctx, `SELECT r.devices_installed, r.outdated_devices, i.installation, i.xmin::text, r.as_of FROM homebrew_inventory_package_rollups r JOIN homebrew_inventory_package_installation_rollups i USING (kind, tap_key, token) WHERE r.token = 'jq'`).Scan(&jqCount, &jqOutdated, &jqInstallation, &jqInstallationVersion, &jqAsOf); err != nil {
		t.Fatalf("read carried rollups: %v", err)
	}
	if jqCount != 42 || jqOutdated != 7 || jqInstallation != "transitive" || jqInstallationVersion != installationXmin || !jqAsOf.After(asOf) {
		t.Fatalf("changed upload recomputed a package it did not change: count=%d outdated=%d classification=%s installation version=%s (was %s) as_of=%s (was %s)", jqCount, jqOutdated, jqInstallation, jqInstallationVersion, installationXmin, jqAsOf, asOf)
	}
	var wgetDevices, wgetOutdated int
	var wgetInstallation string
	if err := pool.QueryRow(ctx, `SELECT r.devices_installed, r.outdated_devices, i.installation FROM homebrew_inventory_package_rollups r JOIN homebrew_inventory_package_installation_rollups i USING (kind, tap_key, token) WHERE r.token = 'wget'`).Scan(&wgetDevices, &wgetOutdated, &wgetInstallation); err != nil {
		t.Fatalf("read added rollups: %v", err)
	}
	if wgetDevices != 1 || wgetOutdated != 0 || wgetInstallation != "explicit" {
		t.Fatalf("added rollups devices=%d outdated=%d installation=%s, want 1 0 explicit", wgetDevices, wgetOutdated, wgetInstallation)
	}
	// The full rebuild is the repair path and heals the corrupted package.
	repair := inventorydb.New(pool)
	if err := repair.RebuildInventoryPackageRollups(ctx); err != nil {
		t.Fatalf("repair rollups: %v", err)
	}
	if err := repair.DeleteStaleInventoryPackageRollups(ctx); err != nil {
		t.Fatalf("repair stale rollups: %v", err)
	}
	var total, correct int
	if err := pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE r.devices_installed = 1 AND r.outdated_devices = 0 AND i.installation = 'explicit') FROM homebrew_inventory_package_rollups r FULL JOIN homebrew_inventory_package_installation_rollups i USING (kind, tap_key, token)`).Scan(&total, &correct); err != nil {
		t.Fatalf("read healed rollups: %v", err)
	}
	if total != 2 || correct != 2 {
		t.Fatalf("repaired rollups total=%d correct=%d, want 2 each", total, correct)
	}
}

func TestInventoryApplicationRoleCanAcquireRequiredAuthorityLocks(t *testing.T) {
	t.Parallel()
	harness := startInventorySchema(t)
	ctx := context.Background()
	tokenDigest := seedInventoryAuthority(ctx, t, harness)
	if err := storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		queries := inventorydb.New(tx)
		locked, err := deviceauthority.ResolveActiveSession(ctx, tx, endpoint.SessionTokenDigest(tokenDigest))
		if err != nil {
			return err
		}
		deviceID, err := uuid.Parse(locked.DeviceID)
		if err != nil {
			return err
		}
		devicePG := pgconv.UUID(deviceID)
		if _, err := queries.LockInventoryInstance(ctx); err != nil {
			return err
		}
		_, err = queries.LockInventoryHead(ctx, devicePG)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		snapshot, err := protocol.DecodeHomebrewInventorySnapshotV2(validInventorySnapshot(t, now.Add(-time.Minute), "1"))
		if err != nil {
			return err
		}
		packages, err := normalizedPackages(snapshot)
		if err != nil {
			return err
		}
		observationID := uuid.New()
		if err := queries.InsertInventoryEvidenceDescriptor(ctx, inventorydb.InsertInventoryEvidenceDescriptorParams{DeviceID: devicePG, EvidenceDigest: []byte("evidence"), RawByteLength: 1, CreatedAt: pgconv.Timestamptz(now.UTC())}); err != nil {
			return err
		}
		if _, err := queries.GetInventoryEvidenceDescriptor(ctx, inventorydb.GetInventoryEvidenceDescriptorParams{DeviceID: devicePG, EvidenceDigest: []byte("evidence")}); err != nil {
			return err
		}
		if err := queries.InsertInventoryEvidencePayload(ctx, inventorydb.InsertInventoryEvidencePayloadParams{DeviceID: devicePG, EvidenceDigest: []byte("evidence"), CompressedPayload: []byte{1}, CreatedAt: pgconv.Timestamptz(now.UTC())}); err != nil {
			return err
		}
		if err := queries.InsertInventoryObservation(ctx, inventorydb.InsertInventoryObservationParams{DeviceID: devicePG, ObservationID: pgconv.UUID(observationID), CollectedAt: pgconv.Timestamptz(now.Add(-time.Minute).UTC()), AcceptedAt: pgconv.Timestamptz(now.UTC()), AgentVersion: snapshot.AgentVersion, HomebrewVersion: snapshot.SourceVersions.HomebrewVersion, ContentHash: snapshot.ContentHash, EvidenceDigest: []byte("evidence"), BecameCurrent: true, ProjectionOutcome: "baseline"}); err != nil {
			return err
		}
		catalogueMetadata, err := json.Marshal(snapshot.Content.CatalogueMetadata)
		if err != nil {
			return err
		}
		if err := queries.InsertInventoryHead(ctx, inventorydb.InsertInventoryHeadParams{DeviceID: devicePG, ObservationID: pgconv.UUID(observationID), CollectedAt: pgconv.Timestamptz(now.Add(-time.Minute).UTC()), ContentHash: snapshot.ContentHash, CatalogueMetadata: catalogueMetadata, AcceptedAt: pgconv.Timestamptz(now.UTC())}); err != nil {
			return err
		}
		if err := queries.UpsertInventoryCurrentPackages(ctx, inventorydb.UpsertInventoryCurrentPackagesParams{DeviceID: devicePG, ObservationID: pgconv.UUID(observationID), FirstObservedAt: pgconv.Timestamptz(now.Add(-time.Minute).UTC()), Packages: packages}); err != nil {
			return err
		}
		entry, err := audit.NewHomebrewInventoryObservationAccepted(audit.Server(), deviceID.String(), observationID.String(), now.Add(-time.Minute), now, audit.InventoryProjectionBaseline)
		if err != nil {
			return err
		}
		return audit.NewPostgresAppender().Append(ctx, tx, entry)
	}); err != nil {
		t.Fatalf("acquire inventory authority locks: %v", err)
	}
}

func TestServiceAcceptRollsBackInventoryWhenAuditFails(t *testing.T) {
	t.Parallel()
	harness := startInventorySchema(t)
	ctx := context.Background()
	tokenDigest := seedInventoryAuthority(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), rejectedInventoryAuditAppender{})

	_, err := service.Accept(ctx, endpoint.SessionTokenDigest(tokenDigest), validInventorySnapshot(t, time.Now().UTC().Add(-time.Minute), "1"))
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("audit failure = %v, want unavailable", err)
	}
	var evidence, observations, auditEvents, outboxEvents int
	if err := harness.MigrationPool().QueryRow(ctx, `
		SELECT
		 (SELECT count(*) FROM homebrew_inventory_evidence_descriptors),
		 (SELECT count(*) FROM homebrew_inventory_observations),
		 (SELECT count(*) FROM audit_events),
		 (SELECT count(*) FROM outbox_events)`).Scan(&evidence, &observations, &auditEvents, &outboxEvents); err != nil {
		t.Fatalf("read rollback state: %v", err)
	}
	if evidence != 0 || observations != 0 || auditEvents != 0 || outboxEvents != 0 {
		t.Fatalf("audit failure committed inventory evidence=%d observations=%d audit=%d outbox=%d", evidence, observations, auditEvents, outboxEvents)
	}
}

func TestServiceAcceptOrdersObservationsAndProjectsOnlyTheHead(t *testing.T) {
	t.Parallel()
	harness := startInventorySchema(t)
	ctx := context.Background()
	tokenDigest := seedInventoryAuthority(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)

	baselineRaw := validInventorySnapshot(t, base, "1")
	baseline, err := service.Accept(ctx, endpoint.SessionTokenDigest(tokenDigest), baselineRaw)
	if err != nil || !baseline.Receipt().BecameCurrent() {
		t.Fatalf("baseline = %#v, %v", baseline, err)
	}
	conflictingRaw := withAgentVersion(t, baselineRaw, "other-agent")
	if _, err := service.Accept(ctx, endpoint.SessionTokenDigest(tokenDigest), conflictingRaw); !errors.Is(err, ErrConflict) {
		t.Fatalf("equal-time distinct metadata error = %v, want conflict", err)
	}
	older, err := service.Accept(ctx, endpoint.SessionTokenDigest(tokenDigest), validInventorySnapshot(t, base.Add(-time.Second), "0"))
	if err != nil || older.Receipt().BecameCurrent() {
		t.Fatalf("older = %#v, %v", older, err)
	}
	changedAt := base.Add(time.Second)
	changed, err := service.Accept(ctx, endpoint.SessionTokenDigest(tokenDigest), validInventorySnapshot(t, changedAt, "2"))
	if err != nil || !changed.Receipt().BecameCurrent() {
		t.Fatalf("changed = %#v, %v", changed, err)
	}
	addedAndRemovedAt := changedAt.Add(time.Second)
	addedAndRemoved, err := service.Accept(ctx, endpoint.SessionTokenDigest(tokenDigest), validInventorySnapshotForFormulae(t, addedAndRemovedAt, inventoryFormula{token: "curl", version: "1"}))
	if err != nil || !addedAndRemoved.Receipt().BecameCurrent() {
		t.Fatalf("added/removed = %#v, %v", addedAndRemoved, err)
	}
	freshnessAt := addedAndRemovedAt.Add(time.Second)
	freshnessOnly, err := service.Accept(ctx, endpoint.SessionTokenDigest(tokenDigest), validInventorySnapshotForFormulae(t, freshnessAt, inventoryFormula{token: "curl", version: "1"}))
	if err != nil || !freshnessOnly.Receipt().BecameCurrent() {
		t.Fatalf("freshness-only = %#v, %v", freshnessOnly, err)
	}

	var observations, historyPoints, current, changes, changedCount, addedCount, removedCount int
	if err := harness.MigrationPool().QueryRow(ctx, `
		SELECT
		 (SELECT count(*) FROM homebrew_inventory_observations),
		 (SELECT count(*) FROM homebrew_inventory_observations WHERE projection_outcome IN ('baseline', 'advanced-changed')),
		 (SELECT count(*) FROM device_homebrew_inventory_current_packages),
		 (SELECT count(*) FROM device_homebrew_inventory_package_changes),
		 (SELECT count(*) FROM device_homebrew_inventory_package_changes WHERE change_kind = 'changed'),
		 (SELECT count(*) FROM device_homebrew_inventory_package_changes WHERE change_kind = 'added'),
		 (SELECT count(*) FROM device_homebrew_inventory_package_changes WHERE change_kind = 'removed')`).Scan(&observations, &historyPoints, &current, &changes, &changedCount, &addedCount, &removedCount); err != nil {
		t.Fatalf("read projection: %v", err)
	}
	if observations != 5 || historyPoints != 3 || current != 1 || changes != 3 || changedCount != 1 || addedCount != 1 || removedCount != 1 {
		t.Fatalf("projection observations=%d history=%d current=%d changes=%d changed=%d added=%d removed=%d", observations, historyPoints, current, changes, changedCount, addedCount, removedCount)
	}
	var lastSeenCollectedAt, firstObservedAt time.Time
	if err := harness.MigrationPool().QueryRow(ctx, `
		SELECT observation.last_seen_collected_at, package.first_observed_at
		FROM device_homebrew_inventory_heads AS head
		JOIN homebrew_inventory_observations AS observation
		  ON (observation.device_id, observation.observation_id) = (head.device_id, head.history_observation_id)
		JOIN device_homebrew_inventory_current_packages AS package ON package.device_id = head.device_id`).Scan(&lastSeenCollectedAt, &firstObservedAt); err != nil {
		t.Fatalf("read change-only history projection: %v", err)
	}
	if !lastSeenCollectedAt.Equal(freshnessAt) || !firstObservedAt.Equal(addedAndRemovedAt) {
		t.Fatalf("history last seen=%s first observed=%s, want %s and %s", lastSeenCollectedAt, firstObservedAt, freshnessAt, addedAndRemovedAt)
	}
	var token, catalogueIdentity, catalogueVersion string
	if err := harness.MigrationPool().QueryRow(ctx, `
		SELECT package.token,
		       head.catalogue_metadata -> 0 ->> 'identity',
		       head.catalogue_metadata -> 0 ->> 'availableVersion'
		FROM device_homebrew_inventory_current_packages AS package
		JOIN device_homebrew_inventory_heads AS head ON head.device_id = package.device_id`).Scan(&token, &catalogueIdentity, &catalogueVersion); err != nil {
		t.Fatalf("read current package and catalogue metadata: %v", err)
	}
	if token != "curl" || catalogueIdentity != "homebrew/core/curl" || catalogueVersion != "1" {
		t.Fatalf("current projection token=%q catalogue identity=%q version=%q", token, catalogueIdentity, catalogueVersion)
	}
}

func TestServiceAcceptRecordsInstalledPackageChangeDespiteCatalogueMetadata(t *testing.T) {
	t.Parallel()
	harness := startInventorySchema(t)
	ctx := context.Background()
	tokenDigest := seedInventoryAuthority(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	baselineAt := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	baselineRaw := validInventorySnapshotWithCatalogue(
		t,
		baselineAt,
		[]inventoryFormula{{token: "jq", version: "1"}},
		[]inventoryFormula{{token: "hello", version: "2.12.3"}, {token: "jq", version: "1"}},
	)
	baseline, err := service.Accept(ctx, endpoint.SessionTokenDigest(tokenDigest), baselineRaw)
	if err != nil || !baseline.Receipt().BecameCurrent() {
		t.Fatalf("baseline = %#v, %v", baseline, err)
	}
	laterAt := baselineAt.Add(time.Second)
	later, err := service.Accept(
		ctx,
		endpoint.SessionTokenDigest(tokenDigest),
		validInventorySnapshotForFormulae(
			t,
			laterAt,
			inventoryFormula{token: "hello", version: "2.12.3"},
			inventoryFormula{token: "jq", version: "1"},
		),
	)
	if err != nil || !later.Receipt().BecameCurrent() {
		t.Fatalf("later = %#v, %v", later, err)
	}
	if baseline.Receipt().ID() == later.Receipt().ID() {
		t.Fatalf("observation receipts share id %q", baseline.Receipt().ID())
	}

	var headID string
	var headCollectedAt time.Time
	if err := harness.MigrationPool().QueryRow(ctx, `
		SELECT observation_id::text, collected_at
		FROM device_homebrew_inventory_heads`).Scan(&headID, &headCollectedAt); err != nil {
		t.Fatalf("read inventory head: %v", err)
	}
	if headID != later.Receipt().ID() || !headCollectedAt.After(baseline.Receipt().CollectedAt()) {
		t.Fatalf("head id=%q collected_at=%s, want later id=%q after %s", headID, headCollectedAt, later.Receipt().ID(), baseline.Receipt().CollectedAt())
	}

	var changes int
	if err := harness.MigrationPool().QueryRow(ctx, `
		SELECT count(*)
		FROM device_homebrew_inventory_package_changes
		WHERE kind = 'formula' AND tap_key = 'homebrew/core' AND token = 'hello'
		  AND change_kind = 'added'`).Scan(&changes); err != nil {
		t.Fatalf("count hello package changes: %v", err)
	}
	if changes != 1 {
		t.Fatalf("hello added changes = %d, want 1", changes)
	}
	var afterID string
	var beforeID *string
	var afterFacts []byte
	if err := harness.MigrationPool().QueryRow(ctx, `
		SELECT after_observation_id::text, before_observation_id::text, after_facts
		FROM device_homebrew_inventory_package_changes
		WHERE kind = 'formula' AND tap_key = 'homebrew/core' AND token = 'hello'
		  AND change_kind = 'added'`).Scan(&afterID, &beforeID, &afterFacts); err != nil {
		t.Fatalf("read hello package change: %v", err)
	}
	if afterID != later.Receipt().ID() || beforeID != nil {
		t.Fatalf("hello package change after=%q before=%v, want after=%q before=nil", afterID, beforeID, later.Receipt().ID())
	}
	var facts struct {
		Installed []struct {
			InstalledOnRequest bool `json:"installedOnRequest"`
		} `json:"installed"`
	}
	if err := json.Unmarshal(afterFacts, &facts); err != nil {
		t.Fatalf("decode hello after facts: %v", err)
	}
	if len(facts.Installed) != 1 || !facts.Installed[0].InstalledOnRequest {
		t.Fatalf("hello after facts = %s, want installedOnRequest true", afterFacts)
	}
}

func TestServiceAcceptDoesNotClassifyCatalogueOnlyChangeAsPackageChange(t *testing.T) {
	t.Parallel()
	harness := startInventorySchema(t)
	ctx := context.Background()
	tokenDigest := seedInventoryAuthority(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	baselineAt := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	baselineRaw := validInventorySnapshotWithCatalogue(
		t,
		baselineAt,
		[]inventoryFormula{{token: "curl", version: "1"}},
		[]inventoryFormula{{token: "curl", version: "1"}},
	)
	baseline, err := service.Accept(ctx, endpoint.SessionTokenDigest(tokenDigest), baselineRaw)
	if err != nil {
		t.Fatalf("accept baseline: %v", err)
	}

	laterAt := baselineAt.Add(time.Second)
	laterRaw := validInventorySnapshotWithCatalogue(
		t,
		laterAt,
		[]inventoryFormula{{token: "curl", version: "1"}},
		[]inventoryFormula{{token: "curl", version: "2"}},
	)
	later, err := service.Accept(ctx, endpoint.SessionTokenDigest(tokenDigest), laterRaw)
	if err != nil {
		t.Fatalf("accept catalogue-only change: %v", err)
	}

	var outcome string
	var complete bool
	var changes int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT observation.projection_outcome,
		       observation.package_changes_complete,
		       (SELECT count(*)
		          FROM device_homebrew_inventory_package_changes AS change
		         WHERE change.device_id = observation.device_id
		           AND change.after_observation_id = observation.observation_id)
		  FROM homebrew_inventory_observations AS observation
		 WHERE observation.device_id = (SELECT device_id FROM device_sessions WHERE token_digest = $1)
		   AND observation.observation_id = $2`, tokenDigest, later.Receipt().ID()).Scan(&outcome, &complete, &changes); err != nil {
		t.Fatalf("read catalogue-only projection: %v", err)
	}
	if outcome == "advanced-changed" || !complete || changes != 0 {
		t.Fatalf("catalogue-only projection outcome=%q complete=%t changes=%d, want non-changed, complete, zero changes (baseline=%s)", outcome, complete, changes, baseline.Receipt().ID())
	}
}

func TestServiceAcceptPreservesPackageFirstObservedAcrossVersionChanges(t *testing.T) {
	t.Parallel()
	harness := startInventorySchema(t)
	ctx := context.Background()
	tokenDigest := seedInventoryAuthority(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	baselineAt := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)

	baseline, err := service.Accept(ctx, endpoint.SessionTokenDigest(tokenDigest), validInventorySnapshotForFormulae(t, baselineAt, inventoryFormula{token: "curl", version: "1"}))
	if err != nil {
		t.Fatalf("accept baseline: %v", err)
	}
	changedAt := baselineAt.Add(time.Minute)
	changed, err := service.Accept(ctx, endpoint.SessionTokenDigest(tokenDigest), validInventorySnapshotForFormulae(t, changedAt, inventoryFormula{token: "curl", version: "2"}))
	if err != nil {
		t.Fatalf("accept changed inventory: %v", err)
	}

	var observationID string
	var firstObservedAt time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT observation_id::text, first_observed_at
		FROM device_homebrew_inventory_current_packages
		WHERE kind = 'formula' AND tap_key = 'homebrew/core' AND token = 'curl'`).Scan(&observationID, &firstObservedAt); err != nil {
		t.Fatalf("read package presence interval: %v", err)
	}
	if observationID != changed.Receipt().ID() || !firstObservedAt.Equal(baseline.Receipt().CollectedAt()) {
		t.Fatalf("package observation=%q first=%s, want observation=%q first=%s", observationID, firstObservedAt, changed.Receipt().ID(), baseline.Receipt().CollectedAt())
	}
}

func TestServiceAcceptRejectsInvalidOrRevokedAuthorityWithoutEffects(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		mutate func(context.Context, *testing.T, *testdb.Harness, []byte)
	}{
		{
			name: "endpoint",
			mutate: func(ctx context.Context, t *testing.T, harness *testdb.Harness, token []byte) {
				t.Helper()
				if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE managed_endpoints SET status = 'revoked' WHERE id = (SELECT device_id FROM device_sessions WHERE token_digest = $1)`, token); err != nil {
					t.Fatalf("revoke endpoint: %v", err)
				}
			},
		},
		{
			name: "key",
			mutate: func(ctx context.Context, t *testing.T, harness *testdb.Harness, token []byte) {
				t.Helper()
				if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_keys SET status = 'revoked' WHERE id = (SELECT key_id FROM device_sessions WHERE token_digest = $1)`, token); err != nil {
					t.Fatalf("revoke key: %v", err)
				}
			},
		},
		{
			name: "session",
			mutate: func(ctx context.Context, t *testing.T, harness *testdb.Harness, token []byte) {
				t.Helper()
				if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_sessions SET status = 'revoked' WHERE token_digest = $1`, token); err != nil {
					t.Fatalf("revoke session: %v", err)
				}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			harness := startInventorySchema(t)
			ctx := context.Background()
			tokenDigest := seedInventoryAuthority(ctx, t, harness)
			test.mutate(ctx, t, harness, tokenDigest)
			service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
			if _, err := service.Accept(ctx, endpoint.SessionTokenDigest(tokenDigest), validInventorySnapshot(t, time.Now().UTC().Add(-time.Minute), "1")); !errors.Is(err, ErrInvalidState) {
				t.Fatalf("accept after revocation = %v, want invalid state", err)
			}
			assertNoInventoryEffects(ctx, t, harness)
		})
	}
}

func TestServiceAcceptRejectsMalformedAndFutureSnapshotsWithoutEffects(t *testing.T) {
	t.Parallel()
	harness := startInventorySchema(t)
	ctx := context.Background()
	tokenDigest := seedInventoryAuthority(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	if _, err := service.Accept(ctx, endpoint.SessionTokenDigest(tokenDigest), []byte(`{"invalid":true}`)); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("malformed snapshot = %v, want invalid input", err)
	}
	future := time.Now().UTC().Add(time.Duration(protocol.HomebrewInventoryFutureSkewSeconds)*time.Second + time.Second)
	if _, err := service.Accept(ctx, endpoint.SessionTokenDigest(tokenDigest), validInventorySnapshot(t, future, "1")); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("future snapshot = %v, want invalid input", err)
	}
	assertNoInventoryEffects(ctx, t, harness)
}

func TestServiceAcceptRejectsEndpointUpdateVariantMismatchWithoutEffects(t *testing.T) {
	t.Parallel()
	harness := startInventorySchema(t)
	ctx := context.Background()
	tokenDigest := seedInventoryAuthority(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	raw := withEndpointUpdateVariant(t, validInventorySnapshot(t, time.Now().UTC().Add(-time.Minute), "1"), "production")

	if _, err := service.Accept(ctx, endpoint.SessionTokenDigest(tokenDigest), raw); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("variant mismatch = %v, want invalid state", err)
	}
	assertNoInventoryEffects(ctx, t, harness)
	var storedVariant string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT endpoint_update_variant FROM managed_endpoints WHERE id = (SELECT device_id FROM device_sessions WHERE token_digest = $1)`, tokenDigest).Scan(&storedVariant); err != nil {
		t.Fatal(err)
	}
	if storedVariant != "test" {
		t.Fatalf("mismatch mutated endpoint variant to %q", storedVariant)
	}
}

func TestServiceAcceptConcurrentReplayHasOneEffect(t *testing.T) {
	t.Parallel()
	harness := startInventorySchema(t)
	ctx := context.Background()
	tokenDigest := seedInventoryAuthority(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	raw := validInventorySnapshot(t, time.Now().UTC().Add(-time.Minute), "1")
	start := make(chan struct{})
	results := make(chan Result, 2)
	errorsCh := make(chan error, 2)
	var wait sync.WaitGroup
	for range 2 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			result, err := service.Accept(ctx, endpoint.SessionTokenDigest(tokenDigest), raw)
			results <- result
			errorsCh <- err
		}()
	}
	close(start)
	wait.Wait()
	close(results)
	close(errorsCh)
	var committed, replayed int
	for err := range errorsCh {
		if err != nil {
			t.Fatalf("concurrent accept: %v", err)
		}
	}
	for result := range results {
		switch result.Status() {
		case "committed":
			committed++
		case "replayed":
			replayed++
		default:
			t.Fatalf("concurrent status = %q", result.Status())
		}
	}
	if committed != 1 || replayed != 1 {
		t.Fatalf("concurrent statuses committed=%d replayed=%d", committed, replayed)
	}
	var observations, auditEvents int
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM homebrew_inventory_observations), (SELECT count(*) FROM audit_events)`).Scan(&observations, &auditEvents); err != nil {
		t.Fatalf("read concurrent effects: %v", err)
	}
	if observations != 1 || auditEvents != 1 {
		t.Fatalf("concurrent effects observations=%d audit=%d", observations, auditEvents)
	}
}

func assertNoInventoryEffects(ctx context.Context, t *testing.T, harness *testdb.Harness) {
	t.Helper()
	var evidence, observations, auditEvents int
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM homebrew_inventory_evidence_descriptors), (SELECT count(*) FROM homebrew_inventory_observations), (SELECT count(*) FROM audit_events)`).Scan(&evidence, &observations, &auditEvents); err != nil {
		t.Fatalf("read inventory effects: %v", err)
	}
	if evidence != 0 || observations != 0 || auditEvents != 0 {
		t.Fatalf("unexpected inventory effects evidence=%d observations=%d audit=%d", evidence, observations, auditEvents)
	}
}

type rejectedInventoryAuditAppender struct{}

func (rejectedInventoryAuditAppender) Append(context.Context, audit.Transaction, audit.Entry) error {
	return errors.New("audit unavailable")
}

func TestNormalizedPackagesPreservesCompoundSPDXLicenseVerbatim(t *testing.T) {
	tap := "homebrew/core"
	license := "Apache-2.0 OR MIT"
	snapshot := protocol.HomebrewInventorySnapshotV2{Content: protocol.HomebrewInventoryContentV2{
		Installed: protocol.HomebrewInventoryContentV1{Formulae: []protocol.HomebrewInventoryFormulaV1{{
			Identity:  protocol.HomebrewInventoryIdentityV1{Kind: protocol.HomebrewInventoryPackageKindV1Formula, Tap: &tap, Token: "example"},
			Installed: []protocol.HomebrewInventoryInstalledVersionV1{{Version: "1", InstalledOnRequest: true}},
			License:   &license, LicenseTruncated: false,
		}}},
	}}

	packages, err := normalizedPackages(snapshot)
	if err != nil {
		t.Fatalf("normalize packages: %v", err)
	}
	var rows []struct {
		Facts struct {
			License *string `json:"license"`
		} `json:"facts"`
	}
	if err := json.Unmarshal(packages, &rows); err != nil {
		t.Fatalf("decode normalized packages: %v", err)
	}
	if len(rows) != 1 || rows[0].Facts.License == nil || *rows[0].Facts.License != license {
		t.Fatalf("normalized licence = %#v, want verbatim %q", rows, license)
	}
}

func TestServiceAcceptPersistsCompoundSPDXLicenseVerbatim(t *testing.T) {
	t.Parallel()
	harness := startInventorySchema(t)
	ctx := context.Background()
	tokenDigest := seedInventoryAuthority(ctx, t, harness)
	license := "Apache-2.0 OR MIT"
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	if _, err := service.Accept(ctx, endpoint.SessionTokenDigest(tokenDigest), validInventorySnapshotForFormulae(t, time.Now().UTC().Add(-time.Minute), inventoryFormula{token: "example", version: "1", license: &license})); err != nil {
		t.Fatalf("accept inventory: %v", err)
	}
	var stored *string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT license FROM device_homebrew_inventory_current_packages WHERE token = 'example'`).Scan(&stored); err != nil {
		t.Fatalf("read persisted licence: %v", err)
	}
	if stored == nil || *stored != license {
		t.Fatalf("persisted licence = %v, want verbatim %q", stored, license)
	}
}

func validInventorySnapshot(t *testing.T, collectedAt time.Time, version string) []byte {
	return validInventorySnapshotForFormulae(t, collectedAt, inventoryFormula{token: "jq", version: version})
}

type inventoryFormula struct {
	token              string
	version            string
	additionalVersions []string
	tap                string
	license            *string
}

func validInventorySnapshotForFormulae(t *testing.T, collectedAt time.Time, formulae ...inventoryFormula) []byte {
	return validInventorySnapshotWithCatalogue(t, collectedAt, formulae, formulae)
}

func validInventorySnapshotWithCatalogue(t *testing.T, collectedAt time.Time, installedFormulae, catalogueFormulae []inventoryFormula) []byte {
	t.Helper()
	installed := make([]protocol.HomebrewInventoryFormulaV1, 0, len(installedFormulae))
	for _, formula := range installedFormulae {
		tap := formula.tap
		if tap == "" {
			tap = "homebrew/core"
		}
		versions := []protocol.HomebrewInventoryInstalledVersionV1{{Version: formula.version, InstalledOnRequest: true}}
		for _, version := range formula.additionalVersions {
			versions = append(versions, protocol.HomebrewInventoryInstalledVersionV1{Version: version, InstalledOnRequest: true})
		}
		installed = append(installed, protocol.HomebrewInventoryFormulaV1{
			Identity:  protocol.HomebrewInventoryIdentityV1{Kind: protocol.HomebrewInventoryPackageKindV1Formula, Tap: &tap, Token: formula.token},
			Installed: versions,
			License:   formula.license, LicenseTruncated: false,
		})
	}
	catalogueMetadata := make([]protocol.HomebrewInventoryCatalogueMetadataEntryV2, 0, len(catalogueFormulae))
	for _, formula := range catalogueFormulae {
		catalogueMetadata = append(catalogueMetadata, protocol.HomebrewInventoryCatalogueMetadataEntryV2{
			Kind: protocol.HomebrewInventoryPackageKindV1Formula, Identity: "homebrew/core/" + formula.token,
			DisplayName: formula.token, AvailableVersion: &formula.version,
			Availability: protocol.HomebrewInventoryCatalogueAvailabilityV2{Platform: "macos", Architecture: "arm64", Status: "no-bottle"},
		})
	}
	snapshot := protocol.HomebrewInventorySnapshotV2{
		CollectedAt:  collectedAt.UTC().Format("2006-01-02T15:04:05.000Z"),
		AgentVersion: "test-agent",
		SourceVersions: protocol.HomebrewInventorySourceVersionsV1{
			HomebrewVersion: "test-homebrew",
		},
		Content: protocol.HomebrewInventoryContentV2{
			HashRevision: "brewmdm.homebrew-inventory-content/v2.2",
			Installed: protocol.HomebrewInventoryContentV1{
				HashRevision: "brewmdm.homebrew-inventory-content/v1.2",
				SourceFormat: "homebrew-info-json-v2",
				Formulae:     installed,
			},
			Outdated:          protocol.HomebrewInventoryOutdatedProjectionV2{SourceFormat: "homebrew-outdated-json-v2"},
			CatalogueMetadata: catalogueMetadata,
		},
	}
	hash, err := protocol.HashHomebrewInventoryContentV2(snapshot.Content)
	if err != nil {
		t.Fatalf("hash test inventory: %v", err)
	}
	snapshot.ContentHash = hash
	raw, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatalf("encode test inventory: %v", err)
	}
	return withEndpointUpdateVariant(t, raw, "test")
}

func withEndpointUpdateVariant(t *testing.T, raw []byte, variant string) []byte {
	t.Helper()
	var value map[string]any
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatalf("decode test snapshot variant: %v", err)
	}
	value["endpointUpdateVariant"] = variant
	result, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("encode test snapshot variant: %v", err)
	}
	return result
}

func withAgentVersion(t *testing.T, raw []byte, agentVersion string) []byte {
	t.Helper()
	var snapshot map[string]any
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		t.Fatalf("decode test snapshot: %v", err)
	}
	snapshot["agentVersion"] = agentVersion
	result, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatalf("encode test snapshot: %v", err)
	}
	return result
}

func seedInventoryAuthority(ctx context.Context, t *testing.T, harness *testdb.Harness, endpointCreatedAt ...time.Time) []byte {
	t.Helper()
	return seedInventoryAuthorityOnSchema(ctx, t, harness, false, endpointCreatedAt...)
}

func seedInventoryAuthorityOnSchema(ctx context.Context, t *testing.T, harness *testdb.Harness, bindMac bool, endpointCreatedAt ...time.Time) []byte {
	t.Helper()
	// Historical read fixtures insert the endpoint before its retained evidence;
	// ordinary current-service fixtures keep the original database-time default.
	var createdAt *time.Time
	if len(endpointCreatedAt) > 0 {
		createdAt = &endpointCreatedAt[0]
	}
	deviceID, keyID, challengeID, sessionID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	tokenDigest := []byte(uuid.NewString())
	var seedErr error
	if bindMac {
		_, seedErr = harness.ApplicationPool().Exec(ctx, `
			INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix)
			VALUES ($1, 'Inventory service endpoint ' || $1::uuid::text, 'test', 'active', gen_random_uuid(), COALESCE($2, clock_timestamp()), 'macos', '/opt/homebrew')`, deviceID, createdAt)
	} else {
		_, seedErr = harness.ApplicationPool().Exec(ctx, `
			INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at)
			VALUES ($1, 'Inventory service endpoint', 'test', 'active', gen_random_uuid(), COALESCE($2, clock_timestamp()))`, deviceID, createdAt)
	}
	if seedErr != nil {
		t.Fatalf("seed inventory endpoint: %v", seedErr)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at)
		VALUES ($1, $2, 1, $3, 'active', clock_timestamp())`, keyID, deviceID, []byte("inventory-public-key")); err != nil {
		t.Fatalf("seed inventory key: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_authentication_challenges (
			id, device_id, key_id, challenge_digest, body_digest, purpose, status, issued_at, expires_at, consumed_at
		) VALUES ($1, $2, $3, $4, $5, 'device-session', 'consumed', clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp())`,
		challengeID, deviceID, keyID, []byte("inventory-challenge"), []byte("inventory-body")); err != nil {
		t.Fatalf("seed inventory authentication challenge: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_sessions (
			id, device_id, key_id, authentication_challenge_id, token_digest, status,
			created_at, last_seen_at, idle_expires_at, absolute_expires_at
		) VALUES ($1, $2, $3, $4, $5, 'active', clock_timestamp(), clock_timestamp(),
			clock_timestamp() + interval '1 hour', clock_timestamp() + interval '2 hours')`,
		sessionID, deviceID, keyID, challengeID, tokenDigest); err != nil {
		t.Fatalf("seed inventory session: %v", err)
	}
	return tokenDigest
}

type rollupPackage struct {
	kind, tap, token, version string
	transitive, outdated      bool
}

const (
	rollupFormula = "formula"
	rollupCask    = "cask"
	coreTap       = "homebrew/core"
	acmeTap       = "acme/tools"
)

func (p rollupPackage) key() string { return p.kind + "/" + p.tap + "/" + p.token }

// rollupSnapshot builds a valid v2 snapshot that carries formulae and casks,
// transitive installs and outdated flags, which the shared helpers cannot.
func rollupSnapshot(t *testing.T, collectedAt time.Time, packages ...rollupPackage) []byte {
	t.Helper()
	sorted := append([]rollupPackage(nil), packages...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].tap != sorted[j].tap {
			return sorted[i].tap < sorted[j].tap
		}
		return sorted[i].token < sorted[j].token
	})
	formulae := []protocol.HomebrewInventoryFormulaV1{}
	casks := []protocol.HomebrewInventoryCaskV1{}
	outdated := protocol.HomebrewInventoryOutdatedProjectionV2{SourceFormat: "homebrew-outdated-json-v2", Formulae: []protocol.HomebrewInventoryOutdatedRecordV2{}, Casks: []protocol.HomebrewInventoryOutdatedRecordV2{}}
	for _, p := range sorted {
		if p.kind == rollupCask {
			identity := protocol.HomebrewInventoryIdentityV1{Kind: protocol.HomebrewInventoryPackageKindV1Cask, Token: p.token}
			casks = append(casks, protocol.HomebrewInventoryCaskV1{Identity: identity, InstalledVersion: p.version, Outdated: p.outdated})
			if p.outdated {
				outdated.Casks = append(outdated.Casks, protocol.HomebrewInventoryOutdatedRecordV2{Identity: identity, InstalledVersions: []string{p.version}, CurrentVersion: "99.0"})
			}
			continue
		}
		tap := p.tap
		identity := protocol.HomebrewInventoryIdentityV1{Kind: protocol.HomebrewInventoryPackageKindV1Formula, Tap: &tap, Token: p.token}
		formulae = append(formulae, protocol.HomebrewInventoryFormulaV1{
			Identity: identity, Installed: []protocol.HomebrewInventoryInstalledVersionV1{{Version: p.version, InstalledOnRequest: !p.transitive}}, Outdated: p.outdated,
		})
		if p.outdated {
			outdated.Formulae = append(outdated.Formulae, protocol.HomebrewInventoryOutdatedRecordV2{Identity: identity, InstalledVersions: []string{p.version}, CurrentVersion: "99.0"})
		}
	}
	snapshot := protocol.HomebrewInventorySnapshotV2{
		CollectedAt:    collectedAt.UTC().Format("2006-01-02T15:04:05.000Z"),
		AgentVersion:   "test-agent",
		SourceVersions: protocol.HomebrewInventorySourceVersionsV1{HomebrewVersion: "test-homebrew"},
		Content: protocol.HomebrewInventoryContentV2{
			HashRevision: "brewmdm.homebrew-inventory-content/v2.2",
			Installed: protocol.HomebrewInventoryContentV1{
				HashRevision: "brewmdm.homebrew-inventory-content/v1.2", SourceFormat: "homebrew-info-json-v2", Formulae: formulae, Casks: casks,
			},
			Outdated:          outdated,
			CatalogueMetadata: []protocol.HomebrewInventoryCatalogueMetadataEntryV2{},
		},
	}
	hash, err := protocol.HashHomebrewInventoryContentV2(snapshot.Content)
	if err != nil {
		t.Fatalf("hash rollup inventory: %v", err)
	}
	snapshot.ContentHash = hash
	raw, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatalf("encode rollup inventory: %v", err)
	}
	return withEndpointUpdateVariant(t, raw, "test")
}

func rollupTables(ctx context.Context, t *testing.T, harness *testdb.Harness) string {
	t.Helper()
	var counts, classifications string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY kind, tap_key, token), '[]'::jsonb)::text FROM homebrew_inventory_package_rollups r`).Scan(&counts); err != nil {
		t.Fatalf("read package rollups: %v", err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY kind, tap_key, token), '[]'::jsonb)::text FROM homebrew_inventory_package_installation_rollups r`).Scan(&classifications); err != nil {
		t.Fatalf("read installation rollups: %v", err)
	}
	return counts + "\n" + classifications
}

// rollupVersions returns the row version (xmin) of every rollup row by table
// and package key, so a test can tell a physically rewritten row from an
// untouched one.
func rollupVersions(ctx context.Context, t *testing.T, harness *testdb.Harness) map[string]string {
	t.Helper()
	versions := map[string]string{}
	for _, table := range []string{"homebrew_inventory_package_rollups", "homebrew_inventory_package_installation_rollups"} {
		rows, err := harness.ApplicationPool().Query(ctx, `SELECT kind || '/' || tap_key || '/' || token, xmin::text FROM `+table)
		if err != nil {
			t.Fatalf("read %s versions: %v", table, err)
		}
		for rows.Next() {
			var key, version string
			if err := rows.Scan(&key, &version); err != nil {
				rows.Close()
				t.Fatalf("scan %s version: %v", table, err)
			}
			versions[table+" "+key] = version
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			t.Fatalf("read %s versions: %v", table, err)
		}
	}
	return versions
}

func rollupRowCount(ctx context.Context, t *testing.T, harness *testdb.Harness, token string) int {
	t.Helper()
	var count int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM homebrew_inventory_package_rollups WHERE token = $1) + (SELECT count(*) FROM homebrew_inventory_package_installation_rollups WHERE token = $1)`, token).Scan(&count); err != nil {
		t.Fatalf("count rollup rows: %v", err)
	}
	return count
}

func TestIncrementalPackageRollupsEqualFullRebuild(t *testing.T) {
	t.Parallel()
	harness := startInventorySchema(t)
	ctx := context.Background()
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	oracle := inventorydb.New(harness.ApplicationPool())
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	tokens := make([][]byte, 5)
	for device := range tokens {
		tokens[device] = endpoint.SessionTokenDigest(seedInventoryAuthority(ctx, t, harness))
	}
	jq := rollupPackage{kind: rollupFormula, tap: coreTap, token: "jq", version: "1"}
	jqOutdated := rollupPackage{kind: rollupFormula, tap: coreTap, token: "jq", version: "1", outdated: true}
	jqNext := rollupPackage{kind: rollupFormula, tap: coreTap, token: "jq", version: "2"}
	wget := rollupPackage{kind: rollupFormula, tap: coreTap, token: "wget", version: "1"}
	wgetTransitive := rollupPackage{kind: rollupFormula, tap: coreTap, token: "wget", version: "1", transitive: true}
	tree := rollupPackage{kind: rollupFormula, tap: coreTap, token: "tree", version: "1"}
	treeTransitive := rollupPackage{kind: rollupFormula, tap: coreTap, token: "tree", version: "1", transitive: true}
	gizmo := rollupPackage{kind: rollupFormula, tap: acmeTap, token: "gizmo", version: "1"}
	firefox := rollupPackage{kind: rollupCask, token: "firefox", version: "1"}

	held := make([][]rollupPackage, len(tokens))
	steps := []struct {
		label    string
		device   int
		packages []rollupPackage
	}{
		{"A baseline", 0, []rollupPackage{jq, wgetTransitive}},
		{"B baseline", 1, []rollupPackage{jq, treeTransitive}},
		{"C baseline with outdated, cask and tapped formula", 2, []rollupPackage{jqOutdated, firefox, gizmo}},
		{"D baseline requests a package another device holds transitively", 3, []rollupPackage{wget}},
		{"E baseline", 4, []rollupPackage{treeTransitive}},
		{"A adds a formula and a cask", 0, []rollupPackage{jq, wgetTransitive, treeTransitive, firefox}},
		{"B upgrade flips outdated on", 1, []rollupPackage{jqOutdated, treeTransitive}},
		{"C upgrade flips outdated off", 2, []rollupPackage{jqNext, firefox, gizmo}},
		{"A removes a package other devices still hold", 0, []rollupPackage{wgetTransitive, treeTransitive, firefox}},
		{"D adds one package and removes the explicit install", 3, []rollupPackage{tree}},
		{"C removes the last copy of a tapped formula", 2, []rollupPackage{jqNext, firefox}},
		{"B removes the last outdated copy and changes class", 1, []rollupPackage{jqNext, tree}},
	}
	for index, step := range steps {
		before := rollupVersions(ctx, t, harness)
		touched := map[string]bool{}
		for _, p := range held[step.device] {
			touched[p.key()] = true
		}
		for _, p := range step.packages {
			touched[p.key()] = true
		}
		result, err := service.Accept(ctx, tokens[step.device], rollupSnapshot(t, base.Add(time.Duration(index+1)*time.Second), step.packages...))
		if err != nil || result.Status() != "committed" || !result.Receipt().BecameCurrent() || !result.Receipt().PackagesChanged() {
			t.Fatalf("%s: accept = %#v, %v", step.label, result, err)
		}
		held[step.device] = step.packages
		after := rollupVersions(ctx, t, harness)
		for key, version := range before {
			parts := strings.SplitN(key, " ", 2)
			if touched[parts[1]] {
				continue
			}
			if after[key] != version {
				t.Fatalf("%s: rollup row %s of a package this device never held was rewritten (xmin %s -> %s)", step.label, key, version, after[key])
			}
		}
		incremental := rollupTables(ctx, t, harness)
		if err := oracle.RebuildInventoryPackageRollups(ctx); err != nil {
			t.Fatalf("%s: full rebuild: %v", step.label, err)
		}
		if err := oracle.DeleteStaleInventoryPackageRollups(ctx); err != nil {
			t.Fatalf("%s: full stale delete: %v", step.label, err)
		}
		if rebuilt := rollupTables(ctx, t, harness); rebuilt != incremental {
			t.Fatalf("%s: incremental rollups differ from the full rebuild\nincremental: %s\nrebuilt:     %s", step.label, incremental, rebuilt)
		}
		if step.label == "C baseline with outdated, cask and tapped formula" && rollupRowCount(ctx, t, harness, "gizmo") != 2 {
			t.Fatalf("%s: tapped formula has no rollup rows", step.label)
		}
		if step.label == "C removes the last copy of a tapped formula" && rollupRowCount(ctx, t, harness, "gizmo") != 0 {
			t.Fatalf("%s: removed package kept its rollup rows", step.label)
		}
	}
	if total := rollupRowCount(ctx, t, harness, "jq") + rollupRowCount(ctx, t, harness, "firefox"); total != 4 {
		t.Fatalf("final rollup rows for jq and firefox = %d, want 4", total)
	}
}

type statementLog struct {
	sync.Mutex
	names []string
}

func (l *statementLog) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	name := "unnamed"
	if rest, ok := strings.CutPrefix(data.SQL, "-- name: "); ok {
		name, _, _ = strings.Cut(rest, " ")
	}
	l.Lock()
	defer l.Unlock()
	l.names = append(l.names, name)
	return ctx
}
func (*statementLog) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func (l *statementLog) take() []string {
	l.Lock()
	defer l.Unlock()
	names := l.names
	l.names = nil
	return names
}

// This pool serves one synchronous upload at a time. Measure client query
// time and direct DML counts, not server CPU or writes inside triggers.
type uploadTrace struct {
	statementLog
	start   time.Time
	elapsed time.Duration
	writes  int64
}

func (l *uploadTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	l.start = time.Now()
	return l.statementLog.TraceQueryStart(ctx, conn, data)
}

func (l *uploadTrace) TraceQueryEnd(_ context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	l.elapsed += time.Since(l.start)
	if tag := data.CommandTag; tag.Insert() || tag.Update() || tag.Delete() {
		l.writes += tag.RowsAffected()
	}
}

func TestInventoryPackageComparisonStatements(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startInventorySchema(t)
	token := endpoint.SessionTokenDigest(seedInventoryAuthority(ctx, t, h))
	cfg := h.ApplicationPool().Config()
	trace := &uploadTrace{}
	cfg.MaxConns = 1
	cfg.ConnConfig.Tracer = trace
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	service := NewService(pool, audit.NewPostgresAppender())
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	packages := make([]rollupPackage, 128)
	for i := range packages {
		packages[i] = rollupPackage{kind: rollupFormula, tap: coreTap, token: fmt.Sprintf("tool-%03d", i), version: "1"}
	}
	for step, tc := range []struct {
		name        string
		version     string
		changed     bool
		comparisons int
	}{
		{"baseline", "1", true, 0},
		{"unchanged", "1", false, 0},
		{"one upgrade", "2", true, 1},
	} {
		packages[0].version = tc.version
		raw := rollupSnapshot(t, base.Add(time.Duration(step)*time.Minute), packages...)
		trace.take()
		trace.elapsed, trace.writes = 0, 0
		result, err := service.Accept(ctx, token, raw)
		if err != nil || result.Status() != "committed" || !result.Receipt().BecameCurrent() || result.Receipt().PackagesChanged() != tc.changed {
			t.Fatalf("%s: accept = %#v, %v", tc.name, result, err)
		}
		statements := trace.take()
		comparisons := 0
		for _, name := range statements {
			if name == "InventoryPackagesChanged" {
				comparisons++
			}
		}
		t.Logf("%s: %d statements, %d direct row writes, %s query time", tc.name, len(statements), trace.writes, trace.elapsed)
		if comparisons != tc.comparisons {
			t.Errorf("%s: %d package comparisons, want %d", tc.name, comparisons, tc.comparisons)
		}
	}
}

func TestChangedSnapshotStatementsDoNotScaleWithFleetSize(t *testing.T) {
	t.Parallel()
	harness := startInventorySchema(t)
	ctx := context.Background()
	config := harness.ApplicationPool().Config()
	log := &statementLog{}
	config.ConnConfig.Tracer = log
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatalf("open traced pool: %v", err)
	}
	t.Cleanup(pool.Close)
	service := NewService(pool, audit.NewPostgresAppender())
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	tick := 0
	accept := func(token []byte, packages ...rollupPackage) []string {
		t.Helper()
		tick++
		log.take()
		result, err := service.Accept(ctx, token, rollupSnapshot(t, base.Add(time.Duration(tick)*time.Second), packages...))
		if err != nil || result.Status() != "committed" || !result.Receipt().PackagesChanged() {
			t.Fatalf("accept = %#v, %v", result, err)
		}
		return log.take()
	}
	jq := rollupPackage{kind: rollupFormula, tap: coreTap, token: "jq", version: "1"}
	wget := rollupPackage{kind: rollupFormula, tap: coreTap, token: "wget", version: "1"}
	tree := rollupPackage{kind: rollupFormula, tap: coreTap, token: "tree", version: "1"}
	target := endpoint.SessionTokenDigest(seedInventoryAuthority(ctx, t, harness))
	addDevices := func(count int) {
		for range count {
			accept(endpoint.SessionTokenDigest(seedInventoryAuthority(ctx, t, harness)), jq, wget, tree)
		}
	}
	// Both measured uploads carry three packages and change one of them, so
	// only the size of the fleet differs between them.
	addDevices(2)
	accept(target, jq, wget, tree)
	jq.version = "2"
	small := accept(target, jq, wget, tree)
	addDevices(10)
	jq.version = "3"
	large := accept(target, jq, wget, tree)
	if fmt.Sprint(small) != fmt.Sprint(large) {
		t.Fatalf("statements for a changed snapshot depend on the fleet\nsmall: %v\nlarge: %v", small, large)
	}
	for _, name := range large {
		if name == "RebuildInventoryPackageRollups" || name == "DeleteStaleInventoryPackageRollups" {
			t.Fatalf("a changed snapshot ran the full rollup statement %s: %v", name, large)
		}
	}
	var applied bool
	for _, name := range large {
		applied = applied || name == "ApplyAddedInventoryPackageRollups"
	}
	if !applied {
		t.Fatalf("a changed snapshot did not run the incremental rollup statements: %v", large)
	}
}
