package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestInventoryAcceptancePopulatesPackageTaxonomy(t *testing.T) {
	t.Parallel()
	harness := startInventorySchema(t)
	ctx := context.Background()
	token := seedInventoryAuthority(ctx, t, harness)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	accept := func(at time.Time, description, identity string) {
		t.Helper()
		var snapshot protocol.HomebrewInventorySnapshotV2
		if err := json.Unmarshal(validInventorySnapshot(t, at, "1"), &snapshot); err != nil {
			t.Fatal(err)
		}
		snapshot.Content.CatalogueMetadata[0].Description = &description
		snapshot.Content.CatalogueMetadata[0].Identity = identity
		hash, err := protocol.HashHomebrewInventoryContentV2(snapshot.Content)
		if err != nil {
			t.Fatal(err)
		}
		snapshot.ContentHash = hash
		raw, err := json.Marshal(snapshot)
		if err != nil {
			t.Fatal(err)
		}
		raw = withEndpointUpdateVariant(t, raw, "test")
		if _, err := service.Accept(ctx, endpoint.SessionTokenDigest(token), raw); err != nil {
			t.Fatal(err)
		}
	}
	read := func() (string, []string, time.Time) {
		t.Helper()
		var description string
		var tags []string
		var derived time.Time
		if err := harness.MigrationPool().QueryRow(ctx, `SELECT description, automatic_tags, derived_at FROM package_taxonomy_catalogue WHERE package_kind='formula' AND tap_key='homebrew/core' AND token='jq'`).Scan(&description, &tags, &derived); err != nil {
			t.Fatalf("read taxonomy: %v", err)
		}
		return description, tags, derived
	}
	accept(base, "A database client", "homebrew/core/jq")
	desc, tags, first := read()
	if desc != "A database client" || len(tags) != 1 || tags[0] != "databases" {
		t.Fatalf("initial taxonomy = %q %v", desc, tags)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO package_taxonomy_overrides (package_kind,tap_key,token,operator_tags,updated_at) VALUES ('formula','homebrew/core','jq',ARRAY['security'],clock_timestamp())`); err != nil {
		t.Fatal(err)
	}
	accept(base.Add(time.Second), "A database client", "homebrew/core/jq")
	_, _, unchanged := read()
	if !unchanged.Equal(first) {
		t.Fatal("unchanged metadata refreshed derived_at")
	}
	accept(base.Add(2*time.Second), "A web browser", "homebrew/core/jq")
	desc, tags, changed := read()
	if desc != "A web browser" || len(tags) != 1 || tags[0] != "browsers" || !changed.After(first) {
		t.Fatalf("changed taxonomy = %q %v %v", desc, tags, changed)
	}
	accept(base.Add(-time.Second), "A security client", "homebrew/core/jq")
	desc, tags, older := read()
	if desc != "A web browser" || len(tags) != 1 || tags[0] != "browsers" || !older.Equal(changed) {
		t.Fatalf("older report changed taxonomy = %q %v", desc, tags)
	}
	accept(base.Add(-2*time.Second), "A security client", "homebrew/core/older-only")
	var olderRows int
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM package_taxonomy_catalogue WHERE token='older-only'`).Scan(&olderRows); err != nil || olderRows != 0 {
		t.Fatalf("older-only rows = %d, %v", olderRows, err)
	}
	var override []string
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT operator_tags FROM package_taxonomy_overrides WHERE token='jq'`).Scan(&override); err != nil || len(override) != 1 || override[0] != "security" {
		t.Fatalf("override = %v, %v", override, err)
	}
}

func TestInventorySchemaProvidesRestrictedImmutableEvidenceRelations(t *testing.T) {
	t.Parallel()
	harness := startInventorySchema(t)
	ctx := context.Background()

	for _, relation := range []string{
		"homebrew_inventory_evidence_descriptors",
		"homebrew_inventory_evidence_payloads",
		"homebrew_inventory_observations",
		"device_homebrew_inventory_heads",
		"device_homebrew_inventory_current_packages",
		"device_homebrew_inventory_package_changes",
		"homebrew_inventory_package_rollups",
	} {
		var present bool
		if err := harness.ApplicationPool().QueryRow(ctx, "SELECT to_regclass($1) IS NOT NULL", relation).Scan(&present); err != nil {
			t.Fatalf("inspect inventory relation %q: %v", relation, err)
		}
		if !present {
			t.Fatalf("inventory relation %q is absent", relation)
		}
	}

	deviceID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at)
		VALUES ($1, 'Inventory schema endpoint', 'test', 'active', gen_random_uuid(), clock_timestamp())`, deviceID); err != nil {
		t.Fatalf("seed restricted-role endpoint: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO homebrew_inventory_evidence_descriptors (
			device_id, evidence_digest, codec, raw_byte_length, created_at
		) VALUES ($1, decode('00', 'hex'), 'gzip', 1, clock_timestamp())`, deviceID); err != nil {
		t.Fatalf("insert required evidence descriptor: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		UPDATE homebrew_inventory_evidence_descriptors
		SET raw_byte_length = raw_byte_length + 1
		WHERE device_id = $1`, deviceID); err == nil {
		t.Fatal("application role modified immutable inventory evidence")
	}

	var mayAdvanceHistory, mayRewriteHistory, mayRefreshPackage, mayRewritePackageAge bool
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
			has_column_privilege(current_user, 'homebrew_inventory_observations', 'last_seen_collected_at', 'UPDATE'),
			has_column_privilege(current_user, 'homebrew_inventory_observations', 'content_hash', 'UPDATE'),
			has_column_privilege(current_user, 'device_homebrew_inventory_current_packages', 'facts', 'UPDATE'),
			has_column_privilege(current_user, 'device_homebrew_inventory_current_packages', 'first_observed_at', 'UPDATE')`).Scan(
		&mayAdvanceHistory, &mayRewriteHistory, &mayRefreshPackage, &mayRewritePackageAge,
	); err != nil {
		t.Fatalf("inspect inventory update privileges: %v", err)
	}
	if !mayAdvanceHistory || mayRewriteHistory || !mayRefreshPackage || mayRewritePackageAge {
		t.Fatalf("inventory update privileges history=(%t,%t) package=(%t,%t)", mayAdvanceHistory, mayRewriteHistory, mayRefreshPackage, mayRewritePackageAge)
	}

	var baselineSnapshotSelect, baselineSnapshotInsert, baselineSnapshotUpdate bool
	var baselineRowSelect, baselineRowInsert, baselineRowUpdate bool
	var endpointRowSelect, endpointRowInsert, endpointRowUpdate bool
	var eventSelect, eventInsert, eventUpdate bool
	var eventEventUpdate, eventObservationUpdate, eventBaselineUpdate, eventFactUpdate bool
	var baselineStateUpdate, currentDisagreementUpdate, currentDisagreementDelete bool
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
			has_table_privilege(current_user, 'catalogue_availability_baseline_snapshots', 'SELECT'),
			has_table_privilege(current_user, 'catalogue_availability_baseline_snapshots', 'INSERT'),
			has_table_privilege(current_user, 'catalogue_availability_baseline_snapshots', 'UPDATE'),
			has_table_privilege(current_user, 'catalogue_availability_baseline_rows', 'SELECT'),
			has_table_privilege(current_user, 'catalogue_availability_baseline_rows', 'INSERT'),
			has_table_privilege(current_user, 'catalogue_availability_baseline_rows', 'UPDATE'),
			has_table_privilege(current_user, 'catalogue_availability_endpoint_rows', 'SELECT'),
			has_table_privilege(current_user, 'catalogue_availability_endpoint_rows', 'INSERT'),
			has_table_privilege(current_user, 'catalogue_availability_endpoint_rows', 'UPDATE'),
			has_table_privilege(current_user, 'catalogue_availability_disagreement_events', 'SELECT'),
			has_table_privilege(current_user, 'catalogue_availability_disagreement_events', 'INSERT'),
			has_table_privilege(current_user, 'catalogue_availability_disagreement_events', 'UPDATE'),
			has_column_privilege(current_user, 'catalogue_availability_disagreement_events', 'superseded_by_disagreement_event_id', 'UPDATE'),
			has_column_privilege(current_user, 'catalogue_availability_disagreement_events', 'superseded_by_inventory_observation_id', 'UPDATE'),
			has_column_privilege(current_user, 'catalogue_availability_disagreement_events', 'superseded_by_baseline_snapshot_id', 'UPDATE'),
			has_column_privilege(current_user, 'catalogue_availability_disagreement_events', 'endpoint_status', 'UPDATE'),
			has_table_privilege(current_user, 'catalogue_availability_baseline_state', 'UPDATE'),
			has_table_privilege(current_user, 'catalogue_availability_current_disagreements', 'UPDATE'),
			has_table_privilege(current_user, 'catalogue_availability_current_disagreements', 'DELETE')`).Scan(
		&baselineSnapshotSelect, &baselineSnapshotInsert, &baselineSnapshotUpdate,
		&baselineRowSelect, &baselineRowInsert, &baselineRowUpdate,
		&endpointRowSelect, &endpointRowInsert, &endpointRowUpdate,
		&eventSelect, &eventInsert, &eventUpdate, &eventEventUpdate, &eventObservationUpdate, &eventBaselineUpdate, &eventFactUpdate,
		&baselineStateUpdate, &currentDisagreementUpdate, &currentDisagreementDelete); err != nil {
		t.Fatalf("inspect catalogue availability privileges: %v", err)
	}
	if !baselineSnapshotSelect || !baselineSnapshotInsert || baselineSnapshotUpdate ||
		!baselineRowSelect || !baselineRowInsert || baselineRowUpdate ||
		!endpointRowSelect || !endpointRowInsert || endpointRowUpdate ||
		!eventSelect || !eventInsert || eventUpdate || !eventEventUpdate || !eventObservationUpdate || !eventBaselineUpdate || eventFactUpdate ||
		!baselineStateUpdate || !currentDisagreementUpdate || !currentDisagreementDelete {
		t.Fatalf("catalogue availability privileges snapshots=(%t,%t,%t) baselineRows=(%t,%t,%t) endpointRows=(%t,%t,%t) events=(%t,%t,%t) typedUpdate=%t factUpdate=%t stateUpdate=%t current=(%t,%t)",
			baselineSnapshotSelect, baselineSnapshotInsert, baselineSnapshotUpdate,
			baselineRowSelect, baselineRowInsert, baselineRowUpdate,
			endpointRowSelect, endpointRowInsert, endpointRowUpdate,
			eventSelect, eventInsert, eventUpdate, eventEventUpdate && eventObservationUpdate && eventBaselineUpdate, eventFactUpdate,
			baselineStateUpdate, currentDisagreementUpdate, currentDisagreementDelete)
	}
	for _, statement := range []string{
		`UPDATE catalogue_availability_baseline_snapshots SET generator_format = 'denied'`,
		`UPDATE catalogue_availability_baseline_rows SET status = 'unknown'`,
		`UPDATE catalogue_availability_endpoint_rows SET status = 'unknown'`,
		`UPDATE catalogue_availability_disagreement_events SET endpoint_status = 'unknown'`,
	} {
		if _, err := harness.ApplicationPool().Exec(ctx, statement); err == nil {
			t.Fatalf("application role modified immutable catalogue availability fact with %q", statement)
		}
	}
}

func TestInventorySchemaRejectsCompleteChangedObservationWithoutLedgerRows(t *testing.T) {
	t.Parallel()
	// This pins the database's own check. The invalid final state is inserted
	// directly, so the test cannot pass because the application avoided
	// exercising the deferred constraint.
	harness := startInventorySchema(t)
	ctx := context.Background()

	deviceID := uuid.New()
	evidenceDigest := []byte("inventory-change-integrity-evidence")
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO managed_endpoints (
			id, name, endpoint_update_variant, status,
			enrollment_approving_owner_user_id, created_at
		) VALUES ($1, 'Inventory change integrity endpoint', 'test', 'active', gen_random_uuid(), clock_timestamp())`, deviceID); err != nil {
		t.Fatalf("seed inventory change integrity endpoint: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO homebrew_inventory_evidence_descriptors (
			device_id, evidence_digest, codec, raw_byte_length, created_at
		) VALUES ($1, $2, 'gzip', 1, clock_timestamp())`, deviceID, evidenceDigest); err != nil {
		t.Fatalf("seed inventory change integrity evidence: %v", err)
	}

	validObservationID := uuid.New()
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin valid deferred observation transaction: %v", err)
	}
	insertChangedObservation(ctx, t, tx, deviceID, validObservationID, evidenceDigest, true)
	if _, err := tx.Exec(ctx, `
		INSERT INTO device_homebrew_inventory_package_changes (
			device_id, after_observation_id, kind, tap_key, token,
			change_kind, after_facts
		) VALUES ($1, $2, 'formula', 'homebrew/core', 'hello', 'added', '{}'::jsonb)`,
		deviceID, validObservationID,
	); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("insert valid deferred package change: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit observation before its package-change row: %v", err)
	}

	invalidObservationID := uuid.New()
	tx, err = harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin invalid observation transaction: %v", err)
	}
	insertChangedObservation(ctx, t, tx, deviceID, invalidObservationID, evidenceDigest, true)
	assertInventoryIntegrityCommitRejected(t, tx.Commit(ctx))

	incompleteObservationID := uuid.New()
	tx, err = harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin incomplete observation transaction: %v", err)
	}
	insertChangedObservation(ctx, t, tx, deviceID, incompleteObservationID, evidenceDigest, false)
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit explicitly incomplete change ledger: %v", err)
	}
	tx, err = harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin incomplete-to-complete transaction: %v", err)
	}
	if _, err := tx.Exec(ctx, `
		UPDATE homebrew_inventory_observations
		SET package_changes_complete = true
		WHERE device_id = $1 AND observation_id = $2`, deviceID, incompleteObservationID); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("mark incomplete ledger complete: %v", err)
	}
	assertInventoryIntegrityCommitRejected(t, tx.Commit(ctx))

	tx, err = harness.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin last-change-row deletion transaction: %v", err)
	}
	if _, err := tx.Exec(ctx, `
		DELETE FROM device_homebrew_inventory_package_changes
		WHERE device_id = $1 AND after_observation_id = $2`, deviceID, validObservationID); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("delete last package-change row: %v", err)
	}
	assertInventoryIntegrityCommitRejected(t, tx.Commit(ctx))

	tx, err = harness.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin incomplete-ledger retention transaction: %v", err)
	}
	if _, err := tx.Exec(ctx, `
		UPDATE homebrew_inventory_observations
		SET package_changes_complete = false
		WHERE device_id = $1 AND observation_id = $2`, deviceID, validObservationID); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("mark retained ledger incomplete: %v", err)
	}
	if _, err := tx.Exec(ctx, `
		DELETE FROM device_homebrew_inventory_package_changes
		WHERE device_id = $1 AND after_observation_id = $2`, deviceID, validObservationID); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("delete package-change row from incomplete ledger: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit retention-compatible incomplete-ledger deletion: %v", err)
	}
}

func TestRuntimeSurfaceStatusSchemaRestrictsProjectionWrites(t *testing.T) {
	t.Parallel()
	harness := startInventorySchema(t)
	ctx := context.Background()

	var maySelect, mayInsert, mayTableUpdate bool
	var mayStateUpdate, mayReportedAtUpdate, mayUpdatedAtUpdate, mayDeviceUpdate, mayDelete bool
	var publicHasPrivilege, deliveryHasPrivilege bool
	if err := harness.ApplicationPool().QueryRow(ctx, `
		WITH relation AS (
			SELECT oid, relowner, relacl
			FROM pg_class
			WHERE oid = 'device_runtime_surface_status'::regclass
		), relation_privileges AS (
			SELECT privilege.grantee
			FROM relation
			CROSS JOIN LATERAL aclexplode(
				COALESCE(relation.relacl, acldefault('r', relation.relowner))
			) AS privilege
			UNION ALL
			SELECT privilege.grantee
			FROM relation
			JOIN pg_attribute AS attribute ON attribute.attrelid = relation.oid
			CROSS JOIN LATERAL aclexplode(attribute.attacl) AS privilege
			WHERE attribute.attnum > 0
			  AND NOT attribute.attisdropped
			  AND attribute.attacl IS NOT NULL
		)
		SELECT
			has_table_privilege(current_user, 'device_runtime_surface_status', 'SELECT'),
			has_table_privilege(current_user, 'device_runtime_surface_status', 'INSERT'),
			has_table_privilege(current_user, 'device_runtime_surface_status', 'UPDATE'),
			has_column_privilege(current_user, 'device_runtime_surface_status', 'state', 'UPDATE'),
			has_column_privilege(current_user, 'device_runtime_surface_status', 'reported_at', 'UPDATE'),
			has_column_privilege(current_user, 'device_runtime_surface_status', 'updated_at', 'UPDATE'),
			has_column_privilege(current_user, 'device_runtime_surface_status', 'device_id', 'UPDATE'),
			has_table_privilege(current_user, 'device_runtime_surface_status', 'DELETE'),
			EXISTS (
				SELECT 1
				FROM relation_privileges
				WHERE grantee = 0
			),
			EXISTS (
				SELECT 1
				FROM relation_privileges
				WHERE grantee = 'brewmdm_delivery'::regrole
			)`).Scan(
		&maySelect, &mayInsert, &mayTableUpdate,
		&mayStateUpdate, &mayReportedAtUpdate, &mayUpdatedAtUpdate, &mayDeviceUpdate, &mayDelete,
		&publicHasPrivilege, &deliveryHasPrivilege,
	); err != nil {
		t.Fatalf("inspect runtime-surface status privileges: %v", err)
	}
	if !maySelect || !mayInsert || mayTableUpdate || !mayStateUpdate || !mayReportedAtUpdate ||
		!mayUpdatedAtUpdate || mayDeviceUpdate || mayDelete ||
		publicHasPrivilege || deliveryHasPrivilege {
		t.Fatalf(
			"runtime-surface status privileges app=(select:%t insert:%t table-update:%t state-update:%t reported-at-update:%t updated-at-update:%t device-update:%t delete:%t) public-any=%t delivery-any=%t",
			maySelect, mayInsert, mayTableUpdate, mayStateUpdate, mayReportedAtUpdate, mayUpdatedAtUpdate, mayDeviceUpdate, mayDelete,
			publicHasPrivilege, deliveryHasPrivilege,
		)
	}
}

func insertChangedObservation(
	ctx context.Context,
	t *testing.T,
	tx interface {
		Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	},
	deviceID uuid.UUID,
	observationID uuid.UUID,
	evidenceDigest []byte,
	changesComplete bool,
) {
	t.Helper()
	if _, err := tx.Exec(ctx, `
		INSERT INTO homebrew_inventory_observations (
			device_id, observation_id, collected_at, accepted_at,
			last_seen_collected_at, last_seen_accepted_at,
			agent_version, homebrew_version, content_hash, evidence_digest,
			became_current, projection_outcome, package_changes_complete
		) VALUES (
			$1, $2, clock_timestamp(), clock_timestamp(),
			clock_timestamp(), clock_timestamp(),
			'test', 'test', $3, $4,
			true, 'advanced-changed', $5
		)`, deviceID, observationID, "changed-"+observationID.String(), evidenceDigest, changesComplete); err != nil {
		t.Fatalf("insert changed observation: %v", err)
	}
}

func assertInventoryIntegrityCommitRejected(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("committed complete advanced-changed observation without package-change rows")
	}
	var postgresError *pgconn.PgError
	if !errors.As(err, &postgresError) || postgresError.Code != "P0001" ||
		!strings.Contains(postgresError.Message, "advanced-changed inventory observation") {
		t.Fatalf("unexpected inventory integrity rejection: %v", err)
	}
}

func startInventorySchema(t *testing.T) *testdb.Harness {
	t.Helper()
	files := fstest.MapFS{}
	for _, name := range []string{
		"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000030_audit_outbox.sql",
		"000000000040_endpoint_device.sql", "000000000041_device_revocation.sql", "000000000042_device_lifecycle.sql", "000000000050_inventory.sql",
		"000000000084_endpoint_liveness.sql", "000000000091_package_licences.sql", "000000000095_package_rollup.sql", "000000000098_endpoint_first_activity.sql", "000000000101_package_installation_classification.sql",
		"000000000148_catalogue_availability.sql", "000000000160_package_taxonomy.sql", "000000000170_runtime_surface_status.sql", "000000000171_inventory_change_integrity.sql",
		"000000001026_package_source_ledger.sql",
		// Accepting inventory also evaluates required-package adoption, which reads
		// the delivered policy and the containment reports.
		"000000000060_policy.sql", "000000001672_policy_upgrade_safety.sql", "000000000061_compliance.sql", "000000000075_operations.sql", "000000000082_device_groups.sql",
		"000000000113_brewfiles.sql", "000000000124_brewfile_scoped_policy_authority.sql", "000000000125_brewfile_delivery_history.sql",
		"000000000128_policy_application_acknowledgements.sql", "000000000135_policy_delivery_record.sql", "000000001136_homebrew_package_adoption.sql",
	} {
		content, err := os.ReadFile("../../db/schema/" + name) // #nosec G304 -- static test-owned fragment names.
		if err != nil {
			t.Fatalf("read schema fragment %s: %v", name, err)
		}
		files[name] = &fstest.MapFile{Data: content}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatalf("build inventory schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}
