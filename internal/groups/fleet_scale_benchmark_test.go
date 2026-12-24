package groups

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type statementCounter struct{ count atomic.Int64 }

func (counter *statementCounter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	counter.count.Add(1)
	return ctx
}
func (*statementCounter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// fleetScaleRules has one rule for each source of facts, and one that reads
// several of them.
func fleetScaleRules() []struct {
	name string
	rule Rule
} {
	return []struct {
		name string
		rule Rule
	}{
		{"serial", predicateRule("serial_number", "equals", "MAC1")},
		{"platform", predicateRule("platform", "equals", "macos")},
		{"os-version", predicateRule("os_version", "greater_than_or_equal", "26")},
		{"asset-department", predicateRule("department", "equals", "Sales")},
		{"formula", predicateRule("installed_package", "present", "homebrew/core/package-001")},
		{"cask", predicateRule("installed_cask", "present", "homebrew/cask/package-004")},
		{"vulnerability", predicateRule("open_vulnerability", "present", "high")},
		{"posture-rule", predicateRule("posture_rule", "equals", "non-compliant", "rule-1")},
		{"custom-attribute", predicateRule(CustomAttributeFactPrefix+departmentID, "equals", "Sales")},
		{"storage", predicateRule("storage_free_gb", "less_than", "50")},
		{"hostname", predicateRule("hostname", "contains", "7")},
		{"installed-app", predicateRule("installed_app", "present", "com.example.app-07")},
		{"directory-group", predicateRule("external_group", "present", departmentID)},
		{"status-report", predicateRule("ddm.device.operating-system.version", "equals", "26.1")},
		{"several", Rule{All: []Rule{
			predicateRule("platform", "equals", "macos"),
			predicateRule("installed_package", "present", "homebrew/core/package-001"),
			predicateRule("posture_verdict", "equals", "compliant"),
			predicateRule("ddm.diskmanagement.filevault.enabled", "equals", "true"),
		}}},
	}
}

// BenchmarkFleetDynamicGroups measures a preview and a scheduled evaluation
// that changes nothing, for 5,000 Macs with an agent and 5,000 devices that
// have only an MDM enrolment (BREWMDM_GROUP_DEVICES sets another number).
func BenchmarkFleetDynamicGroups(b *testing.B) {
	devices := 5000
	if value, err := strconv.Atoi(os.Getenv("BREWMDM_GROUP_DEVICES")); err == nil {
		devices = value
	}
	ctx := b.Context()
	harness := startGroupSchema(b)
	session := seedGroupSession(ctx, b, harness, "owner")
	seedFleetScale(ctx, b, harness, session.UserID, devices)
	counter := &statementCounter{}
	config := harness.ApplicationPool().Config().Copy()
	config.ConnConfig.Tracer = counter
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(pool.Close)
	service := NewService(pool, Limits{PageItems: 2, CursorUTF8Bytes: 1024, ResponseBytes: 4096, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 1 << 20})
	for _, test := range fleetScaleRules() {
		b.Run("preview/"+test.name, func(b *testing.B) {
			b.ReportAllocs()
			var matching int
			counter.count.Store(0)
			for b.Loop() {
				result, err := service.Preview(ctx, PreviewInput{UserID: session.UserID, SessionID: session.ID, Rule: test.rule})
				if err != nil {
					b.Fatal(err)
				}
				matching = result.Counts.Matching
			}
			b.ReportMetric(float64(matching), "matching")
			b.ReportMetric(float64(counter.count.Load())/float64(b.N), "statements")
		})
		created, err := service.Create(ctx, CreateInput{UserID: session.UserID, SessionID: session.ID, Name: test.name, IdempotencyDigest: testDigest("scale-" + test.name), RequestFingerprint: testDigest("scale-request-" + test.name)})
		if err != nil {
			b.Fatal(err)
		}
		if err := service.SetRule(ctx, SetRuleInput{UserID: session.UserID, SessionID: session.ID, GroupID: created.Group.ID, Rule: test.rule}); err != nil {
			b.Fatal(err)
		}
		id := uuid.MustParse(created.Group.ID)
		start := time.Now()
		if _, _, err := service.evaluate(ctx, id, "schedule", nil, nil); err != nil {
			b.Fatal(err)
		}
		first := time.Since(start)
		b.Run("evaluate/"+test.name, func(b *testing.B) {
			b.ReportAllocs()
			counter.count.Store(0)
			for b.Loop() {
				if _, changed, err := service.evaluate(ctx, id, "schedule", nil, nil); err != nil || changed {
					b.Fatalf("changed=%v err=%v", changed, err)
				}
			}
			b.ReportMetric(float64(counter.count.Load())/float64(b.N), "statements")
			b.ReportMetric(float64(first.Nanoseconds()), "ns/first-evaluation")
		})
	}
}

// seedFleetScale fills every source a rule can read. Each Mac with an agent
// has 100 packages, a correlated MDM enrolment, and a posture verdict with ten
// rules. A device without one is an iPhone, or a Mac for every fifth. Every
// enrolment has a status report with 40 managed apps.
func seedFleetScale(ctx context.Context, tb testing.TB, harness *testdb.Harness, owner string, devices int) {
	tb.Helper()
	db := harness.MigrationPool()
	exec := func(statement string, arguments ...any) {
		tb.Helper()
		if _, err := db.Exec(ctx, statement, arguments...); err != nil {
			tb.Fatalf("seed %.160s: %v", statement, err)
		}
	}
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	exec(`INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, created_at, enrollment_approving_owner_user_id, platform, homebrew_prefix, last_seen_at, first_authoritative_activity_at)
 SELECT md5('mac-' || n)::uuid, 'mac-' || n, 'production', 'active', $2::timestamptz, $1, 'macos', '/opt/homebrew', $2::timestamptz, $2::timestamptz FROM generate_series(1, $3::int) n`, owner, at, devices)
	exec(`INSERT INTO device_details (device_id, department, updated_by_user_id, updated_at) SELECT id, CASE WHEN n % 10 = 0 THEN 'Sales' ELSE 'Other' END, $1, $2 FROM (SELECT id, row_number() OVER (ORDER BY id) n FROM managed_endpoints) e`, owner, at)
	exec(`INSERT INTO device_fact_observations (id, device_id, collected_at, accepted_at, content_digest, facts)
 SELECT md5('facts-' || id)::uuid, id, $1, $1, sha256(id::text::bytea), jsonb_build_object('operatingSystem', jsonb_build_object('name', 'macOS', 'version', CASE WHEN n % 4 = 0 THEN '26.1' ELSE '15.6' END),
 'hardware', jsonb_build_object('modelIdentifier', 'Mac15,6', 'architecture', 'arm64', 'serialNumber', 'MAC' || n, 'storageFreeBytes', (n % 100) * 1000000000::bigint, 'storageCapacityBytes', 500000000000))
 FROM (SELECT id, row_number() OVER (ORDER BY id) n FROM managed_endpoints) e`, at)
	exec(`INSERT INTO device_fact_heads (device_id, observation_id, collected_at, accepted_at) SELECT device_id, id, collected_at, accepted_at FROM device_fact_observations`)
	exec(`INSERT INTO homebrew_inventory_evidence_descriptors (device_id, evidence_digest, codec, raw_byte_length, created_at) SELECT id, sha256(id::text::bytea), 'gzip', 1, $1 FROM managed_endpoints`, at)
	exec(`INSERT INTO homebrew_inventory_observations (device_id, observation_id, collected_at, accepted_at, last_seen_collected_at, last_seen_accepted_at, agent_version, homebrew_version, content_hash, evidence_digest, became_current, projection_outcome)
 SELECT id, md5('observation-' || id)::uuid, $1, $1, $1, $1, 'test', 'test', id::text, sha256(id::text::bytea), true, 'baseline' FROM managed_endpoints`, at)
	exec(`INSERT INTO device_homebrew_inventory_heads (device_id, observation_id, history_observation_id, collected_at, content_hash, catalogue_metadata, accepted_at) SELECT device_id, observation_id, observation_id, collected_at, content_hash, '[]', accepted_at FROM homebrew_inventory_observations`)
	exec(`INSERT INTO device_homebrew_inventory_current_packages (device_id, kind, tap_key, token, observation_id, first_observed_at, facts)
 SELECT o.device_id, CASE WHEN p % 4 = 0 THEN 'cask' ELSE 'formula' END, CASE WHEN p % 4 = 0 THEN 'homebrew/cask' ELSE 'homebrew/core' END, 'package-' || lpad(p::text, 3, '0'), o.observation_id, $1::timestamptz,
 jsonb_build_object('installed', jsonb_build_array(jsonb_build_object('version', '1.0')), 'installedVersion', '1.0', 'linkedVersion', '1.0', 'outdated', false, 'currentVersion', '1.0')
 FROM (SELECT device_id, observation_id, row_number() OVER (ORDER BY device_id) AS d FROM homebrew_inventory_observations) o
 CROSS JOIN generate_series(0, 99) k CROSS JOIN LATERAL (SELECT (o.d * 7 + k * 4 + k % 4) % 400 AS p) pick
 ON CONFLICT DO NOTHING`, at)
	refresh := uuid.New()
	exec(`INSERT INTO advisory_refreshes (id, provider, provider_state, inventory_as_of, provider_as_of, completed_at) VALUES ($1, 'osv', 'available', $2, $2, $2)`, refresh, at)
	exec(`INSERT INTO advisory_package_assessments (refresh_id, device_id, observation_id, kind, tap_key, token, installed_version, assessment_state, upstream_ecosystem, upstream_name, mapping_confidence, mapping_provenance, mapping_catalogue_version)
 SELECT $1, device_id, observation_id, kind, tap_key, token, '1.0', CASE WHEN token < 'package-040' THEN 'findings' ELSE 'zero-findings' END, 'OSS-Fuzz', token, 'curated', 'test', '1' FROM device_homebrew_inventory_current_packages`, refresh)
	exec(`INSERT INTO advisory_findings (refresh_id, device_id, observation_id, kind, tap_key, token, installed_version, advisory_id, severity, affected_range, source, mapping_confidence)
 SELECT $1, device_id, observation_id, kind, tap_key, token, '1.0', 'OSV-' || token, CASE WHEN token < 'package-005' THEN 'HIGH' ELSE 'LOW' END, '[]'::jsonb, 'osv.dev', 'curated' FROM device_homebrew_inventory_current_packages WHERE token < 'package-040'`, refresh)
	document, err := json.Marshal(protocol.CustomAttributeDefinitionsV1{HashRevision: "brewmdm.custom-attribute-definitions/v1", Revision: 1, IssuedAt: at.Add(-time.Hour).Format(time.RFC3339), Definitions: []protocol.CustomAttributeDefinitionV1{
		{DefinitionID: departmentID, Name: "Department", ValueType: "string"}, {DefinitionID: cyclesID, Name: "Battery cycles", ValueType: "integer"}}})
	if err != nil {
		tb.Fatal(err)
	}
	exec(`INSERT INTO custom_attribute_definition_sets (id, revision, canonical_document, created_by_user_id, created_at) VALUES ($1, 1, $2, $3, $4)`, uuid.New(), document, owner, at.Add(-time.Hour))
	exec(`INSERT INTO custom_attribute_values (device_id, definition_id, value_type, value, collected_at, accepted_at) SELECT device_id, $1, 'string', to_jsonb(department), $2, $2 FROM device_details`, departmentID, at)
	exec(`INSERT INTO custom_attribute_reports (device_id, collected_at, accepted_at) SELECT id, $1, $1 FROM managed_endpoints`, at)

	exec(`CREATE TABLE scale_subject AS SELECT kind || '-' || n AS channel, md5('enrolment-' || kind || '-' || n)::uuid AS enrolment, md5('generation-' || kind || '-' || n)::uuid AS generation, md5('report-' || kind || '-' || n)::uuid AS report,
 kind, n, CASE WHEN kind = 'mac' OR n % 5 = 0 THEN 'macos' ELSE 'ios' END AS platform, CASE WHEN n % 4 = 0 THEN '26.1' ELSE '26.0' END AS version
 FROM unnest(ARRAY['mac', 'only']) kind CROSS JOIN generate_series(1, $1::int) n`, devices)
	exec(`INSERT INTO mdm_devices (device_channel_id, serial_number, platform, model_family, operating_system, os_version, model_identifier, authentication_generation)
 SELECT channel, upper(replace(channel, '-', '')), platform, CASE platform WHEN 'macos' THEN 'Mac' ELSE 'iPhone' END, CASE platform WHEN 'macos' THEN 'macOS' ELSE 'iOS' END, version, 'Model1,1', generation FROM scale_subject`)
	exec(`INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, enrolment_type, enabled, supervised, topic, push_magic, token_hex, token_update_tally) SELECT enrolment, channel, channel, 'device', true, true, 'com.example.test', 'magic', 'aa', 1 FROM scale_subject`)
	exec(`INSERT INTO mdm_device_os_observations (device_channel_id, os_version, observed_at, authentication_generation, source_kind, source_id) SELECT channel, version, $1, generation, 'ddm_status', report FROM scale_subject`, at)
	exec(`INSERT INTO mdm_agent_device_correlations (id, device_channel_id, agent_device_id, status, confidence, evidence, evidence_digest, evaluated_at) SELECT gen_random_uuid(), channel, md5('mac-' || n)::uuid, 'verified', 'verified', '{}', sha256('evidence'), $1 FROM scale_subject WHERE kind = 'mac'`, at)
	exec(`INSERT INTO posture_verdict_states (enrolment_id, policy_id, state, decisive_state, changed_at, evaluated_at, authentication_generation) SELECT enrolment, 'macos', v, v, $1, $1, generation FROM scale_subject, LATERAL (SELECT CASE WHEN n % 3 = 0 THEN 'non-compliant' ELSE 'compliant' END v) verdict`, at)
	exec(`INSERT INTO posture_rule_result_states (enrolment_id, rule_id, state, changed_at) SELECT enrolment, 'rule-' || r, CASE WHEN r = 1 AND n % 3 = 0 THEN 'non-compliant' ELSE 'compliant' END, $1 FROM scale_subject CROSS JOIN generate_series(1, 10) r`, at)
	for _, request := range []string{"DeviceInformation", "InstalledApplicationList"} {
		exec(`WITH command AS (INSERT INTO mdm_commands (id, command_uuid, request_type, raw_payload, expires_at) SELECT md5($1 || channel)::uuid, md5($1 || channel), $1, '\x01', $2::timestamptz + interval '1 day' FROM scale_subject),
 queue AS (INSERT INTO mdm_enrolment_queue (id, enrolment_id, command_id, queue_position, state) SELECT md5('queue' || $1 || channel)::uuid, enrolment, md5($1 || channel)::uuid, length($1), 'acknowledged' FROM scale_subject)
 INSERT INTO mdm_command_results (queue_id, enrolment_id, command_id, status, raw_payload) SELECT md5('queue' || $1 || channel)::uuid, enrolment, md5($1 || channel)::uuid, 'Acknowledged', '\x01' FROM scale_subject`, request, at)
	}
	exec(`INSERT INTO mdm_inventory_facts (enrolment_id, command_id, request_type, path, value, observed_at)
 SELECT enrolment, md5('DeviceInformation' || channel)::uuid, 'DeviceInformation', 'DeviceInformation/QueryResponses/' || fact.key, fact.value, $1
 FROM scale_subject CROSS JOIN LATERAL jsonb_each(jsonb_build_object('DeviceName', channel, 'HostName', channel, 'DeviceCapacity', 128, 'AvailableDeviceCapacity', n % 100, 'BatteryLevel', 0.5, 'WiFiMAC', 'aa:bb', 'BluetoothMAC', 'aa:cc', 'ModelName', 'Model')) fact`, at)
	exec(`INSERT INTO mdm_inventory_facts (enrolment_id, command_id, request_type, path, value, observed_at)
 SELECT enrolment, md5('InstalledApplicationList' || channel)::uuid, 'InstalledApplicationList', 'InstalledApplicationList/InstalledApplicationList',
 (SELECT jsonb_build_object('schemaVersion', 1, 'state', 'reported', 'observedCount', count(*), 'items', jsonb_agg(jsonb_build_object('Identifier', 'com.example.app-' || lpad(((n + a) % 200)::text, 2, '0'), 'Name', 'App', 'Installing', false))) FROM generate_series(1, 80) a), $1
 FROM scale_subject WHERE platform = 'ios'`, at)
	exec(`INSERT INTO mdm_inventory_facts (enrolment_id, command_id, request_type, path, value, observed_at)
 SELECT enrolment, md5('InstalledApplicationList' || channel)::uuid, 'InstalledApplicationList', 'InstalledApplicationList/InstalledApplicationList/' || a || fact.path, fact.value, $1
 FROM scale_subject CROSS JOIN generate_series(1, 80) a CROSS JOIN LATERAL (VALUES ('/Identifier', to_jsonb('com.example.app-' || lpad(((n + a) % 200)::text, 2, '0'))), ('/Installing', 'false'::jsonb)) fact(path, value) WHERE platform = 'macos'`, at)

	provider, run, snapshot := uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO external_device_metadata_provider_configurations (id, provider_kind, tenant_id, client_id, secret_reference, secret_version, enabled, revision, created_at, updated_at) VALUES ($1, 'microsoft_intune_graph', $1, $1, 'secret://external-device-metadata/test', 1, true, 1, $2, $2)`, provider, at)
	exec(`WITH run AS (INSERT INTO external_device_metadata_sync_runs (id, provider_configuration_id, started_at, finished_at, outcome, snapshot_id, source_digest) VALUES ($1, $2, $4::timestamptz, $4::timestamptz, 'succeeded', $3, sha256('source')))
 INSERT INTO external_device_metadata_snapshots (id, provider_configuration_id, sync_run_id, retrieved_at, published_at, source_digest, record_count) VALUES ($3, $2, $1, $4::timestamptz, $4::timestamptz, sha256('source'), 1)`, run, provider, snapshot, at)
	exec(`UPDATE external_device_metadata_provider_configurations SET current_snapshot_id = $2 WHERE id = $1`, provider, snapshot)
	exec(`INSERT INTO external_device_metadata_records (id, provider_configuration_id, provider_kind, external_device_id, snapshot_id, sync_run_id, retrieved_at, serial_number, model, operating_system, os_version, group_membership_state, transitive_group_ids)
 SELECT md5('record-' || channel)::uuid, $1, 'microsoft_intune_graph', channel, $2, $3, $4, upper(replace(channel, '-', '')), 'Model1,1', CASE platform WHEN 'macos' THEN 'macOS' ELSE 'iOS' END, version, 'collected',
 (SELECT jsonb_agg(CASE WHEN g = 1 AND n % 10 = 0 THEN $5 ELSE md5('group-' || g)::uuid::text END) FROM generate_series(1, 20) g) FROM scale_subject`, provider, snapshot, run, at, departmentID)
	exec(`INSERT INTO external_device_metadata_correlations (id, provider_configuration_id, snapshot_id, external_record_id, endpoint_id, status, confidence, evidence, evidence_digest, evaluated_at)
 SELECT gen_random_uuid(), $1, $2, md5('record-' || channel)::uuid, md5('mac-' || n)::uuid, 'high', 'high', '{}', sha256('evidence'), $3 FROM scale_subject WHERE kind = 'mac'`, provider, snapshot, at)

	template, placeholder := fleetScaleStatus(tb, at)
	exec(`INSERT INTO mdm_enrolment_declarative_state (enrolment_id, enabled_by) SELECT enrolment, 'test' FROM scale_subject`)
	exec(`INSERT INTO mdm_declaration_status_reports (id, enrolment_id, report, report_digest, received_at, authentication_generation) SELECT report, enrolment, '{}', sha256(channel::bytea), $1, generation FROM scale_subject`, at)
	exec(`INSERT INTO mdm_enrolment_device_facts (enrolment_id, projection_version, device_facts, last_applied_report_id, updated_at, authentication_generation)
 SELECT enrolment, $1, replace(replace($2::text, $3, report::text), '"26.0"', to_json(version)::text)::jsonb, report, $4, generation FROM scale_subject`, statusfacts.CurrentSchemaVersion, template, placeholder, at)
	exec(`DROP TABLE scale_subject`)
	exec(`ANALYZE`)
}

// fleetScaleStatus is one status document and the report ID that it names.
func fleetScaleStatus(tb testing.TB, at time.Time) (string, string) {
	tb.Helper()
	report := "00000000-0000-4000-8000-000000000001"
	document := statusfacts.Unreported()
	apps := []map[string]any{}
	for index := range 40 {
		apps = append(apps, map[string]any{"identifier": fmt.Sprintf("com.example.app-%02d", index), "name": "App", "state": "managed", "version": "1.0", "reportId": report, "observedAt": at})
	}
	for index, item := range document.Items {
		var value any
		switch {
		case item.StatusItem == "device.operating-system.version":
			value = "26.0"
		case item.StatusItem == "app.managed.list":
			value = apps
		case item.Kind == "boolean":
			value = true
		default:
			continue
		}
		raw, err := json.Marshal(value)
		if err != nil {
			tb.Fatal(err)
		}
		document.Items[index].State, document.Items[index].Value, document.Items[index].ObservedAt, document.Items[index].ReportID = "reported", raw, &at, &report
	}
	if err := statusfacts.Validate(document); err != nil {
		tb.Fatal(err)
	}
	raw, err := json.Marshal(document)
	if err != nil {
		tb.Fatal(err)
	}
	return string(raw), report
}
