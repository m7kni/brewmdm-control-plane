package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Exercise the production console constructor and mounted transport, not a
// service mock that omits the concrete FileVault editor interface.
func TestMDMFileVaultEditorEscrowSwitchOffRoutesAreAbsent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	h := startLedgerSchemaHarness(t)
	wrapping, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x42}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	var instance string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	envelope, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(h.ApplicationPool()), wrapping, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, enabled := range []bool{false, true} {
		name := "off"
		if enabled {
			name = "on"
		}
		t.Run(name, func(t *testing.T) {
			process := config.Config{PublicOrigin: "https://console.example.test", MDM: &config.MDMConfig{FileVaultEscrowEnabled: enabled}}
			routes, _, err := newMDMConsoleRuntime(process, h.ApplicationPool(), envelope, auth.NewStore(h.ApplicationPool()), nil)
			if err != nil {
				t.Fatal(err)
			}
			router := chi.NewRouter()
			if err := httpapi.MountMDMProfileRoutes(router, *routes); err != nil {
				t.Fatal(err)
			}
			for _, route := range []struct{ method, path, body string }{
				{http.MethodGet, "/api/v1/mdm/profile-editors/filevault/schema?enrolmentId=" + uuid.NewString(), ""},
				{http.MethodGet, "/api/v1/mdm/profile-editors/filevault/" + uuid.NewString(), ""},
				{http.MethodPost, "/api/v1/mdm/profile-editors/filevault", "{}"},
				{http.MethodGet, "/api/v1/mdm/filevault/enrolments/" + uuid.NewString() + "/anomalies", ""},
				{http.MethodPost, "/api/v1/mdm/filevault/devices/test/anomalies/" + uuid.NewString() + "/resolve", `{"heldCount":0}`},
			} {
				request := httptest.NewRequest(route.method, route.path, strings.NewReader(route.body))
				request.Header.Set("Sec-Fetch-Site", "same-origin")
				request.Header.Set("Sec-Fetch-Mode", "cors")
				response := httptest.NewRecorder()
				router.ServeHTTP(response, request)
				if !enabled && response.Code != http.StatusNotFound {
					t.Errorf("escrow off %s %s status=%d, want 404", route.method, route.path, response.Code)
				}
				if enabled && response.Code != http.StatusUnauthorized && response.Code != http.StatusBadRequest {
					t.Errorf("escrow on %s %s status=%d, want mounted route's authentication/schema refusal", route.method, route.path, response.Code)
				}
			}
		})
	}
}

// A constructed effective direct policy and sufficient issued rights make the
// scheduler eligible. The enabled control proves the fixture would enqueue.
func TestMDMFileVaultSchedulerEscrowSwitchOffQueuesZero(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	h := startLedgerSchemaHarness(t)
	pool := h.ApplicationPool()
	enrolment, profile, assignment, document, revision := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	raw := []byte("constructed-maintenance-filevault-profile")
	digest := sha256.Sum256(raw)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version) VALUES('filevault-switch','macOS','27.0')`)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,'filevault-switch','filevault-switch','device',true,'com.example.test','magic','aa',1)`, enrolment)
	exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,$2)`, enrolment, mdmschema.AppleAccessRightBits["AllowQuerySecurity"])
	exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source) VALUES($1,'com.example.filevault',$2,'FileVault',$3,$4,ARRAY['com.apple.security.FDERecoveryKeyEscrow'],'editor_filevault')`, profile, uuid.New(), raw, digest[:])
	exec(`INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,effective_profile_id,desired_present,desired_route,effective_route,route_reason,route_input_digest,generation,transition_state) VALUES($1,$2,'com.example.filevault',$3,$3,true,'imperative','imperative','imperative_below_product_floor',$4,1,'effective')`, assignment, enrolment, profile, digest[:])
	exec(`INSERT INTO mdm_profile_documents(id,enrolment_id,assignment_id,profile_identifier,profile_uuid,payload_uuid,editor_kind) VALUES($1,$2,$3,'com.example.filevault',$4,$5,'filevault')`, document, enrolment, assignment, uuid.New(), uuid.New())
	exec(`INSERT INTO mdm_profile_document_revisions(id,document_id,profile_id,canonical_payload,editor_kind) VALUES($1,$2,$3,'{"mode":"escrow_only","location":"IT"}','filevault')`, revision, document, profile)
	exec(`UPDATE mdm_profile_documents SET current_revision_id=$2 WHERE id=$1`, document, revision)
	for _, enabled := range []bool{false, true} {
		service, err := newMDMMaintenanceRuntime(config.Config{MDM: &config.MDMConfig{FileVaultEscrowEnabled: enabled}}, pool, audit.NewPostgresAppender(), nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := service.(*periodicMDMMaintenanceRunner).sweep(ctx); err != nil {
			t.Fatal(err)
		}
		var commands, queued int
		if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_commands WHERE request_type='SecurityInfo'),(SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1 AND state IN('queued','in_flight'))`, enrolment).Scan(&commands, &queued); err != nil {
			t.Fatal(err)
		}
		want := 0
		if enabled {
			want = 1
		}
		if commands != want || queued != want {
			t.Errorf("escrow enabled=%t scheduler executions commands=%d queued=%d, want %d", enabled, commands, queued, want)
		}
	}
}

func maintenanceSubscriptionFixture(t *testing.T) *testdb.Harness {
	t.Helper()
	ctx := context.Background()
	h := startFragmentSchemaHarness(t)
	id := uuid.New()
	pool := h.ApplicationPool()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES ('maintenance-default-off','macos','Mac','macOS','27.0')`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally,ddm_client_capabilities) VALUES ($1,'maintenance-default-off','maintenance-default-off','device',true,true,'com.example.test','magic','aa',1,'{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.status-subscriptions"],"activations":["com.apple.activation.simple"]},"status-items":["device.operating-system.version"]}}')`, id); err != nil {
		t.Fatal(err)
	}
	seedMaintenanceCapabilityReport(ctx, t, h, id)
	if err := declarative.NewPostgresEngine(pool, false).Enable(ctx, id, "default-off-test"); err != nil {
		t.Fatal(err)
	}
	return h
}

func TestMDMMaintenanceReportsSubscriptionCommitFailureAndContinues(t *testing.T) {
	h := maintenanceSubscriptionFixture(t)
	ctx := t.Context()
	// Fail at commit, outside the savepoint that can record a diagnostic.
	if _, err := h.MigrationPool().Exec(ctx, `CREATE FUNCTION test_failed_commit() RETURNS trigger LANGUAGE plpgsql AS $$
	BEGIN RAISE EXCEPTION 'injected commit failure'; END $$;
	CREATE CONSTRAINT TRIGGER test_failed_commit AFTER INSERT ON mdm_declarations
	DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.origin='status_subscription') EXECUTE FUNCTION test_failed_commit()`); err != nil {
		t.Fatal(err)
	}
	service, err := newMDMMaintenanceRuntime(config.Config{MDM: &config.MDMConfig{}}, h.ApplicationPool(), audit.NewPostgresAppender(), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	runner := service.(*periodicMDMMaintenanceRunner)
	continued := false
	runner.agentRollout = func(context.Context) error { continued = true; return nil }
	if err := runner.sweep(ctx); err == nil || !continued {
		t.Fatalf("subscription commit failure returned %v and continued=%t", err, continued)
	}
}

// Default maintenance, with every finished feature on (#1566), authors the
// declarative status subscriptions a DDM-capable enrolment supports and the
// Activation Lock bypass-code query for a supervised device inside its 15-day
// retrieval window (the sweep is on by default, so the code is collected before
// Apple stops returning it). It queues no other device command,
// authors no device-fact projection and, with no FileVault rotation schedule,
// no FileVault command.
func TestMDMMaintenanceDefaultAuthorsStatusSubscriptionsAndTheActivationLockQuery(t *testing.T) {
	ctx := context.Background()
	h := maintenanceSubscriptionFixture(t)
	pool := h.ApplicationPool()
	effects := func(t *testing.T) (declarations, others, queries, projections int) {
		t.Helper()
		if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_declarations WHERE origin='status_subscription'),(SELECT count(*) FROM mdm_commands WHERE request_type<>'ActivationLockBypassCode'),(SELECT count(*) FROM mdm_commands WHERE request_type='ActivationLockBypassCode'),(SELECT count(*) FROM mdm_enrolment_device_facts)`).Scan(&declarations, &others, &queries, &projections); err != nil {
			t.Fatal(err)
		}
		return declarations, others, queries, projections
	}
	before, othersBefore, _, _ := effects(t)
	service, err := newMDMMaintenanceRuntime(config.Config{MDM: &config.MDMConfig{}}, pool, audit.NewPostgresAppender(), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.(*periodicMDMMaintenanceRunner).sweep(ctx); err != nil {
		t.Fatal(err)
	}
	declarations, others, queries, projections := effects(t)
	t.Logf("default runtime effects: declarations %d->%d other commands %d->%d bypass-queries=%d projections=%d", before, declarations, othersBefore, others, queries, projections)
	if declarations <= before || others != 0 || queries != 1 || projections != 0 {
		t.Fatalf("default runtime effects: declarations %d->%d other commands %d->%d bypass-queries=%d projections=%d", before, declarations, othersBefore, others, queries, projections)
	}
}

// Both positive and default-off fixtures carry accepted capability provenance;
// an absent witness must not accidentally stand in for the feature flag gate.
func seedMaintenanceCapabilityReport(ctx context.Context, t *testing.T, h *testdb.Harness, id uuid.UUID) {
	t.Helper()
	pool := h.MigrationPool()
	if _, err := pool.Exec(ctx, `UPDATE mdm_devices SET authentication_generation=COALESCE(authentication_generation,gen_random_uuid()) WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `WITH report AS (
 INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation)
 SELECT gen_random_uuid(),e.id,jsonb_build_object('StatusItems',jsonb_build_object('management.client-capabilities',e.ddm_client_capabilities),'Errors','[]'::jsonb),sha256(e.id::text::bytea),d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$1 RETURNING id,enrolment_id
 ) INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,report_id,observed_at) SELECT e.id,'management.client-capabilities','management.client-capabilities',e.ddm_client_capabilities,r.id,clock_timestamp() FROM report r JOIN mdm_enrolments e ON e.id=r.enrolment_id`, id); err != nil {
		t.Fatal(err)
	}
}

func TestMDMMaintenanceSchedulesDurableExpiryAndStops(t *testing.T) {
	ctx := context.Background()
	harness := startLedgerSchemaHarness(t)
	pool := harness.ApplicationPool()
	appender := audit.NewPostgresAppender()
	deadID := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id) VALUES ('inactive-device')`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,last_seen_at) VALUES ($1,'inactive-device','inactive-device','device',false,clock_timestamp()-interval '9 days')`, deadID); err != nil {
		t.Fatal(err)
	}
	entry, err := audit.NewMDMPushTokenDead(audit.Server(), deadID.String(), time.Now().UTC().Add(-8*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := appender.Append(ctx, tx, entry); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id) VALUES ('maintenance-device')`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES ($1,'maintenance-device','maintenance-device','device',true,'com.apple.mgmt.test','test-magic','aa',1)`, id); err != nil {
		t.Fatal(err)
	}
	// An already-enabled enrolment gets its server-owned subscription pair from
	// the periodic sweep, without calling Enable again after capabilities arrive.
	if _, err := pool.Exec(ctx, `UPDATE mdm_devices SET platform='macos',model_family='Mac',operating_system='macOS',os_version='26.0' WHERE device_channel_id='maintenance-device'; UPDATE mdm_enrolments SET supervised=true WHERE normalised_id='maintenance-device'`); err != nil {
		t.Fatal(err)
	}
	if err := declarative.NewPostgresEngine(pool, false).WithStatusSubscriptionsEnabled(true).Enable(ctx, id, "maintenance-test"); err != nil {
		t.Fatal(err)
	}
	// Constructed from the pinned Apple capabilities/subscriptions YAML, not
	// device-recorded evidence and not live-device acceptance.
	if _, err := pool.Exec(ctx, `UPDATE mdm_enrolments SET ddm_client_capabilities='{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.status-subscriptions"],"activations":["com.apple.activation.simple"]},"status-items":["device.operating-system.version"]}}'::jsonb WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	// Do not pre-author subscriptions: the periodic path below must.
	seedMaintenanceCapabilityReport(ctx, t, harness, id)
	bootstrapCommand := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES ($1,'bootstrap-support','SecurityInfo','x',clock_timestamp()+interval '1 day')`, bootstrapCommand); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at) VALUES ($1,$2,'SecurityInfo','SecurityInfo/SecurityInfo/BootstrapTokenRequiredForSoftwareUpdate','true',clock_timestamp()-interval '2 hours')`, id, bootstrapCommand); err != nil {
		t.Fatal(err)
	}
	if created, err := checkin.SweepBootstrapTokenAlarms(ctx, pool, time.Hour); err != nil || created != 0 {
		t.Fatalf("first bootstrap sweep = %d, %v; want watch only", created, err)
	}
	if created, err := checkin.SweepBootstrapTokenAlarms(ctx, pool, time.Hour); err != nil || created != 1 {
		t.Fatalf("second bootstrap sweep = %d, %v; want one durable alarm", created, err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_device_escrow(id,device_channel_id,token_kind,dek_generation,aad_version,nonce,ciphertext,tag) VALUES ($1,'maintenance-device','bootstrap',1,1,decode('000000000000000000000000','hex'),decode('01','hex'),decode('00000000000000000000000000000000','hex'))`, uuid.New()); err != nil {
		t.Fatal(err)
	}
	if _, err := checkin.SweepBootstrapTokenAlarms(ctx, pool, time.Hour); err != nil {
		t.Fatal(err)
	}
	var bootstrapAlarms int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_bootstrap_token_alarms`).Scan(&bootstrapAlarms); err != nil || bootstrapAlarms != 0 {
		t.Fatalf("escrow did not clear bootstrap alarm: %d, %v", bootstrapAlarms, err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_instance_credentials(credential_kind,secret_reference,secret_version_locator,push_topic,expires_at,account_hint,updated_at) VALUES ('push-certificate','test-only-reference','1','com.apple.mgmt.test',clock_timestamp()+interval '1 day','test',clock_timestamp())`); err != nil {
		t.Fatal(err)
	}
	queue := mdmcommand.NewPostgresQueue(pool)
	enqueue := func(name string, expiry time.Time) {
		t.Helper()
		if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), mdmcommand.QueueCommand{EnrolmentID: id, UUID: name, RequestType: "DeviceInformation", Raw: []byte("test-command"), ExpiresAt: expiry}); err != nil {
			t.Fatal(err)
		}
	}
	enqueue("expired", time.Now().Add(-time.Hour))
	enqueue("future", time.Now().Add(time.Hour))
	service, err := newMDMMaintenanceRuntime(config.Config{MDM: &config.MDMConfig{}}, pool, appender, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	runner := service.(*periodicMDMMaintenanceRunner)
	runner.cadence = 10 * time.Millisecond
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- service.Run(runCtx) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("maintenance failed to stop")
		}
	}()
	waitFor := func(want int) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			var alarms, expiring, inactive int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_command_queue_alarms WHERE alarm_kind='expired'`).Scan(&alarms); err != nil {
				t.Fatal(err)
			}
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.push-certificate.expiring'`).Scan(&expiring); err != nil {
				t.Fatal(err)
			}
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.enrolment.inactive'`).Scan(&inactive); err != nil {
				t.Fatal(err)
			}
			var pairs int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_assignments a JOIN mdm_declarations d ON d.id=a.declaration_id WHERE a.enrolment_id=$1 AND d.origin='status_subscription'`, id).Scan(&pairs); err != nil {
				t.Fatal(err)
			}
			if alarms == want && expiring == 1 && inactive == 1 && pairs == 2 {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("scheduled expiry alarms=%d want=%d, certificate events=%d want=1, inactivity=%d want=1", alarms, want, expiring, inactive)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	waitFor(1)
	var subscriptions int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_assignments a JOIN mdm_declarations d ON d.id=a.declaration_id WHERE a.enrolment_id=$1 AND d.origin='status_subscription'`, id).Scan(&subscriptions); err != nil || subscriptions != 2 {
		t.Fatalf("maintenance subscriptions=%d err=%v", subscriptions, err)
	}
	var firstToken, secondToken string
	if err := pool.QueryRow(ctx, `SELECT declarations_token FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, id).Scan(&firstToken); err != nil {
		t.Fatal(err)
	}
	if err := runner.sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT declarations_token FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, id).Scan(&secondToken); err != nil || firstToken != secondToken {
		t.Fatalf("second sweep changed token: %s -> %s err=%v", firstToken, secondToken, err)
	}
	var state string
	if err := pool.QueryRow(ctx, `SELECT q.state FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid='future'`).Scan(&state); err != nil || state != "queued" {
		t.Fatalf("future state=%s error=%v", state, err)
	}
	// A command added after the first pass proves the timer, not just startup.
	enqueue("expired-later", time.Now().Add(-time.Hour))
	waitFor(2)
	var parked int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue WHERE state='parked' AND park_reason='expired'`).Scan(&parked); err != nil || parked != 2 {
		t.Fatalf("parked=%d error=%v", parked, err)
	}
}

func TestMDMMaintenanceDisabledNeedsNoDatabase(t *testing.T) {
	service, err := newMDMMaintenanceRuntime(config.Config{}, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := service.Run(ctx); err != nil {
		t.Fatal(err)
	}
}
