package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func isolationRunner(t *testing.T, h *testdb.Harness) *periodicMDMMaintenanceRunner {
	t.Helper()
	service, err := newMDMMaintenanceRuntime(config.Config{MDM: &config.MDMConfig{}}, h.ApplicationPool(), audit.NewPostgresAppender(), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return service.(*periodicMDMMaintenanceRunner)
}

func TestMDMMaintenanceRetriesOnlyFailedSubscription(t *testing.T) {
	h := maintenanceSubscriptionFixture(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	runner := isolationRunner(t, h)
	passes := 0
	runner.agentRollout = func(context.Context) error { passes++; return nil }
	// Fail after the savepoint. A sequence counts attempts even on rollback.
	if _, err := h.MigrationPool().Exec(ctx, `CREATE SEQUENCE attempts;
	GRANT USAGE ON SEQUENCE attempts TO brewmdm_app;
	CREATE FUNCTION fail_one_commit() RETURNS trigger LANGUAGE plpgsql AS $$
	BEGIN
	 IF EXISTS (SELECT FROM mdm_enrolments WHERE normalised_id='maintenance-default-off'
	   AND NEW.identifier LIKE '%'||id::text||'%') THEN
	  PERFORM nextval('attempts');
	  RAISE EXCEPTION 'injected commit failure';
	 END IF;
	 RETURN NEW;
	END $$;
	CREATE CONSTRAINT TRIGGER fail_one_commit AFTER INSERT ON mdm_declarations
	DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.origin='status_subscription') EXECUTE FUNCTION fail_one_commit()`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := runner.sweep(ctx); err == nil {
			t.Fatal("missing failed tick")
		}
	}
	reader, err := deviceread.NewServiceWithUserEnrolment(pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	reader.WithMaintenanceRetries(runner.pendingRetries)
	session, _ := catalogueOwnerSession(ctx, t, pool)
	var broken string
	if err := pool.QueryRow(ctx, `SELECT id::text FROM mdm_enrolments WHERE normalised_id='maintenance-default-off'`).Scan(&broken); err != nil {
		t.Fatal(err)
	}
	checkRead := func(enrolment string, pending bool) {
		t.Helper()
		detail, err := reader.Enrolment(ctx, session, enrolment)
		if err != nil || detail.DeclarativeChannel == nil {
			t.Fatalf("read channel: %v", err)
		}
		got := detail.DeclarativeChannel.MaintenanceRetries
		if pending && (len(got) != 1 || got[0] != "status-subscriptions") || !pending && len(got) != 0 {
			t.Fatalf("retries=%v, want subscription pending=%t", got, pending)
		}
	}
	checkRead(broken, true)
	// New work arrives on a tick that the failed device must sit out.
	id := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES ('healthy','macos','Mac','macOS','27.0')`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally,ddm_client_capabilities)
	SELECT $1,'healthy','healthy',enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally,ddm_client_capabilities FROM mdm_enrolments WHERE normalised_id='maintenance-default-off'`, id); err != nil {
		t.Fatal(err)
	}
	seedMaintenanceCapabilityReport(ctx, t, h, id)
	if err := declarative.NewPostgresEngine(pool, false).Enable(ctx, id, "test"); err != nil {
		t.Fatal(err)
	}
	for i, want := range []int{2, 3, 3, 3, 3, 4, 4, 4, 4, 4, 5} {
		err := runner.sweep(ctx)
		var attempts, assigned int
		if readErr := h.MigrationPool().QueryRow(ctx, `SELECT last_value,(SELECT count(*) FROM mdm_declaration_assignments WHERE enrolment_id=$1) FROM attempts`, id).Scan(&attempts, &assigned); readErr != nil {
			t.Fatal(readErr)
		}
		if attempts != want || assigned != 2 || passes != i+3 {
			t.Fatalf("tick %d: failed device attempts=%d want %d, healthy assignments=%d want 2, rollout passes=%d", i+3, attempts, want, assigned, passes)
		}
		if (err != nil) != (i == 1 || i == 5 || i == 10) {
			t.Fatalf("tick %d: unexpected sweep result %v", i+3, err)
		}
	}
	checkRead(id.String(), false)
	if _, err := h.MigrationPool().Exec(ctx, `DROP TRIGGER fail_one_commit ON mdm_declarations`); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		if err := runner.sweep(ctx); err != nil {
			t.Fatal(err)
		}
	}
	checkRead(broken, false)
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_assignments`).Scan(&count); err != nil || count != 4 {
		t.Fatalf("after recovery: assignments=%d want 4, err=%v", count, err)
	}
}

func TestMDMMaintenanceAppConfigurationPassesFailedTarget(t *testing.T) {
	h := startLedgerSchemaHarness(t)
	ctx := t.Context()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	actor := uuid.New()
	exec(`INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor)
	exec(`INSERT INTO mdm_app_config_revisions(bundle_identifier,revision,created_by_user_id,nonce,ciphertext,tag)
	VALUES('test.example.app',1,$1,decode(repeat('01',12),'hex'),'sealed',decode(repeat('02',16),'hex'))`, actor)
	for i, name := range []string{"first", "second"} {
		id := uuid.UUID{15: byte(i + 1)}
		exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,os_version,authentication_generation) VALUES($1,'ios','iPad','16.7.1',gen_random_uuid())`, name)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally)
		VALUES($1,$2,$2,'device',true,false,'com.example.test','magic','aa',1)`, id, name)
		exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,6144)`, id)
		exec(`INSERT INTO mdm_app_config_assignments(id,bundle_identifier,enrolment_id,assigned_by_user_id) VALUES(gen_random_uuid(),'test.example.app',$1,$2)`, id, actor)
	}
	exec(`CREATE FUNCTION fail_first_target() RETURNS trigger LANGUAGE plpgsql AS $$
	BEGIN IF EXISTS (SELECT FROM mdm_enrolments WHERE normalised_id='first' AND id=NEW.enrolment_id) THEN RAISE EXCEPTION 'injected app failure'; END IF; RETURN NEW; END $$;
	CREATE TRIGGER fail_first_target BEFORE INSERT ON mdm_app_config_commands FOR EACH ROW EXECUTE FUNCTION fail_first_target()`)
	runner := isolationRunner(t, h)
	for range 2 {
		if err := runner.sweep(ctx); err == nil {
			t.Fatal("missing app failure")
		}
		var count int
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_app_config_commands WHERE enrolment_id=$1`, uuid.UUID{15: 2}).Scan(&count); err != nil || count != 1 {
			t.Fatalf("later app commands=%d want 1, err=%v", count, err)
		}
	}
	exec(`DROP TRIGGER fail_first_target ON mdm_app_config_commands`)
	for _, want := range []int{1, 2} {
		if err := runner.sweep(ctx); err != nil {
			t.Fatal(err)
		}
		var count int
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_app_config_commands`).Scan(&count); err != nil || count != want {
			t.Fatalf("app commands=%d want %d, err=%v", count, want, err)
		}
	}
}

// A lost connection and a single rolled-back target must take different
// paths through Run. A concurrent shared failure still takes precedence.
func TestMDMMaintenanceClassifiesFailedEnrolment(t *testing.T) {
	h := maintenanceSubscriptionFixture(t)
	if _, err := h.MigrationPool().Exec(t.Context(), `CREATE FUNCTION fail_commit() RETURNS trigger LANGUAGE plpgsql AS $$
	BEGIN RAISE EXCEPTION 'injected commit failure'; END $$;
	CREATE CONSTRAINT TRIGGER fail_commit AFTER INSERT ON mdm_declarations
	DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.origin='status_subscription') EXECUTE FUNCTION fail_commit()`); err != nil {
		t.Fatal(err)
	}
	ctx, capture := workerTickObservation(t)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	runner := isolationRunner(t, h)
	runner.cadence = time.Millisecond
	n := 0
	runner.migrationWaveNotices = func(context.Context) error {
		n++
		if n == 2 {
			return errors.New("shared failure")
		}
		if n == 3 {
			cancel()
		}
		return nil
	}
	if err := runner.Run(ctx); err != nil || n != 3 {
		t.Fatalf("passes=%d err=%v", n, err)
	}
	obstest.RequireWorkerTick(t, capture, "mdm-maintenance", "failed", "task-failed", "")
	obstest.RequireWorkerTick(t, capture, "mdm-maintenance", "failed", "unavailable", "")
}
