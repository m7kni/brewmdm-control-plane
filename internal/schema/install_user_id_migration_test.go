package schema_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestInstallUserIDMigration(t *testing.T) {
	ctx := t.Context()
	current := currentSchemaCached(t)
	before, index := auditSchemaAt(t, current, "312")
	target := auditSchemaAfter(t, current, index)
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, before)
	pool := h.MigrationPool()
	exec := func(sql string, args ...any) { t.Helper(); mustExec(ctx, t, pool, sql, args...) }
	unit, user, personal, device := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_apps_books_units(id,library_uid,mdm_info) VALUES($1,'fixture','{"id":"fixture","metadata":"fixture","name":"fixture"}')`, unit)
	exec(`INSERT INTO mdm_apps_books_users(id,unit_id,account,state,next_at) VALUES($1,$2,'user@example.test','associated',now())`, user, unit)
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES
 ('personal','ios','iPhone','iOS','18.1',gen_random_uuid()),('company','ios','iPhone','iOS','18.1',gen_random_uuid())`)
	exec(`INSERT INTO mdm_channel_identity_namespaces(device_channel_id,namespace) VALUES('personal','user-enrollment')`)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES
 ($1,'personal','personal','user-enrollment-device',true,1,'fixture.topic','fixture','aa',false),
 ($2,'company','company','device',true,1,'fixture.topic','fixture','aa',true)`, personal, device)
	// A serial with the same shape as the user ID must remain a serial.
	exec(`INSERT INTO mdm_apps_books_installs(id,unit_id,adam_id,pricing_param,enrolment_id,serial_number,created_at,retired_at) VALUES
 (gen_random_uuid(),$1,'123','STDQ',$2,$4,now(),NULL),
 (gen_random_uuid(),$1,'123','STDQ',$2,$4,now(),clock_timestamp()),
 (gen_random_uuid(),$1,'123','STDQ',$3,$4,now(),NULL)`, unit, personal, device, user.String())
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	var indexed bool
	if err := pool.QueryRow(ctx, "SELECT to_regclass('public.mdm_account_driven_ceremonies_created_at_idx') IS NOT NULL").Scan(&indexed); err != nil || !indexed {
		t.Errorf("missing index for the global start window: %v", err)
	}
	var active, retired, company int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT
 count(*) FILTER (WHERE enrolment_id=$1 AND serial_number IS NULL AND client_user_id=$3 AND retired_at IS NULL),
 count(*) FILTER (WHERE enrolment_id=$1 AND serial_number IS NULL AND client_user_id=$3 AND retired_at IS NOT NULL),
 count(*) FILTER (WHERE enrolment_id=$2 AND serial_number=$3::uuid::text AND client_user_id IS NULL)
 FROM mdm_apps_books_installs`, personal, device, user).Scan(&active, &retired, &company); err != nil || active != 1 || retired != 1 || company != 1 {
		t.Fatalf("active personal %d, retired personal %d, company %d: %v", active, retired, company, err)
	}
	for _, sql := range []string{`UPDATE mdm_apps_books_installs SET serial_number=NULL WHERE enrolment_id=$1`, `UPDATE mdm_apps_books_installs SET client_user_id=gen_random_uuid() WHERE enrolment_id=$1`} {
		_, err := pool.Exec(ctx, sql, device)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "mdm_apps_books_installs_one_holder" {
			t.Fatalf("expected exactly one holder, got %v", err)
		}
	}
	if err := appschema.Apply(ctx, pool, before); !errors.Is(err, appschema.ErrSchemaMismatch) {
		t.Fatalf("pre-upgrade server accepted the new schema: %v", err)
	}
}
