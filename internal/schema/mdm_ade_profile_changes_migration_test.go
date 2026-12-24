package schema_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

// The ADE profile change step (#1700) runs on the exact schema its predecessor
// produced, matches a fresh install, keeps earlier audit events, admits the two
// closed audit events, and lets the application role record a change, start it
// once and resolve it once, and nothing else. The step is found by its content,
// so renumbering it at landing needs no edit here.
func TestADEProfileChangeMigrationRecordsEachChangeOnce(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool {
		return bytes.Contains(step.SQL, []byte("CREATE TABLE mdm_ade_profile_changes"))
	})
	if index < 0 {
		t.Fatal("the ADE profile change step is missing")
	}
	h := startEmptyParallel(t)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	fingerprinttest.Apply(t.Context(), t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(t.Context(), t, h)
	h.Reset(t)
	fingerprinttest.Apply(t.Context(), t, h, fingerprinttest.SnapshotSource(t, current, index))
	user, kept := uuid.New(), uuid.New()
	migration := func(query string, args ...any) error {
		_, err := h.MigrationPool().Exec(t.Context(), query, args...)
		return err
	}
	if err = migration("INSERT INTO users(id,role,state) VALUES ($1,'owner','active')", user); err != nil {
		t.Fatal(err)
	}
	const requested = "INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('mdm.ade-profile.change-requested',$1,$2,clock_timestamp(),'{\"schemaVersion\":1,\"kind\":\"assign\",\"deviceCount\":2}')"
	if err = migration(requested, user, uuid.New()); err == nil {
		t.Fatal("the predecessor already admits the event")
	}
	if err = migration("INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('session.elevation.ended',$1,$2,clock_timestamp(),'{\"schemaVersion\":1}')", user, kept); err != nil {
		t.Fatal(err)
	}

	fingerprinttest.Apply(t.Context(), t, h, target)
	assertMigrationState(t.Context(), t, h, target, index+1)
	if got := fingerprinttest.CatalogFingerprint(t.Context(), t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalog differs from a fresh schema")
	}
	var carried int
	if err = h.MigrationPool().QueryRow(t.Context(), "SELECT count(*) FROM audit_events WHERE subject_id=$1", kept).Scan(&carried); err != nil || carried != 1 {
		t.Fatalf("carried=%d err=%v", carried, err)
	}
	app := func(query string, args ...any) error {
		_, err := h.ApplicationPool().Exec(t.Context(), query, args...)
		return err
	}
	must := func(query string, args ...any) {
		t.Helper()
		if err := app(query, args...); err != nil {
			t.Fatalf("%v: %s", err, query)
		}
	}
	const insertAssign = "INSERT INTO mdm_ade_profile_changes(id,server_id,kind,profile_uuid,device_count,request_digest,requested_by_user_id,requested_at,outcome) VALUES($1,$2,'assign','PROFILE',2,sha256('a'),$3,clock_timestamp(),'pending')"
	const insertDefine = "INSERT INTO mdm_ade_profile_changes(id,server_id,kind,platform,os_major,os_minor,definition,device_count,request_digest,requested_by_user_id,requested_at,outcome) VALUES($1,$2,'define','macos',27,0,'{}',0,sha256('d'),$3,clock_timestamp(),'pending')"
	change, other := uuid.New(), uuid.New()
	must(insertAssign, change, "server", user)
	must("INSERT INTO mdm_ade_profile_change_devices(change_id,serial_number) VALUES($1,'A'),($1,'B')", change)
	must(insertDefine, other, "other-server", user)
	must(requested, user, change)
	must("INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('mdm.ade-profile.change-resolved',$1,$2,clock_timestamp(),'{\"schemaVersion\":1,\"kind\":\"assign\",\"deviceCount\":2,\"assignedCount\":1,\"outcome\":\"partial\",\"cause\":null}')", user, change)

	refused := func(name, code, query string, args ...any) {
		t.Helper()
		var pgErr *pgconn.PgError
		if err := app(query, args...); !errors.As(err, &pgErr) || pgErr.Code != code {
			t.Errorf("%s = %v, want SQLSTATE %s", name, err, code)
		}
	}
	const resolve = "UPDATE mdm_ade_profile_changes SET outcome=$2,cause=$3,assigned_count=$4,resolved_at=clock_timestamp() WHERE id=$1"
	refused("a second pending change for the account", "23505", insertDefine, uuid.New(), "server", user)
	refused("an assignment without a profile", "23514", "INSERT INTO mdm_ade_profile_changes(id,server_id,kind,device_count,request_digest,requested_by_user_id,requested_at,outcome) VALUES($1,'s','assign',1,sha256('a'),$2,clock_timestamp(),'pending')", uuid.New(), user)
	refused("a completed change with a device missing", "23514", resolve, change, "completed", nil, 1)
	refused("a partial change with every device", "23514", resolve, change, "partial", nil, 2)
	refused("a refusal without a cause", "23514", resolve, change, "refused", nil, 0)
	refused("an unknown outcome that assigned a device", "23514", resolve, change, "unknown", "upstream", 1)
	refused("free text as a cause", "23514", resolve, change, "refused", "provider said no", 0)
	refused("a defined change without its profile", "23514", resolve, other, "completed", nil, 0)
	refused("another definition", "42501", "UPDATE mdm_ade_profile_changes SET definition='{\"a\":1}' WHERE id=$1", other)
	refused("another actor", "42501", "UPDATE mdm_ade_profile_changes SET requested_by_user_id=$2 WHERE id=$1", other, user)
	refused("deleting a change", "42501", "DELETE FROM mdm_ade_profile_changes")
	refused("deleting a device result", "42501", "DELETE FROM mdm_ade_profile_change_devices")
	refused("another profile for the change", "P0001", "UPDATE mdm_ade_profile_changes SET profile_uuid='OTHER' WHERE id=$1", change)
	must("UPDATE mdm_ade_profile_changes SET started_at=clock_timestamp() WHERE id=$1", change)
	refused("starting a change again", "P0001", "UPDATE mdm_ade_profile_changes SET started_at=clock_timestamp()+interval '1 second' WHERE id=$1", change)
	must("UPDATE mdm_ade_profile_change_devices SET result='assigned' WHERE change_id=$1 AND serial_number='A'", change)
	refused("rewriting a device result", "P0001", "UPDATE mdm_ade_profile_change_devices SET result='failed' WHERE change_id=$1 AND serial_number='A'", change)
	must(resolve, change, "partial", nil, 1)
	refused("resolving a change again", "P0001", resolve, change, "completed", nil, 2)
	// A resolved change leaves the account free for the next one.
	must(insertDefine, uuid.New(), "server", user)
	for name, data := range map[string]string{
		"a serial":                  `{"schemaVersion":1,"kind":"assign","deviceCount":2,"assignedCount":1,"outcome":"partial","cause":null,"serial":"A"}`,
		"a refusal without a cause": `{"schemaVersion":1,"kind":"assign","deviceCount":2,"assignedCount":0,"outcome":"refused","cause":null}`,
		"a completed with a cause":  `{"schemaVersion":1,"kind":"assign","deviceCount":2,"assignedCount":2,"outcome":"completed","cause":"upstream"}`,
		"a definition of devices":   `{"schemaVersion":1,"kind":"define","deviceCount":2,"assignedCount":0,"outcome":"unknown","cause":"upstream"}`,
	} {
		refused("an audit event with "+name, "23514", "INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('mdm.ade-profile.change-resolved',$1,$2,clock_timestamp(),$3::jsonb)", user, change, data)
	}
}
