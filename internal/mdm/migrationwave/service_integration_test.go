package migrationwave

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const (
	fixtureServer = "server-1"
	fixtureADE    = "ADE-SERVER-1"
)

type fixture struct {
	h       *testdb.Harness
	service *Service
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{h: testdb.StartWithSchema(t, source)}
	f.service, err = NewService(f.h.ApplicationPool(), audit.NewPostgresAppender(), AppleBusiness{ServerID: fixtureServer, Connected: func(context.Context) bool { return true }})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// seed inserts rows whose foreign-key provenance is outside this package's
// contract. CHECK constraints and unique indexes still apply.
func (f *fixture) seed(t *testing.T, sql string, args ...any) {
	t.Helper()
	ctx := context.Background()
	tx, err := f.h.AdminPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, sql, args...); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) session(t *testing.T, role string) auth.Session {
	t.Helper()
	user, identity, session := uuid.New(), uuid.New(), uuid.New()
	f.seed(t, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, user, role)
	testdb.SeedStartupBoundIdentity(t.Context(), t, f.h.AdminPool(), identity, user)
	token, csrf := sha256.Sum256([]byte("token"+session.String())), sha256.Sum256([]byte("csrf"+session.String()))
	f.seed(t, `INSERT INTO sessions(id,user_id,scope,oidc_identity_id,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,$5,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, session, user, identity, token[:], csrf[:])
	return auth.Session{ID: session.String(), UserID: user.String(), Scope: auth.GeneralSession}
}

func (f *fixture) wave(t *testing.T, owner auth.Session, name string, serials ...string) Wave {
	t.Helper()
	wave, err := f.service.Create(t.Context(), owner, Details{Name: name})
	if err != nil {
		t.Fatal(err)
	}
	if len(serials) != 0 {
		result, err := f.service.AddDevices(t.Context(), owner, wave.ID, entries(serials...), false)
		if err != nil || len(result.Added) != len(serials) {
			t.Fatalf("add to %s = %+v, %v", name, result, err)
		}
	}
	return wave
}

func entries(serials ...string) []Entry {
	list := make([]Entry, len(serials))
	for index, serial := range serials {
		list[index] = Entry{Line: index + 1, SerialNumber: serial}
	}
	return list
}

func TestWaveLifecycleKeepsNamesRevisionsAndAudit(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	owner := f.session(t, "owner")
	deadline := time.Date(2026, 9, 1, 9, 0, 0, 0, time.UTC)
	note := " Finance floor "
	wave, err := f.service.Create(ctx, owner, Details{Name: "  Pilot ", Note: &note, PlannedDeadline: &deadline})
	if err != nil {
		t.Fatal(err)
	}
	if wave.Name != "Pilot" || wave.Note == nil || *wave.Note != "Finance floor" || !wave.PlannedDeadline.Equal(deadline) || wave.Revision != 1 || wave.ClosedAt != nil {
		t.Fatalf("created %+v", wave)
	}
	if _, err := f.service.Create(ctx, owner, Details{Name: "PILOT"}); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("duplicate name = %v, want %v", err, ErrNameTaken)
	}
	for name, details := range map[string]Details{"empty": {Name: " "}, "long": {Name: strings.Repeat("a", 121)}, "control": {Name: "a\x07"}} {
		if _, err := f.service.Create(ctx, owner, details); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s name = %v, want %v", name, err, ErrInvalid)
		}
	}
	renamed, err := f.service.Update(ctx, owner, wave.ID, 1, Details{Name: "Pilot one"})
	if err != nil || renamed.Revision != 2 || renamed.Name != "Pilot one" || renamed.Note != nil || renamed.PlannedDeadline != nil {
		t.Fatalf("renamed %+v, %v", renamed, err)
	}
	if _, err := f.service.Update(ctx, owner, wave.ID, 1, Details{Name: "Late"}); !errors.Is(err, ErrChanged) {
		t.Fatalf("stale update = %v, want %v", err, ErrChanged)
	}
	if _, err := f.service.AddDevices(ctx, owner, wave.ID, entries("SYN1", "SYN2"), false); err != nil {
		t.Fatal(err)
	}
	closed, err := f.service.Close(ctx, owner, wave.ID)
	if err != nil || closed.ClosedAt == nil || closed.Revision != 4 {
		t.Fatalf("closed %+v, %v", closed, err)
	}
	for name, change := range map[string]func() error{
		"close again": func() error { _, err := f.service.Close(ctx, owner, wave.ID); return err },
		"rename":      func() error { _, err := f.service.Update(ctx, owner, wave.ID, 4, Details{Name: "Again"}); return err },
		"add": func() error {
			_, err := f.service.AddDevices(ctx, owner, wave.ID, entries("SYN3"), false)
			return err
		},
	} {
		if err := change(); !errors.Is(err, ErrClosed) {
			t.Errorf("%s a closed wave = %v, want %v", name, err, ErrClosed)
		}
	}
	if page, err := f.service.Devices(ctx, owner, wave.ID, DeviceFilter{}); err != nil || len(page.Devices) != 2 {
		t.Fatalf("a closed wave's devices = %+v, %v", page, err)
	}
	// Its serial numbers are free again, and a row can still be taken off.
	f.wave(t, owner, "Second", "SYN1")
	removed, err := f.service.RemoveDevices(ctx, owner, wave.ID, []string{"syn2", "SYN9"})
	if err != nil || !slices.Equal(removed.Removed, []string{"SYN2"}) || !slices.Equal(removed.NotInWave, []string{"SYN9"}) || removed.Revision != 5 {
		t.Fatalf("removed %+v, %v", removed, err)
	}
	if nothing, err := f.service.RemoveDevices(ctx, owner, wave.ID, []string{"SYN2"}); err != nil || nothing.Revision != 5 {
		t.Fatalf("removing nothing = %+v, %v", nothing, err)
	}

	open, err := f.service.List(ctx, owner, false, "")
	if err != nil || len(open.Waves) != 1 || open.Waves[0].Name != "Second" || open.Waves[0].DeviceCount != 1 || open.NextCursor != nil {
		t.Fatalf("open waves = %+v, %v", open, err)
	}
	if past, err := f.service.List(ctx, owner, true, ""); err != nil || len(past.Waves) != 1 || past.Waves[0].ID != wave.ID {
		t.Fatalf("closed waves = %+v, %v", past, err)
	}

	rows, err := f.h.MigrationPool().Query(ctx, `SELECT event_type,data FROM audit_events WHERE subject_id=$1 AND actor_user_id=$2 ORDER BY (data->>'revision')::bigint`, wave.ID, owner.UserID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var events []string
	for rows.Next() {
		var event string
		var raw []byte
		if err := rows.Scan(&event, &raw); err != nil {
			t.Fatal(err)
		}
		var data map[string]any
		if err := json.Unmarshal(raw, &data); err != nil {
			t.Fatal(err)
		}
		events = append(events, fmt.Sprintf("%s %v %v %v", strings.TrimPrefix(event, "mdm.migration-wave."), data["name"], data["deviceCount"], data["serialNumbers"]))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if want := []string{"created Pilot <nil> <nil>", "updated Pilot one <nil> <nil>", "devices-added <nil> 2 <nil>", "closed <nil> <nil> <nil>", "devices-removed <nil> 1 [SYN2]"}; !slices.Equal(events, want) {
		t.Fatalf("audit = %q, want %q", events, want)
	}
}

func TestAddDevicesReportsWhatBecameOfEveryEntry(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	owner := f.session(t, "owner")
	other := f.wave(t, owner, "Other", "SYN5")
	wave := f.wave(t, owner, "Pilot", "SYN1")
	text := "serial_number,note\nsyn1,ignored\nsyn2,Front desk\nSYN5\nnot a serial\nSYN2\n"

	refused, err := f.service.AddDevices(ctx, owner, wave.ID, ParseText(text), false)
	if err != nil {
		t.Fatal(err)
	}
	invalid := []InvalidEntry{{Line: 5, SerialNumber: "not a serial", Cause: InvalidSerialText}}
	if want := (AddResult{Revision: 2, Added: []AddedDevice{}, AlreadyInWave: []AddedDevice{}, InOtherWave: []OtherWaveDevice{}, Invalid: invalid}); !reflect.DeepEqual(refused, want) {
		t.Fatalf("with an invalid line = %+v, want %+v", refused, want)
	}
	if page, err := f.service.Devices(ctx, owner, wave.ID, DeviceFilter{}); err != nil || len(page.Devices) != 1 {
		t.Fatalf("a refused file changed the wave: %+v, %v", page, err)
	}

	added, err := f.service.AddDevices(ctx, owner, wave.ID, ParseText(text), true)
	if err != nil {
		t.Fatal(err)
	}
	if want := (AddResult{
		Applied: true, Revision: 3, Invalid: invalid,
		Added:         []AddedDevice{{3, "SYN2"}},
		AlreadyInWave: []AddedDevice{{2, "SYN1"}, {6, "SYN2"}},
		InOtherWave:   []OtherWaveDevice{{4, "SYN5", other.ID, "Other"}},
	}); !reflect.DeepEqual(added, want) {
		t.Fatalf("skipping the invalid line = %+v, want %+v", added, want)
	}
	page, err := f.service.Devices(ctx, owner, wave.ID, DeviceFilter{})
	if err != nil || len(page.Devices) != 2 || page.Devices[0].Note != nil || page.Devices[1].Note == nil || *page.Devices[1].Note != "Front desk" {
		t.Fatalf("devices = %+v, %v", page, err)
	}

	many := make([]string, 999)
	for index := range many {
		many[index] = fmt.Sprintf("MANY%04d", index)
	}
	if _, err := f.service.AddDevices(ctx, owner, wave.ID, entries(many...), false); !errors.Is(err, ErrTooManyDevices) {
		t.Fatalf("1001 devices = %v, want %v", err, ErrTooManyDevices)
	}
	if _, err := f.service.AddDevices(ctx, owner, wave.ID, entries(many[:998]...), false); err != nil {
		t.Fatalf("1000 devices = %v", err)
	}
	first, err := f.service.Devices(ctx, owner, wave.ID, DeviceFilter{})
	if err != nil || len(first.Devices) != 200 || first.NextCursor == nil {
		t.Fatalf("first page holds %d devices, %v", len(first.Devices), err)
	}
	second, err := f.service.Devices(ctx, owner, wave.ID, DeviceFilter{After: *first.NextCursor})
	if err != nil || len(second.Devices) != 200 || second.Devices[0].SerialNumber != "MANY0200" {
		t.Fatalf("second page = %d devices, %v", len(second.Devices), err)
	}
}

// heldAppender stops a write between its change and its commit: it says it has
// arrived and waits to be released.
type heldAppender struct {
	audit.Appender
	arrived chan struct{}
	release chan struct{}
}

func (a heldAppender) Append(ctx context.Context, tx audit.Transaction, entry audit.Entry) error {
	close(a.arrived)
	select {
	case <-a.release:
		return a.Appender.Append(ctx, tx, entry)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestCreatesAtOnceStopAtTheOpenWaveBound(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	// Two people, so that neither waits for the other's session or user row.
	one, two := f.session(t, "owner"), f.session(t, "owner")
	bound := f.service.limits.OpenWaves
	f.seed(t, `INSERT INTO mdm_migration_waves(id,name,created_by_user_id,created_at,updated_at)
SELECT gen_random_uuid(),'Seeded '||n,$1,now(),now() FROM generate_series(1,$2::int) n`, one.UserID, bound-1)

	held := heldAppender{Appender: audit.NewPostgresAppender(), arrived: make(chan struct{}), release: make(chan struct{})}
	first, err := NewService(f.h.ApplicationPool(), held, AppleBusiness{})
	if err != nil {
		t.Fatal(err)
	}
	firstDone, secondDone := make(chan error, 1), make(chan error, 1)
	go func() {
		_, err := first.Create(ctx, one, Details{Name: "First"})
		firstDone <- err
	}()
	select {
	case <-held.arrived:
	case err := <-firstDone:
		t.Fatalf("first create ended before its audit entry: %v", err)
	}

	// The first wave is inserted and not committed. The second create must wait
	// for it, not count without it.
	go func() {
		_, err := f.service.Create(ctx, two, Details{Name: "Second"})
		secondDone <- err
	}()
	for waiting := false; !waiting; {
		select {
		case err := <-secondDone:
			t.Fatalf("second create = %v while the first was uncommitted, want it to wait", err)
		case <-time.After(5 * time.Millisecond):
		}
		if err := f.h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='advisory' AND NOT granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database()))`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
	}
	close(held.release)
	if err := <-firstDone; err != nil {
		t.Fatalf("first create = %v", err)
	}
	if err := <-secondDone; !errors.Is(err, ErrTooManyWaves) {
		t.Fatalf("second create = %v, want %v", err, ErrTooManyWaves)
	}
	var open int
	if err := f.h.AdminPool().QueryRow(ctx, `SELECT count(*) FROM mdm_migration_waves WHERE closed_at IS NULL`).Scan(&open); err != nil || open != bound {
		t.Fatalf("open waves = %d, %v; want %d", open, err, bound)
	}
}

func TestWavesNeedTheirCapabilities(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	wave := f.wave(t, f.session(t, "owner"), "Pilot", "SYN1")
	auditor := f.session(t, "auditor")
	if _, err := f.service.Read(ctx, auditor, wave.ID); err != nil {
		t.Fatalf("an Auditor reads the fleet, and so a wave: %v", err)
	}
	if _, err := f.service.Create(ctx, auditor, Details{Name: "Mine"}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Auditor create = %v, want %v", err, ErrForbidden)
	}
	if _, err := f.service.RemoveDevices(ctx, auditor, wave.ID, []string{"SYN1"}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Auditor remove = %v, want %v", err, ErrForbidden)
	}
	stranger := auth.Session{ID: uuid.NewString(), UserID: uuid.NewString(), Scope: auth.GeneralSession}
	if _, err := f.service.List(ctx, stranger, false, ""); !errors.Is(err, ErrForbidden) {
		t.Fatalf("unknown session = %v, want %v", err, ErrForbidden)
	}
	if _, err := f.service.Read(ctx, auditor, uuid.NewString()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing wave = %v, want %v", err, ErrNotFound)
	}
}

// enrol seeds a current device enrolment. setup, when set, says it arrived by
// managed migration.
func (f *fixture) enrol(t *testing.T, serial string, automated bool, setup Setup) uuid.UUID {
	t.Helper()
	id, generation := uuid.New(), uuid.New()
	channel := "MIGRATION-WAVE-" + strings.ToUpper(id.String())
	f.seed(t, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation,serial_number) VALUES($1,'macos','Mac','macOS','26.0',$2,$3)`, channel, generation, serial)
	f.seed(t, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,supervised,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,true,'com.apple.mgmt.test','magic','aa',1)`, id, channel)
	if !automated {
		return id
	}
	challenge, digest := sha256.Sum256([]byte("challenge"+id.String())), sha256.Sum256([]byte("digest"+id.String()))
	f.seed(t, `INSERT INTO mdm_ade_enrolment_bridges(challenge_sha256,server_id,serial_number,claimed_udid,revision,state,initial_certificate_sha256,current_certificate_sha256,device_channel_id,actual_enrolment_id,updated_at)
VALUES($1,$2,$3,$4,1,'active',$5,$5,$4,$6,clock_timestamp())`, challenge[:], fixtureADE, serial, channel, digest[:], id)
	switch setup {
	case "":
	case SetupHeld:
		f.seed(t, `INSERT INTO mdm_ade_managed_migrations(challenge_sha256,authentication_generation,apple_deadline,enrolment_id,activated_at) VALUES($1,$2,now(),$3,now())`, challenge[:], generation, id)
	default:
		f.seed(t, `INSERT INTO mdm_ade_managed_migrations(challenge_sha256,authentication_generation,apple_deadline,enrolment_id,activated_at,release_outcome,release_command_uuid,released_at) VALUES($1,$2,now(),$3,now(),$4,$5,now())`, challenge[:], generation, id, string(setup), uuid.New())
	}
	return id
}

// org seeds a device Apple listed in the given generation of a synced
// organisation whose latest complete listing and linkage are generation 5.
func (f *fixture) org(t *testing.T, serial string, generation int, linked bool, status any, deadline any) {
	t.Helper()
	var server, linkedGeneration any
	if linked {
		server, linkedGeneration = fixtureServer, 5
	}
	f.seed(t, `INSERT INTO apple_business_org_devices(org_device_id,serial_number,product_family,first_observed_at,listed_generation,listed_at,linked_server_id,linked_generation,linked_at,migration_capable,migration_status,migration_deadline,activation_lock_locked,detail_observed_at,detail_attempted_at)
VALUES('org-'||$1::text,$1,'Mac',now()-interval '1 day',$2,now()-interval '1 hour',$3::text,$4::bigint,CASE WHEN $4::bigint IS NULL THEN NULL ELSE now()-interval '1 hour' END,true,$5::text,$6::timestamptz,false,now()-interval '2 hours',now()-interval '2 hours')`, serial, generation, server, linkedGeneration, status, deadline)
}

// One snapshot puts every stored source behind the rows, counts and readiness
// of a wave. The rule order itself is TestDeriveFollowsTheStatusTable's.
func TestWaveReadsDeriveStatusFromStoredFacts(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	owner := f.session(t, "owner")
	f.seed(t, `INSERT INTO mdm_instance_credentials(credential_kind,secret_reference,secret_version_locator,expires_at,account_hint,server_uuid,server_name)
VALUES('ade-token','postgres:mdm-ade-token',$1,now()+interval '200 days','synthetic hint',$2,'Synthetic ADE server')`, uuid.NewString(), fixtureADE)
	f.seed(t, `INSERT INTO mdm_instance_credentials(credential_kind,secret_reference,secret_version_locator,push_topic,expires_at,account_hint) VALUES('push-certificate','synthetic','1','com.apple.mgmt.test',now()+interval '10 days','synthetic')`)
	f.seed(t, `INSERT INTO apple_business_sync_state(singleton,pass_generation,listing_complete_generation,listing_completed_at,linkage_server_id,linkage_complete_generation,linkage_completed_at) VALUES(true,5,5,now()-interval '1 hour',$1,5,now())`, fixtureServer)
	f.seed(t, `INSERT INTO mdm_ade_profiles(server_id,profile_uuid,platform,os_major,os_minor,definition) VALUES($1,'HOLDS','macos',26,0,'{"await_device_configured":true}'),($1,'LOOSE','macos',26,0,'{"await_device_configured":false}')`, fixtureADE)
	f.seed(t, `INSERT INTO mdm_ade_profile_defaults(server_id,platform,profile_uuid) VALUES($1,'macos','HOLDS')`, fixtureADE)

	wave := f.wave(t, owner, "Pilot", "AGENT", "ASSIGNED", "AUTOMATED", "BARE", "FREE", "GONE", "HAND", "HELD", "LIMIT", "READY", "REFUSED", "REJECTED", "SCHEDULED", "TWICE", "UNASSIGNABLE")
	moved := map[string]uuid.UUID{
		"AUTOMATED": f.enrol(t, "AUTOMATED", true, ""), "HAND": f.enrol(t, "HAND", false, ""),
		"HELD": f.enrol(t, "HELD", true, SetupHeld), "LIMIT": f.enrol(t, "LIMIT", true, SetupIncomplete), "READY": f.enrol(t, "READY", true, SetupReady),
	}
	f.enrol(t, "TWICE", true, "")
	f.enrol(t, "TWICE", false, "")
	for _, serial := range []string{"ASSIGNED", "BARE", "HAND"} {
		f.org(t, serial, 5, true, nil, nil)
	}
	for _, serial := range []string{"FREE", "REFUSED", "REJECTED", "UNASSIGNABLE"} {
		f.org(t, serial, 5, false, nil, nil)
	}
	f.org(t, "SCHEDULED", 5, true, "REQUESTED", time.Now().Add(72*time.Hour))
	// Listed before the latest complete listing, so no longer in the organisation.
	f.org(t, "GONE", 4, false, nil, nil)
	for serial, document := range map[string]string{
		"ASSIGNED": `{"device_family":"Mac","profile_status":"assigned","profile_uuid":"HOLDS"}`,
		"BARE":     `{"device_family":"Mac","profile_status":"empty"}`,
	} {
		f.seed(t, `INSERT INTO mdm_ade_devices(server_id,serial_number,document,effective_second,effective_nanosecond,deleted) VALUES($1,$2,$3::jsonb,1,0,false)`, fixtureADE, serial, document)
	}
	f.seed(t, `INSERT INTO mdm_ade_devices(server_id,serial_number,document,effective_second,effective_nanosecond,deleted) VALUES($1,'UNASSIGNABLE','{"device_family":"Mac","profile_status":"assigned","profile_uuid":"LOOSE"}',1,0,false)`, fixtureADE)
	f.seed(t, `INSERT INTO mdm_ade_profile_assignments(server_id,profile_uuid,serial_number,state,attempt,observed_at) VALUES($1,'HOLDS','UNASSIGNABLE','SUCCESS',1,now()-interval '1 day'),($1,'LOOSE','UNASSIGNABLE','NOT_ACCESSIBLE',1,now())`, fixtureADE)
	f.seed(t, `INSERT INTO mdm_ade_device_refusals(server_id,serial_number,stage,cause,refused_at) VALUES($1,'REFUSED','enroll','minimum-os-update-required',now()+interval '1 minute')`, fixtureADE)
	activity := uuid.New()
	f.seed(t, `INSERT INTO apple_business_activities(id,activity_type,mdm_server_id,migration_deadline,device_count,requested_by_user_id,requested_at,outcome,cause,resolved_at)
VALUES($1,'ASSIGN_DEVICES_WITH_MDM_MIGRATION_DEADLINE',$2,now()+interval '3 days',1,$3,now(),'refused','conflict',now())`, activity, fixtureServer, owner.UserID)
	f.seed(t, `INSERT INTO apple_business_activity_devices(activity_id,org_device_id) VALUES($1,'org-REJECTED')`, activity)
	f.seed(t, `INSERT INTO mdm_migration_wave_activities(activity_id,wave_id) VALUES($1,$2)`, activity, wave.ID)
	endpoint, observation := uuid.New(), uuid.New()
	f.seed(t, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'agent','test','active',now(),$2,'macos','/opt/homebrew')`, endpoint, owner.UserID)
	f.seed(t, `INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts) VALUES($1,$2,now(),now(),$3,'{"hardware":{"serialNumber":"AGENT"}}')`, observation, endpoint, bytes.Repeat([]byte{1}, 32))
	f.seed(t, `INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at) VALUES($1,$2,now(),now())`, endpoint, observation)

	page, err := f.service.Devices(ctx, owner, wave.ID, DeviceFilter{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, device := range page.Devices {
		row := fmt.Sprintf("%s %s %v", device.State, device.Reason, device.Flags)
		if device.Setup != nil {
			row += " " + string(*device.Setup)
		}
		if device.Refusal != nil {
			row += " " + device.Refusal.Stage + " " + device.Refusal.Cause
		}
		if device.AppleCause != nil {
			row += " " + *device.AppleCause
		}
		got[device.SerialNumber] = row
		if id, ok := moved[device.SerialNumber]; ok != (device.EnrolmentID != nil) || ok && *device.EnrolmentID != id.String() || ok != (device.MovedAt != nil) {
			t.Errorf("%s: enrolment = %v moved at %v, want %v", device.SerialNumber, device.EnrolmentID, device.MovedAt, id)
		}
	}
	want := map[string]string{
		"AGENT":        "waiting not-in-apple-business [agent-installed]",
		"ASSIGNED":     "waiting assigned-awaiting-enrolment []",
		"AUTOMATED":    "moved automated-enrolment []",
		"BARE":         "waiting no-enrolment-profile []",
		"FREE":         "waiting not-scheduled []",
		"GONE":         "waiting not-in-apple-business []",
		"HAND":         "moved enrolled-by-hand [expected-automated]",
		"HELD":         "moved managed-migration [] held",
		"LIMIT":        "moved managed-migration [] incomplete",
		"READY":        "moved managed-migration [] ready",
		"REFUSED":      "failed enrolment-refused [] enroll minimum-os-update-required",
		"REJECTED":     "failed apple-refused-request [] conflict",
		"SCHEDULED":    "waiting scheduled []",
		"TWICE":        "failed several-enrolments []",
		"UNASSIGNABLE": "failed profile-assignment-failed []",
	}
	for serial, row := range want {
		if got[serial] != row {
			t.Errorf("%s = %q, want %q", serial, got[serial], row)
		}
	}
	for _, device := range page.Devices {
		if listed := slices.Contains([]string{"ASSIGNED", "BARE", "FREE", "HAND", "REFUSED", "REJECTED", "SCHEDULED", "UNASSIGNABLE"}, device.SerialNumber); listed != (device.AppleObservedAt != nil) {
			t.Errorf("%s: Apple observed at %v", device.SerialNumber, device.AppleObservedAt)
		}
		if (device.SerialNumber == "SCHEDULED") != (device.Deadline != nil) {
			t.Errorf("%s: deadline = %v", device.SerialNumber, device.Deadline)
		}
	}
	filtered, err := f.service.Devices(ctx, owner, wave.ID, DeviceFilter{State: StateMoved, Reason: ReasonManagedMigration, After: "HELD"})
	if err != nil || len(filtered.Devices) != 2 || filtered.Devices[0].SerialNumber != "LIMIT" || filtered.Devices[1].SerialNumber != "READY" {
		t.Fatalf("filtered = %+v, %v", filtered, err)
	}

	detail, err := f.service.Read(ctx, owner, wave.ID)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Counts{Waiting: 6, Moved: 5, Failed: 4}); detail.Counts != want || detail.DeviceCount != 15 {
		t.Errorf("counts = %+v of %d, want %+v of 15", detail.Counts, detail.DeviceCount, want)
	}
	if want := (ReasonCount{StateMoved, ReasonManagedMigration, 3}); !slices.Contains(detail.Reasons, want) {
		t.Errorf("reasons = %+v, want %+v among them", detail.Reasons, want)
	}
	// Moved devices are left out: 10 remain. TWICE, AGENT and GONE are absent
	// from Apple's list, three are already assigned or pending here, and Apple
	// has not been read for REJECTED since a wave asked about it.
	if want := (Schedulable{Available: 3, Unavailable: 7, Obstacles: []ObstacleCount{{ObstacleNotInAppleBusiness, 3}, {ObstacleAlreadyRequested, 1}, {ObstacleMigrationPending, 1}, {ObstacleAssignedHere, 2}}}); !reflect.DeepEqual(detail.Readiness.Schedulable, want) {
		t.Errorf("schedulable = %+v, want %+v", detail.Readiness.Schedulable, want)
	}
	if want := (Schedulable{Available: 1, Unavailable: 9, Obstacles: []ObstacleCount{{ObstacleNotInAppleBusiness, 3}, {ObstacleAlreadyRequested, 1}, {ObstacleNoPendingMigration, 5}}}); !reflect.DeepEqual(detail.Readiness.Manageable, want) {
		t.Errorf("manageable = %+v, want %+v", detail.Readiness.Manageable, want)
	}
	var items []string
	for _, item := range detail.Readiness.Items {
		line := string(item.Item) + " " + string(item.Status)
		if item.Platform != nil {
			line += " " + *item.Platform
		}
		if item.Cause != nil {
			line += " " + string(*item.Cause)
		}
		items = append(items, line)
	}
	if want := []string{"apple-business ok", "automated-enrolment-token blocker never-read", "push-certificate warning expires-soon", "enrolment-profile warning macos profile-does-not-hold", "apps-and-books warning not-connected"}; !slices.Equal(items, want) {
		t.Errorf("readiness = %q, want %q", items, want)
	}

	summary, err := f.service.List(ctx, owner, false, "")
	if err != nil || len(summary.Waves) != 1 || summary.Waves[0].Counts != detail.Counts {
		t.Fatalf("list = %+v, %v; want the counts the wave shows", summary, err)
	}
}

func TestAppleDevicesOffersWhatCouldStillJoinAWave(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()
	owner := f.session(t, "owner")
	if page, err := f.service.AppleDevices(ctx, owner, "", ""); err != nil || page.ObservedAt != nil || page.Devices == nil || len(page.Devices) != 0 {
		t.Fatalf("before any sync = %+v, %v; want an empty list never read", page, err)
	}
	f.seed(t, `INSERT INTO apple_business_sync_state(singleton,pass_generation,listing_complete_generation,listing_completed_at,linkage_server_id,linkage_complete_generation,linkage_completed_at) VALUES(true,5,5,now()-interval '1 hour',$1,5,now())`, fixtureServer)
	for _, serial := range []string{"SYNELSE", "SYNENROLLED", "SYNOTHER", "SYNPAST", "SYNPLANNED"} {
		f.org(t, serial, 5, false, nil, nil)
	}
	f.org(t, "SYNHERE", 5, true, nil, nil)
	// Listed before the latest complete listing, so no longer in the organisation.
	f.org(t, "SYNGONE", 4, false, nil, nil)
	f.enrol(t, "SYNENROLLED", false, "")
	f.wave(t, owner, "Planned", "SYNPLANNED")
	past := f.wave(t, owner, "Past", "SYNPAST")
	if _, err := f.service.Close(ctx, owner, past.ID); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		search, after string
		want          []string
	}{
		{"", "", []string{"SYNELSE", "SYNHERE here", "SYNOTHER", "SYNPAST"}},
		{"", "SYNHERE", []string{"SYNOTHER", "SYNPAST"}},
		{" her ", "", []string{"SYNHERE here", "SYNOTHER"}},
		{"%", "", nil},
	} {
		page, err := f.service.AppleDevices(ctx, owner, test.search, test.after)
		if err != nil || page.ObservedAt == nil || page.NextCursor != nil {
			t.Fatalf("search %q after %q = %+v, %v", test.search, test.after, page, err)
		}
		var got []string
		for _, device := range page.Devices {
			row := device.SerialNumber
			if device.AssignedHere {
				row += " here"
			}
			if device.ProductFamily == nil || *device.ProductFamily != "Mac" {
				t.Errorf("%s: product family = %v, want Mac", device.SerialNumber, device.ProductFamily)
			}
			got = append(got, row)
		}
		if !slices.Equal(got, test.want) {
			t.Errorf("search %q after %q = %q, want %q", test.search, test.after, got, test.want)
		}
	}
	if _, err := f.service.AppleDevices(ctx, owner, "two words", ""); !errors.Is(err, ErrInvalid) {
		t.Errorf("search with a space = %v, want %v", err, ErrInvalid)
	}
	f.seed(t, `INSERT INTO apple_business_org_devices(org_device_id,serial_number,first_observed_at,listed_generation,listed_at)
SELECT 'many-'||n,'MANY'||lpad(n::text,4,'0'),now(),5,now() FROM generate_series(1,201) n`)
	first, err := f.service.AppleDevices(ctx, owner, "MANY", "")
	if err != nil || len(first.Devices) != 200 || first.NextCursor == nil || *first.NextCursor != "MANY0200" {
		t.Fatalf("first page holds %d devices before %v, %v", len(first.Devices), first.NextCursor, err)
	}
	if rest, err := f.service.AppleDevices(ctx, owner, "MANY", *first.NextCursor); err != nil || len(rest.Devices) != 1 || rest.NextCursor != nil {
		t.Fatalf("second page = %+v, %v", rest, err)
	}
}

func TestAccessGroupMigrationWaveRoster(t *testing.T) {
	f := newFixture(t)
	owner, manager := f.session(t, "owner"), f.session(t, "operator")
	wave := f.wave(t, owner, "Pilot", "SYN1")
	other := f.wave(t, owner, "Other")
	// Admin assignments are fleet-wide; a limited custom role can still manage waves.
	testdb.AssignCustomRole(t, f.h, owner.UserID, manager.UserID, "device-groups.read", "device-groups.manage", "fleet.read")
	group := testdb.DeviceAccessGroup(t, f.h, owner.UserID, manager.UserID, "")
	testdb.SetAccessRule(t, f.h, owner.UserID, group, `{"predicate":{"fact":"migration_wave","op":"not_equals","value":"`+wave.ID+`"}}`)
	ctx := t.Context()
	if _, err := f.service.AddDevices(ctx, manager, wave.ID, entries("SYN2"), false); !errors.Is(err, ErrForbidden) {
		t.Errorf("add: %v", err)
	}
	if _, err := f.service.RemoveDevices(ctx, manager, wave.ID, []string{"SYN1"}); !errors.Is(err, ErrForbidden) {
		t.Errorf("remove: %v", err)
	}
	if got, err := f.service.AddDevices(ctx, manager, other.ID, entries("SYN3"), false); err != nil || !got.Applied || !slices.Equal(got.Added, []AddedDevice{{Line: 1, SerialNumber: "SYN3"}}) {
		t.Errorf("add to unrelated wave = %+v, %v; want SYN3 added", got, err)
	}
}

func TestAccessGroupWaveLease(t *testing.T) {
	f := newFixture(t)
	owner := f.session(t, "owner")
	wave := f.wave(t, owner, "Pilot", "SYN1")
	if err := testdb.BehindGroupWriter(t, f.h, nil, func(ctx context.Context) error {
		_, err := f.service.AddDevices(ctx, owner, wave.ID, entries("SYN2"), false)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := testdb.BehindGroupWriter(t, f.h, nil, func(ctx context.Context) error {
		_, err := f.service.RemoveDevices(ctx, owner, wave.ID, []string{"SYN1"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
