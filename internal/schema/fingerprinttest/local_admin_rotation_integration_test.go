package fingerprinttest_test

import (
	"bytes"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestMigrationPreservesLocalAdminRevealCustody(t *testing.T) {
	ctx := t.Context()
	current, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	// Find the composer-owned step regardless of its migration number.
	step := -1
	for i, m := range current.Steps {
		if bytes.Contains(m.SQL, []byte("ADD COLUMN first_revealed_at timestamptz")) && bytes.Contains(m.SQL, []byte("ADD COLUMN automatic_rotation_reason text")) {
			step = i
			break
		}
	}
	if step < 0 {
		t.Fatal("local administrator rotation migration not found")
	}
	prior := fingerprinttest.SnapshotSource(t, current, step)
	if step+1 < len(current.Steps) {
		current = fingerprinttest.SnapshotSource(t, current, step+1)
	}
	h := testdb.Start(t)
	fingerprinttest.Apply(ctx, t, h, prior)
	app, seed := h.ApplicationPool(), h.MigrationPool()
	exec := func(stage, query string, args ...any) {
		t.Helper()
		if _, err := seed.Exec(ctx, query, args...); err != nil {
			t.Fatalf("seed %s: %v", stage, err)
		}
	}
	const server = "fixture-local-admin-upgrade"
	const profile = "fixture-ade-profile"
	const channel = "fixture-admin-mac"
	user, enrolment, generation := uuid.New(), uuid.New(), uuid.New()
	clock := time.Date(2026, time.January, 2, 12, 0, 0, 0, time.UTC)
	exec("audit actor", `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, user)
	exec("ADE sync state", `INSERT INTO mdm_ade_sync_state(server_id,credential_version) VALUES($1,'fixture-version')`, server)
	exec("ADE profile", `INSERT INTO mdm_ade_profiles(server_id,profile_uuid,platform,os_major,os_minor,definition) VALUES($1,$2,'macos',15,0,'{}')`, server, profile)
	exec("Mac", `INSERT INTO mdm_devices(device_channel_id,serial_number,model_identifier,operating_system,os_version,platform,model_family,authentication_generation)
VALUES($1,$1,'Mac15,6','macos','15.6','macos','Mac',$2)`, channel, generation)
	exec("enrolment", `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally)
VALUES($1,$2,$2,'device',true,'com.apple.mgmt.fixture','fixture-push','f00d',1)`, enrolment, channel)
	type testCase struct {
		name, operation, state, revealState string
		minutes                             []int
		want                                int // 0 means no disclosure recovered.
		stale, wrongSubject                 bool
	}
	cases := []testCase{
		{name: "acknowledged-creation", operation: "create", state: "current", revealState: "current", minutes: []int{-24}, want: -24},
		{name: "uncertain-manual-rotation-paired-with-current", operation: "rotate", state: "uncertain", revealState: "uncertain", minutes: []int{-12, -50}, want: -50},
		{name: "effectively-uncertain-stored-pending", operation: "rotate", state: "pending", revealState: "uncertain", minutes: []int{-40}, want: -40},
		{name: "wrong-generation", operation: "rotate", state: "uncertain", revealState: "uncertain", minutes: []int{-55}, stale: true},
		{name: "wrong-audit-subject", operation: "rotate", state: "uncertain", revealState: "uncertain", minutes: []int{-55}, wrongSubject: true},
		{name: "superseded-version", operation: "rotate", state: "superseded", revealState: "current", minutes: []int{-55}},
	}
	ids := make([]uuid.UUID, len(cases))
	before := make([]string, len(cases))
	for i, c := range cases {
		credential, command := uuid.New(), uuid.New()
		ids[i] = credential
		request := "AccountConfiguration"
		var requester, guid any
		if c.operation == "rotate" {
			request, requester, guid = "SetAutoAdminPassword", user, "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE"
		}
		var resolved any
		if c.state != "pending" {
			resolved = clock.Add(-time.Hour)
		}
		gen := generation
		if c.stale {
			gen = uuid.New()
		}
		exec("sealed placeholder", `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,created_at,expires_at)
VALUES($1::uuid,$1::uuid::text,$2::text,convert_to('BREWMDM-SEALED:' || $2::text,'UTF8'),$3::timestamptz,$3::timestamptz+interval '1 hour')`, command, request, clock.Add(-2*time.Hour))
		exec(c.name, `INSERT INTO mdm_ade_local_admin_custody(id,device_channel_id,enrolment_id,authentication_generation,operation,state,command_id,server_id,profile_uuid,
admin_short_name,admin_hidden,primary_account,rotation_interval_days,account_guid,dek_generation,aad_version,nonce,ciphertext,tag,requested_by,requested_at,resolved_at,updated_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'fixtureadmin',true,'standard',30,$10,1,1,decode(repeat('01',12),'hex'),decode('0a','hex'),decode(repeat('02',16),'hex'),$11,$12,$13,$14)`,
			credential, channel, enrolment, gen, c.operation, c.state, command, server, profile, guid, requester, clock.Add(-2*time.Hour), resolved, clock)
		subject := enrolment
		if c.wrongSubject {
			subject = uuid.New()
		}
		for _, minute := range c.minutes {
			// Use the application writer and the actual predecessor CHECK.
			if _, err := app.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,data,occurred_at)
VALUES('mdm.local-admin.password-revealed',$1,$2,jsonb_build_object('schemaVersion',1,'credentialId',$3::uuid::text,
'credentialState',$4::text,'generationCurrent',true,'reasonCode','device_recovery','stepUp','fresh-native-owner'),$5)`, user, subject, credential, c.revealState, clock.Add(time.Duration(minute)*time.Minute)); err != nil {
				t.Fatalf("seed retained reveal for %s: %v", c.name, err)
			}
		}
		if err := app.QueryRow(ctx, `SELECT to_jsonb(c)::text FROM mdm_ade_local_admin_custody c WHERE id=$1`, credential).Scan(&before[i]); err != nil {
			t.Fatal(err)
		}
	}
	fingerprinttest.Apply(ctx, t, h, current)
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var revealed pgtype.Timestamptz
			var after string
			err := app.QueryRow(t.Context(), `SELECT first_revealed_at, (to_jsonb(c)-ARRAY['first_revealed_at','automatic_rotation_reason'])::text
FROM mdm_ade_local_admin_custody c WHERE id=$1`, ids[i]).Scan(&revealed, &after)
			if err != nil {
				t.Fatal(err)
			}
			want := clock.Add(time.Duration(c.want) * time.Minute)
			if revealed.Valid != (c.want != 0) || revealed.Valid && !revealed.Time.Equal(want) {
				t.Errorf("retained reveal timestamp = %v (present=%v), want anchor minute %d (zero means absent)", revealed.Time, revealed.Valid, c.want)
			}
			if after != before[i] {
				t.Error("migration changed an existing custody field rather than just recovering the timer")
			}
		})
	}
}
