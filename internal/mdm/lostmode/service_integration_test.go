package lostmode

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const lostModeTestEnrolment = "44444444-4444-4444-8444-444444444444"

type lostModeHarness struct {
	h       *testdb.Harness
	service *Service
	enrol   uuid.UUID
}

// newLostModeHarness applies the real schema and seeds one iOS device with a
// supervised device-channel enrolment and a full rights row.
func newLostModeHarness(t *testing.T) lostModeHarness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	f := lostModeHarness{h: h, service: NewService(h.ApplicationPool(), audit.NewPostgresAppender()), enrol: uuid.MustParse(lostModeTestEnrolment)}
	f.exec(t, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES('lost-mode-device','ios','iPhone','iOS','26.1')`)
	f.exec(t, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES($1,'lost-mode-device','lost-mode-device','device',true,true,'com.apple.mgmt.test','magic','aa',1)`, lostModeTestEnrolment)
	f.exec(t, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, lostModeTestEnrolment)
	return f
}

func (f lostModeHarness) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if _, err := f.h.MigrationPool().Exec(ctx, sql, args...); err != nil {
		t.Fatal(err)
	}
}

// session seeds one active user with a fresh general session and returns it.
func (f lostModeHarness) session(t *testing.T, role string) auth.Session {
	t.Helper()
	user, identity, session := uuid.New(), uuid.New(), uuid.New()
	token, csrf := sha256.Sum256([]byte("token"+session.String())), sha256.Sum256([]byte("csrf"+session.String()))
	f.exec(t, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, user, role)
	testdb.SeedStartupBoundIdentity(t.Context(), t, f.h.MigrationPool(), identity, user)
	f.exec(t, `INSERT INTO sessions(id,user_id,scope,oidc_identity_id,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,$5,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, session, user, identity, token[:], csrf[:])
	return auth.Session{ID: session.String(), UserID: user.String(), Scope: authz.GeneralSession}
}

type lostModeCounts struct{ commands, queue, receipts, audits int }

func (f lostModeHarness) counts(t *testing.T) lostModeCounts {
	t.Helper()
	var c lostModeCounts
	if err := f.h.AdminPool().QueryRow(context.Background(), `SELECT (SELECT count(*) FROM mdm_commands),(SELECT count(*) FROM mdm_enrolment_queue),(SELECT count(*) FROM mdm_remote_operation_receipts),(SELECT count(*) FROM audit_events)`).Scan(&c.commands, &c.queue, &c.receipts, &c.audits); err != nil {
		t.Fatal(err)
	}
	return c
}

func (f lostModeHarness) requireNoWrites(t *testing.T, what string) {
	t.Helper()
	if c := f.counts(t); c != (lostModeCounts{}) {
		t.Fatalf("%s wrote rows: %+v", what, c)
	}
}

func enableRequest() Request { return Request{Command: "EnableLostMode", Message: "found"} }

func requestFor(command string) Request {
	if command == "EnableLostMode" {
		return enableRequest()
	}
	return Request{Command: command}
}

func TestEnqueueArgumentGuards(t *testing.T) {
	f := newLostModeHarness(t)
	ctx := context.Background()
	good := f.session(t, "admin")
	key := "guard-key-" + uuid.NewString()
	recovery := good
	recovery.Scope = authz.SessionScope("recovery")
	badUser := good
	badUser.UserID = "not-a-uuid"
	nilUser := good
	nilUser.UserID = uuid.Nil.String()
	badSessionID := good
	badSessionID.ID = "not-a-uuid"

	for _, tc := range []struct {
		name      string
		session   auth.Session
		enrolment uuid.UUID
		key       string
		want      error
	}{
		{"nil enrolment id", good, uuid.Nil, key, ErrInvalid},
		{"key of 15 characters", good, f.enrol, strings.Repeat("k", 15), ErrInvalid},
		{"key of 257 characters", good, f.enrol, strings.Repeat("k", 257), ErrInvalid},
		{"key containing a space", good, f.enrol, "guard key with space", ErrInvalid},
		{"key containing a control character", good, f.enrol, "guard-key-\x07-control", ErrInvalid},
		{"session scope is not general", recovery, f.enrol, key, ErrForbidden},
		{"user id does not parse", badUser, f.enrol, key, ErrForbidden},
		{"nil user id", nilUser, f.enrol, key, ErrForbidden},
		{"session id does not parse", badSessionID, f.enrol, key, ErrForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := f.service.Enqueue(ctx, tc.session, tc.enrolment, enableRequest(), tc.key); !errors.Is(err, tc.want) {
				t.Fatalf("Enqueue = %v; want %v", err, tc.want)
			}
			f.requireNoWrites(t, tc.name)
		})
	}
	if _, err := (*Service)(nil).Enqueue(ctx, good, f.enrol, enableRequest(), key); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil service Enqueue = %v; want ErrInvalid", err)
	}
	if _, err := f.service.Enqueue(ctx, good, f.enrol, Request{Command: "EnableLostMode"}, key); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid request Enqueue = %v; want ErrInvalid", err)
	}
	f.requireNoWrites(t, "invalid request")
	// Control: the same session and key enqueue once the arguments are valid.
	if _, err := f.service.Enqueue(ctx, good, f.enrol, enableRequest(), key); err != nil {
		t.Fatalf("control Enqueue = %v", err)
	}
	if c := f.counts(t); c.commands != 1 || c.audits != 1 {
		t.Fatalf("control counts = %+v; want one command and one audit row", c)
	}
}

// TestEnqueueIgnoresIssuedRightsBecauseAppleRequiresNone aligns the access
// right test to the pinned contract. The generated Apple metadata lists all
// four Lost Mode commands with access right None, so a rights mask of 0 does
// not refuse them. The check in Enqueue stays as a defensive guard that bites
// only if a later pin lists a required right; TestLostModeCommandsNeedNoIssuedAccessRight
// fails first in that case.
func TestEnqueueIgnoresIssuedRightsBecauseAppleRequiresNone(t *testing.T) {
	f := newLostModeHarness(t)
	f.exec(t, `UPDATE mdm_issued_access_rights SET rights_mask=0 WHERE enrolment_id=$1`, lostModeTestEnrolment)
	session := f.session(t, "admin")
	for i, command := range Commands {
		receipt, err := f.service.Enqueue(context.Background(), session, f.enrol, requestFor(command), "rights-"+uuid.NewString())
		if err != nil {
			t.Fatalf("%s with rights_mask 0 = %v; the pinned contract lists no required right", command, err)
		}
		if receipt.State != "queued" || receipt.Command != command {
			t.Fatalf("%s receipt = %+v", command, receipt)
		}
		if c := f.counts(t); c.commands != i+1 || c.queue != i+1 || c.receipts != i+1 || c.audits != i+1 {
			t.Fatalf("after %s counts = %+v", command, c)
		}
	}
}

func TestEnqueueIdempotencyIsPerActor(t *testing.T) {
	f := newLostModeHarness(t)
	ctx := context.Background()
	first, second := f.session(t, "admin"), f.session(t, "admin")
	key := "shared-key-" + uuid.NewString()
	a, err := f.service.Enqueue(ctx, first, f.enrol, enableRequest(), key)
	if err != nil {
		t.Fatal(err)
	}
	b, err := f.service.Enqueue(ctx, second, f.enrol, enableRequest(), key)
	if err != nil {
		t.Fatalf("second admin with the same key = %v; the digest must include the actor", err)
	}
	var recorded bool
	if err := f.h.AdminPool().QueryRow(ctx, `SELECT requested_by_user_id=$2 AND request_authority=$3 FROM mdm_commands WHERE command_uuid=$1`, a.CommandUUID.String(), first.UserID, authz.MDMLostModeManage).Scan(&recorded); err != nil || !recorded {
		t.Fatalf("lost mode requester: %v %v", recorded, err)
	}
	if a.CommandUUID == b.CommandUUID || a.CommandUUID == uuid.Nil || b.CommandUUID == uuid.Nil {
		t.Fatalf("receipts share a command: %v %v", a.CommandUUID, b.CommandUUID)
	}
	if c := f.counts(t); c.commands != 2 || c.queue != 2 || c.receipts != 2 || c.audits != 2 {
		t.Fatalf("counts = %+v; want two of each", c)
	}
	// Control: the same actor replaying the same key gets its own receipt back.
	replay, err := f.service.Enqueue(ctx, first, f.enrol, enableRequest(), key)
	if err != nil || replay.CommandUUID != a.CommandUUID {
		t.Fatalf("same-actor replay = %+v, %v; want %v", replay, err, a.CommandUUID)
	}
	if c := f.counts(t); c.commands != 2 {
		t.Fatalf("replay created a command: %+v", c)
	}
}

func TestEnqueueRefusesUnknownOrInactiveEnrolment(t *testing.T) {
	f := newLostModeHarness(t)
	session := f.session(t, "admin")
	for _, tc := range []struct {
		name      string
		sql       string
		enrolment uuid.UUID
	}{
		{"unknown enrolment id", "", uuid.New()},
		{"disabled enrolment", `UPDATE mdm_enrolments SET enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL`, f.enrol},
		{"checked-out enrolment", `UPDATE mdm_enrolments SET enabled=true,checked_out=true,token_update_tally=1,topic='com.apple.mgmt.test',push_magic='magic',token_hex='aa'`, f.enrol},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.sql != "" {
				f.exec(t, tc.sql)
			}
			if _, err := f.service.Enqueue(context.Background(), session, tc.enrolment, enableRequest(), "inactive-"+uuid.NewString()); !errors.Is(err, ErrConflict) {
				t.Fatalf("Enqueue = %v; want ErrConflict", err)
			}
			f.requireNoWrites(t, tc.name)
		})
	}
}

func TestLocationRetentionIgnoresOutOfBoundsSetting(t *testing.T) {
	f := newLostModeHarness(t)
	session := f.session(t, "admin")
	// A fix received two hours ago with the longest recorded expiry. A one-hour
	// retention would delete it; the default seven days keeps it.
	f.exec(t, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'DeviceLocation','\x00',clock_timestamp()+interval '1 day')`, uuid.New(), uuid.NewString())
	var commandID uuid.UUID
	if err := f.h.AdminPool().QueryRow(context.Background(), `SELECT id FROM mdm_commands`).Scan(&commandID); err != nil {
		t.Fatal(err)
	}
	var received time.Time
	if err := f.h.MigrationPool().QueryRow(context.Background(), `WITH fix AS (SELECT clock_timestamp()-interval '2 hours' AS received) INSERT INTO mdm_device_locations(enrolment_id,command_id,latitude,longitude,received_at,expires_at) SELECT $1,$2,51.5,-0.12,received,received+interval '7 days' FROM fix RETURNING received_at`, lostModeTestEnrolment, commandID).Scan(&received); err != nil {
		t.Fatal(err)
	}

	for _, ignored := range []time.Duration{mdmcommand.MinimumLocationRetention - time.Second, 0, -time.Hour, mdmcommand.MaximumLocationRetention + time.Second} {
		read, err := f.service.WithLocationRetention(ignored).ReadLocation(context.Background(), session, f.enrol)
		if err != nil {
			t.Fatalf("retention %v: %v", ignored, err)
		}
		if read.Location == nil {
			t.Fatalf("retention %v removed the fix; an out-of-bounds value must be ignored", ignored)
		}
		if want := received.Add(mdmcommand.DefaultLocationRetention); !read.Location.RetainedUntil.Equal(want) {
			t.Fatalf("retention %v: RetainedUntil = %v; want %v from the default retention", ignored, read.Location.RetainedUntil, want)
		}
	}
	// Control: an in-bounds one-hour retention is applied and drops the fix.
	read, err := f.service.WithLocationRetention(mdmcommand.MinimumLocationRetention).ReadLocation(context.Background(), session, f.enrol)
	if err != nil || read.Location != nil {
		t.Fatalf("one-hour retention read = %+v, %v; want no fix", read, err)
	}
}
