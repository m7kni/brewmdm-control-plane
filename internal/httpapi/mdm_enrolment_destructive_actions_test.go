package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The enrolment detail lists lock, erase and (iPhone/iPad only)
// clear-passcode only to a role holding device.destructive, and explains
// availability from the same gate the destructive service enforces.
func TestMDMEnrolmentDestructiveActionsFollowTheCapability(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	h := startMDMDeclarationSyncHarness(t)
	user, sid := uuid.New(), uuid.New()
	token := profileRemovalHTTPDigest("brewmdm.session-token/v1", bytes.Repeat([]byte{0x41}, 32))
	csrf := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", bytes.Repeat([]byte{0x42}, 32))
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'admin',false FROM person`, user)
	exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, sid, user, token[:], csrf[:])
	testdb.SignIn(ctx, t, h.MigrationPool(), sid)
	iPhone, mac := "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES('read-iphone','ios','iPhone','iOS','27.0')`)
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,apple_silicon) VALUES('read-mac','macos','Mac','macOS','27.0',true)`)
	for id, channel := range map[string]string{iPhone: "read-iphone", mac: "read-mac"} {
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,true,'topic','magic','aa',1)`, id, channel)
		exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, id)
	}
	service, err := deviceread.NewService(h.ApplicationPool(), deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	service.WithEnrolmentRuntime(true, true).WithDestructiveRuntime(true)
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := MountMDMDeviceRoutes(router, MDMDeviceRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool()), Service: service, ExpectedOrigin: "https://console.example.test", ResponseBytes: limits.ResponseBytes, Limits: limits}); err != nil {
		t.Fatal(err)
	}
	actions := func(id string) map[string]deviceread.EnrolmentAction {
		t.Helper()
		response := httptest.NewRecorder()
		router.ServeHTTP(response, mdmDeviceRouteRequest(http.MethodGet, "/api/v1/mdm/enrolments/"+id))
		var detail deviceread.EnrolmentDetail
		if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &detail) != nil {
			t.Fatalf("detail=%d %s", response.Code, response.Body)
		}
		out := map[string]deviceread.EnrolmentAction{}
		for _, action := range detail.Actions {
			out[action.Action] = action
		}
		return out
	}
	// Admin: Lock and Erase available on both; ClearPasscode listed only for
	// the iPhone and unavailable until an UnlockToken is escrowed.
	got := actions(iPhone)
	if !got["lock"].Available || !got["erase"].Available || got["clear-passcode"].Available || got["clear-passcode"].Reason == nil {
		t.Fatalf("iPhone actions=%+v", got)
	}
	got = actions(mac)
	if _, listed := got["clear-passcode"]; listed || !got["lock"].Available || !got["erase"].Available {
		t.Fatalf("Mac actions=%+v", got)
	}
	assertRTSReadback := func(id, want string) {
		t.Helper()
		item, listed := actions(id)["return-to-service"]
		if !listed || item.Available || item.Reason == nil || !strings.Contains(*item.Reason, want) {
			t.Fatalf("Return to Service readback = %+v, want disabled with reason containing %q", item, want)
		}
	}
	assertRTSReadback(mac, "Only an iPhone or iPad")
	assertRTSReadback(iPhone, "A direct MDM enrolment profile is required")
	exec(`UPDATE mdm_enrolments SET ade=true WHERE id=$1`, iPhone)
	assertRTSReadback(iPhone, "Automated Device Enrollment alone does not confirm")
	exec(`UPDATE mdm_enrolments SET ade=false, supervised=NULL WHERE id=$1`, iPhone)
	assertRTSReadback(iPhone, "requires confirmed supervision")
	exec(`UPDATE mdm_enrolments SET supervised=false WHERE id=$1`, iPhone)
	assertRTSReadback(iPhone, "requires confirmed supervision")
	exec(`UPDATE mdm_enrolments SET supervised=true WHERE id=$1`, iPhone)
	exec(`UPDATE mdm_devices SET os_version='16.7' WHERE device_channel_id='read-iphone'`)
	assertRTSReadback(iPhone, "The reported OS version does not support Return to Service")
	exec(`UPDATE mdm_devices SET os_version='17.0', model_family='iPad', shared_ipad=true WHERE device_channel_id='read-iphone'`)
	assertRTSReadback(iPhone, "Shared iPad does not permit")
	exec(`UPDATE mdm_devices SET shared_ipad=false WHERE device_channel_id='read-iphone'`)
	exec(`UPDATE mdm_enrolments SET enrolment_type='user-enrollment-device', supervised=false WHERE id=$1`, iPhone)
	assertRTSReadback(iPhone, "User Enrollment does not permit")
	exec(`UPDATE mdm_enrolments SET enrolment_type='device', supervised=true WHERE id=$1`, iPhone)
	assertRTSReadback(iPhone, "A direct MDM enrolment profile is required")
	exec(`DELETE FROM mdm_issued_access_rights WHERE enrolment_id=$1`, iPhone)
	assertRTSReadback(iPhone, "Issued access rights do not permit erase")
	var commands, queue, destructiveAudits int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT
		(SELECT count(*) FROM mdm_commands),
		(SELECT count(*) FROM mdm_enrolment_queue),
		(SELECT count(*) FROM audit_events WHERE event_type='mdm.destructive-command.requested')`).Scan(&commands, &queue, &destructiveAudits); err != nil {
		t.Fatal(err)
	}
	if commands != 0 || queue != 0 || destructiveAudits != 0 {
		t.Fatalf("readback left commands=%d queue=%d destructive audits=%d", commands, queue, destructiveAudits)
	}

	exec(`UPDATE mdm_devices SET os_version='26.4' WHERE device_channel_id='read-mac'`)
	if got = actions(mac); got["lock"].Available || got["lock"].Reason == nil {
		t.Fatalf("macOS 26 Lock=%+v", got["lock"])
	}
	// For Operator and Auditor the destructive actions are absent, not merely disabled.
	for _, role := range []string{"operator", "auditor"} {
		exec(`UPDATE access_assignments SET role=$2 WHERE user_id=$1`, user, role)
		assertRTSReadback(iPhone, "Device erase permission is required")
		for _, id := range []string{iPhone, mac} {
			got = actions(id)
			for _, action := range []string{"lock", "erase", "clear-passcode"} {
				if _, listed := got[action]; listed {
					t.Fatalf("%s sees %s on %s", role, action, id)
				}
			}
			if _, listed := got["inventory"]; !listed {
				t.Fatalf("%s lost the ordinary actions", role)
			}
		}
	}
}

// The enrolment detail decides Lock and Erase availability with the same
// session facts the destructive service's fresh-capability check uses: a
// session that has ended sees no destructive action at all, and a live one is
// offered exactly what auth.RequireFreshSessionCapability would grant it, or
// would grant once the person confirms in place.
func TestMDMEnrolmentDestructiveActionsFollowSessionAuthority(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	h := startMDMDeclarationSyncHarness(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	enrolment := "33333333-3333-4333-8333-333333333333"
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES('authority-iphone','ios','iPhone','iOS','27.0')`)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES($1,'authority-iphone','authority-iphone','device',true,true,'topic','magic','aa',1)`, enrolment)
	exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment)
	session := func(role string, revoked bool) auth.Session {
		t.Helper()
		user, sid := uuid.New(), uuid.New()
		exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, user, role)
		token := profileRemovalHTTPDigest("authority-token", sid[:])
		csrf := profileRemovalHTTPDigest("authority-csrf", sid[:])
		exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, sid, user, token[:], csrf[:])
		testdb.SignIn(ctx, t, h.MigrationPool(), sid)
		if revoked {
			exec(`UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, sid)
		}
		return auth.Session{ID: sid.String(), UserID: user.String(), Scope: auth.GeneralSession}
	}
	service, err := deviceread.NewService(h.ApplicationPool(), deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	service.WithEnrolmentRuntime(true, true).WithDestructiveRuntime(true)
	actions := func(s auth.Session) map[string]deviceread.EnrolmentAction {
		t.Helper()
		detail, err := service.Enrolment(ctx, s, enrolment)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]deviceread.EnrolmentAction{}
		for _, action := range detail.Actions {
			out[action.Action] = action
		}
		return out
	}
	authority := func(s auth.Session) bool {
		t.Helper()
		tx, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		var now time.Time
		if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			t.Fatal(err)
		}
		return auth.RequireFreshSessionCapability(ctx, tx, uuid.MustParse(s.UserID), uuid.MustParse(s.ID), now, authz.DeviceDestructive) == nil
	}
	const (
		aged          = `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1`
		endIdentity   = `UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp() WHERE id=(SELECT oidc_identity_id FROM sessions WHERE id=$1)`
		endConnection = `UPDATE oidc_connections SET state='disabled',disabled_at=clock_timestamp() WHERE id=(SELECT i.connection_id FROM oidc_identities i JOIN sessions s ON s.oidc_identity_id=i.id WHERE s.id=$1)`
	)
	for _, tc := range []struct {
		name    string
		role    string
		revoked bool
		mutate  string
		// ended: the session, its identity or its connection has ended.
		ended bool
		want  bool
		// stepUp: authority refuses only for the proof's age, and the action is
		// still offered so the console confirms it in place (#1550).
		stepUp bool
	}{
		{name: "fresh operator", role: "operator"},
		{name: "fresh auditor", role: "auditor"},
		{name: "fresh admin", role: "admin", want: true},
		{name: "fresh owner", role: "owner", want: true},
		{name: "stale admin", role: "admin", mutate: aged, stepUp: true},
		{name: "stale owner", role: "owner", mutate: aged, stepUp: true},
		{name: "admin with an inactive identity", role: "admin", mutate: endIdentity, ended: true},
		{name: "revoked admin", role: "admin", revoked: true, ended: true},
		// Last: it disables the test's only OIDC connection.
		{name: "admin on a disabled connection", role: "admin", mutate: endConnection, ended: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := session(tc.role, tc.revoked)
			if tc.mutate != "" {
				exec(tc.mutate, s.ID)
			}
			if tc.ended {
				// The fleet read itself refuses a session that ended or whose
				// provider authority did, before any action is computed (#1668).
				if _, err := service.Enrolment(ctx, s, enrolment); !errors.Is(err, deviceread.ErrForbidden) {
					t.Fatalf("ended session read err=%v", err)
				}
				if authority(s) {
					t.Fatal("ended session holds destructive authority")
				}
				return
			}
			got, granted := actions(s), authority(s)
			if granted != tc.want {
				t.Fatalf("authority grants %t, want %t", granted, tc.want)
			}
			holds := authz.Allows(authz.Role(tc.role), authz.DeviceDestructive)
			for _, action := range []string{"lock", "erase", "clear-passcode"} {
				item, listed := got[action]
				if listed != holds {
					t.Fatalf("%s listed=%t, role holds device.destructive=%t", action, listed, holds)
				}
				if !listed {
					continue
				}
				// No UnlockToken is escrowed, so clear-passcode is never
				// available; its reason still says whether authority was the
				// refusal.
				const authRefusal = "Fresh credential-backed authentication is required."
				if tc.stepUp {
					if item.Reason != nil && *item.Reason == authRefusal || action != "clear-passcode" && !item.Available {
						t.Fatalf("%s for a step-up session=%+v, want offered for an in-place confirmation", action, item)
					}
					continue
				}
				if !granted && (item.Reason == nil || *item.Reason != authRefusal) {
					t.Fatalf("%s authority refusal=%v, want %q", action, item.Reason, authRefusal)
				}
				available := item.Available
				if action == "clear-passcode" {
					available = item.Reason != nil && *item.Reason != authRefusal
				}
				if available != granted {
					reason := ""
					if item.Reason != nil {
						reason = *item.Reason
					}
					t.Fatalf("%s available=%t reason=%q, authority grants %t", action, available, reason, granted)
				}
			}
		})
	}
}
