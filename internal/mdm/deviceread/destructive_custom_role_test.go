package deviceread

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The destructive actions offered on an enrolment follow the resolved
// capability set: a stale OIDC session offers Lock, Erase and ClearPasscode
// to any principal holding device.destructive, because SSO need not be fresh for it, a custom role
// included, and to nobody without it. The Admin preset is the control.
func TestEnrolmentDestructiveActionsFollowTheResolvedCapabilitySet(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := startDeviceReadHarness(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	enrolment := uuid.New()
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES('custom-iphone','ios','iPhone','iOS','27.0')`)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES($1,'custom-iphone','custom-iphone','device',true,true,'topic','magic','aa',1)`, enrolment)
	exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment)
	service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	service.WithDestructiveRuntime(true)
	creator := uuid.New()
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'admin',false FROM person`, creator)
	const authorityRefusal = "Fresh credential-backed authentication is required."
	for _, tc := range []struct {
		name      string
		stored    []authz.Capability // nil: the Admin preset
		available bool
	}{
		{"admin preset", nil, true},
		{"custom role holding device.destructive", []authz.Capability{authz.FleetRead, authz.DeviceDestructive}, true},
		{"custom role without device.destructive", []authz.Capability{authz.FleetRead}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			user, sid := uuid.New(), uuid.New()
			if tc.stored == nil {
				exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'admin',false FROM person`, user)
			} else {
				role := uuid.New()
				name := "Responders " + role.String()[:8]
				exec(`INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at) VALUES($1,$2,1,$3,clock_timestamp(),$3,clock_timestamp())`, role, name, creator)
				for _, capability := range tc.stored {
					exec(`INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,$2)`, role, string(capability))
				}
				exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited,custom_role_id) SELECT id,'custom',false,$2 FROM person`, user, role)
			}
			token, csrf := sha256.Sum256(sid[:]), sha256.Sum256(user[:])
			exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp()-interval '1 day',clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, sid, user, token[:], csrf[:])
			testdb.SignIn(ctx, t, h.MigrationPool(), sid)
			session := auth.Session{ID: sid.String(), UserID: user.String(), Scope: auth.GeneralSession, FreshAt: time.Now()}
			detail, err := service.Enrolment(ctx, session, enrolment.String())
			if err != nil {
				t.Fatal(err)
			}
			found := 0
			for _, action := range detail.Actions {
				if action.Action != "lock" && action.Action != "erase" && action.Action != "clear-passcode" {
					continue
				}
				found++
				reason := ""
				if action.Reason != nil {
					reason = *action.Reason
				}
				// ClearPasscode also needs an escrowed unlock token, which this
				// fixture lacks; only its authority refusal is in question here.
				if action.Action == "clear-passcode" {
					if tc.available && reason == authorityRefusal {
						t.Errorf("clear-passcode refused on authority: %q", reason)
					}
					continue
				}
				if action.Available != tc.available {
					t.Errorf("%s: available=%t reason=%q, want available=%t", action.Action, action.Available, reason, tc.available)
				}
			}
			if tc.available && found != 3 {
				t.Fatalf("got %d destructive actions, want 3", found)
			}
		})
	}
}
