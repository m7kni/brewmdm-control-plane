package deviceread

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Lock, Erase and ClearPasscode are step-up, prompted in place (#1550), so a
// day-old proof is offered them. A session whose identity or connection has
// ended reads no enrolment at all, whatever the caller's copy of the session
// says (#1668).
func TestEnrolmentOffersFollowThePersistedIdentity(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := startDeviceReadHarness(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	enrolment := uuid.New()
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES('refusal-iphone','ios','iPhone','iOS','27.0')`)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES($1,'refusal-iphone','refusal-iphone','device',true,true,'topic','magic','aa',1)`, enrolment)
	exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment)
	service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	service.WithDestructiveRuntime(true)
	for _, tc := range []struct{ name, mutation string }{
		// The connection comes last: no later case could sign in on it.
		{"inactive identity", `UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp() WHERE id=$1`},
		{"inactive connection", `UPDATE oidc_connections SET state='disabled',disabled_at=clock_timestamp() WHERE id=(SELECT connection_id FROM oidc_identities WHERE id=$1)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			user, sid := uuid.New(), uuid.New()
			exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'admin',false FROM person`, user)
			token, csrf := sha256.Sum256(sid[:]), sha256.Sum256(user[:])
			exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp()-interval '1 day',clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, sid, user, token[:], csrf[:])
			identity := testdb.SignIn(ctx, t, h.MigrationPool(), sid)
			session := auth.Session{ID: sid.String(), UserID: user.String(), Scope: auth.GeneralSession, FreshAt: time.Now()}
			detail, err := service.Enrolment(ctx, session, enrolment.String())
			if err != nil {
				t.Fatal(err)
			}
			offered := map[string]bool{}
			for _, action := range detail.Actions {
				offered[action.Action] = action.Available
			}
			// ClearPasscode also needs an escrowed unlock token, which this
			// fixture lacks, so it is listed but not available.
			if _, listed := offered["clear-passcode"]; !listed || !offered["lock"] || !offered["erase"] {
				t.Fatalf("a day-old proof is offered lock=%t erase=%t, clear-passcode listed=%t, want all", offered["lock"], offered["erase"], listed)
			}
			exec(tc.mutation, identity)
			if detail, err = service.Enrolment(ctx, session, enrolment.String()); !errors.Is(err, ErrForbidden) || len(detail.Actions) != 0 {
				t.Fatalf("read = %v with %d actions, want forbidden with none", err, len(detail.Actions))
			}
		})
	}
}
