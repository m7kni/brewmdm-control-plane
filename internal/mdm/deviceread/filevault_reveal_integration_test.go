package deviceread

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The FileVault reveal locator on the enrolment record
// (docs/design/filevault-recovery-key-reveal.md, Console): derived from the
// mounted runtime, the browser session's capability and the exact
// enrolment-to-channel relation, never from escrow state.
func TestFileVaultRevealLocatorFollowsRuntimeCapabilityAndChannel(t *testing.T) {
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
	device := func(channel, platform, family, system string) {
		exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES($1,$2,$3,$4,'27.0')`, channel, platform, family, system)
	}
	enrolment := func(channel string, enabled, checkedOut bool) uuid.UUID {
		id := uuid.New()
		if enabled {
			exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,checked_out,supervised,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,$3,true,'topic','magic','aa',1)`, id, channel, checkedOut)
		} else {
			exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,checked_out,supervised,token_update_tally) VALUES($1,$2,$2,'device',false,$3,true,0)`, id, channel, checkedOut)
		}
		return id
	}
	const macChannel, phoneChannel, idleChannel, disabledChannel = "filevault-locator-mac", "filevault-locator-iphone", "filevault-locator-checked-out", "filevault-locator-disabled"
	device(macChannel, "macos", "Mac", "macOS")
	device(phoneChannel, "ios", "iPhone", "iOS")
	device(idleChannel, "macos", "Mac", "macOS")
	device(disabledChannel, "macos", "Mac", "macOS")
	current := enrolment(macChannel, true, false)
	phone := enrolment(phoneChannel, true, false)
	// A checked-out or disabled Mac enrolment is not the channel's current
	// enrolment: the reveal would refuse it, so its record offers none.
	checkedOut := enrolment(idleChannel, false, true)
	disabled := enrolment(disabledChannel, false, false)

	service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	// One general browser session per role; the expectation comes from the
	// role's capability set, never from its name.
	sessions := map[string]auth.Session{}
	for _, role := range []string{"owner", "admin", "operator", "auditor"} {
		user, sid := uuid.New(), uuid.New()
		token, csrf := sha256.Sum256(sid[:]), sha256.Sum256(user[:])
		exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, user, role)
		exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, sid, user, token[:], csrf[:])
		testdb.SignIn(ctx, t, h.MigrationPool(), sid)
		sessions[role] = auth.Session{ID: sid.String(), UserID: user.String(), Scope: auth.GeneralSession}
	}
	read := func(session auth.Session, id uuid.UUID, runtime bool) EnrolmentDetail {
		t.Helper()
		detail, err := service.EnrolmentWithRuntime(ctx, session, id.String(), EnrolmentRuntime{FileVaultReveal: runtime})
		if err != nil {
			t.Fatal(err)
		}
		return detail
	}
	for _, role := range []string{"owner", "admin"} {
		detail, err := service.EnrolmentWithRuntime(ctx, sessions[role], current.String(), EnrolmentRuntime{FileVaultReveal: true, FileVaultAgentApproval: true})
		if err != nil || detail.FileVaultReveal == nil || !detail.FileVaultReveal.AgentRevealApprovalAvailable {
			t.Fatalf("%s browser approval unavailable: %v", role, err)
		}
	}
	revealers := 0
	for role, session := range sessions {
		want := authz.Allows(authz.Role(role), authz.DeviceSecretsReveal)
		got := read(session, current, true).FileVaultReveal
		switch {
		case want && (got == nil || got.DeviceChannelID != macChannel):
			t.Errorf("%s holds device-secrets.reveal but the locator is %+v", role, got)
		case !want && got != nil:
			t.Errorf("%s lacks device-secrets.reveal but the locator is %+v", role, got)
		}
		if want {
			revealers++
		}
	}
	if revealers == 0 || revealers == len(sessions) {
		t.Fatalf("the role matrix must hold both a revealer and a non-revealer, got %d of %d", revealers, len(sessions))
	}
	var revealer auth.Session
	for role, session := range sessions {
		if authz.Allows(authz.Role(role), authz.DeviceSecretsReveal) {
			revealer = session
			break
		}
	}

	// Escrow state never changes the locator: no status, an unusable status,
	// a verified escrow and an open anomaly all read the same.
	for _, custody := range []string{
		`SELECT 1`,
		`INSERT INTO mdm_filevault_status(device_channel_id,enrolment_id,state) VALUES('` + macChannel + `','` + current.String() + `','escrow_pending')`,
		`UPDATE mdm_filevault_status SET state='escrow_unusable'`,
		`UPDATE mdm_filevault_status SET state='escrowed_verified'`,
		`UPDATE mdm_filevault_status SET anomaly_open=true`,
	} {
		exec(custody)
		got := read(revealer, current, true).FileVaultReveal
		if got == nil || *got != (EnrolmentFileVaultReveal{DeviceChannelID: macChannel}) {
			t.Fatalf("after %q the locator is %+v", custody, got)
		}
	}

	for name, tc := range map[string]struct {
		session auth.Session
		id      uuid.UUID
		runtime bool
	}{
		"runtime off": {revealer, current, false},
		"iPhone":      {revealer, phone, true},
		"checked out": {revealer, checkedOut, true},
		"disabled":    {revealer, disabled, true},
	} {
		detail, err := service.EnrolmentWithRuntime(ctx, tc.session, tc.id.String(), EnrolmentRuntime{FileVaultReveal: tc.runtime})
		if err != nil {
			t.Errorf("%s: read refused: %v", name, err)
			continue
		}
		if detail.FileVaultReveal != nil {
			t.Errorf("%s: locator %+v, want none", name, detail.FileVaultReveal)
		}
		body, err := json.Marshal(detail)
		if err != nil || strings.Contains(string(body), "fileVaultReveal") {
			t.Errorf("%s: encoded detail names the locator: %v", name, err)
		}
	}
	// Enrolment (the runtime-free read) never offers it.
	if detail, err := service.Enrolment(ctx, revealer, current.String()); err != nil || detail.FileVaultReveal != nil {
		t.Fatalf("Enrolment without runtime: %+v, %v", detail.FileVaultReveal, err)
	}
	body, err := json.Marshal(read(revealer, current, true))
	if err != nil || !strings.Contains(string(body), `"fileVaultReveal":{"deviceChannelId":"`+macChannel+`"}`) {
		t.Fatalf("encoded locator: %s, %v", body, err)
	}
}
