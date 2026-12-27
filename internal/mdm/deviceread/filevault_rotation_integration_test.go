package deviceread

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

func TestDeviceFileVaultRotationMetadataIsReadOnlyAndUsesPersistedAuthority(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := startDeviceReadHarness(t)
	user, sid := seedDeviceReadSession(ctx, t, h)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	device := seedLockDevice(ctx, t, h, user, lockDeviceSeed{platform: "macos", family: "Mac", system: "macOS", version: "27.0", appleSilicon: lockBool(true), supervised: lockBool(true), enabled: true})
	channel := "lock-state-" + device.String()
	exec(`UPDATE mdm_agent_device_correlations SET status='verified',confidence='verified' WHERE device_channel_id=$1`, channel)
	var enrolment uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT id FROM mdm_enrolments WHERE device_channel_id=$1`, channel).Scan(&enrolment); err != nil {
		t.Fatal(err)
	}
	profile, assignment, document, revision, command, key, escrow := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	raw := []byte("synthetic FileVault profile")
	digest := sha256.Sum256(raw)
	exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment)
	exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source) VALUES($1,'com.example.filevault',$2,'FileVault',$3,$4,ARRAY['com.apple.security.FDERecoveryKeyEscrow'],'editor_filevault')`, profile, uuid.New(), raw, digest[:])
	exec(`INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,effective_profile_id,desired_present,desired_route,effective_route,route_reason,route_input_digest,generation,transition_state) VALUES($1,$2,'com.example.filevault',$3,$3,true,'imperative','imperative','imperative_below_product_floor',$4,1,'effective')`, assignment, enrolment, profile, make([]byte, 32))
	exec(`INSERT INTO mdm_profile_documents(id,enrolment_id,assignment_id,profile_identifier,profile_uuid,payload_uuid,editor_kind) VALUES($1,$2,$3,'com.example.filevault',$4,$5,'filevault')`, document, enrolment, assignment, uuid.New(), uuid.New())
	exec(`INSERT INTO mdm_profile_document_revisions(id,document_id,profile_id,canonical_payload,editor_kind) VALUES($1,$2,$3,'{"mode":"escrow_only","location":"IT"}','filevault')`, revision, document, profile)
	exec(`UPDATE mdm_profile_documents SET current_revision_id=$2 WHERE id=$1`, document, revision)
	exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'SecurityInfo',$3,clock_timestamp()+interval '1 hour')`, command, uuid.NewString(), []byte("synthetic"))
	for _, path := range []string{"SecurityInfo/SecurityInfo/FDE_Enabled", "SecurityInfo/SecurityInfo/FDE_HasPersonalRecoveryKey"} {
		exec(`INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at) VALUES($1,$2,'SecurityInfo',$3,'true',clock_timestamp())`, enrolment, command, path)
	}
	// Opaque fixture bytes only; the read must not open or return ciphertext.
	exec(`INSERT INTO mdm_filevault_escrow_keys(id,epoch,state,certificate_der,certificate_digest,dek_generation,aad_version,key_nonce,key_ciphertext,key_tag) VALUES($1,1,'active',decode('01','hex'),$2,1,1,$3,decode('01','hex'),$4)`, key, make([]byte, 32), make([]byte, 12), make([]byte, 16))
	exec(`INSERT INTO mdm_filevault_prk_escrow(id,device_channel_id,enrolment_id,prk_generation,source,source_command_id,recipient_key_id,cms_digest,dek_generation,aad_version,nonce,ciphertext,tag,state,accepted_at,last_confirmed_at,last_confirmed_command_id,last_confirmed_enrolment_id) VALUES($1,$2,$3,1,'security_info',$4,$5,$6,1,1,$7,decode('01','hex'),$8,'current',clock_timestamp(),clock_timestamp(),$4,$3)`, escrow, channel, enrolment, command, key, make([]byte, 32), make([]byte, 12), make([]byte, 16))
	exec(`INSERT INTO mdm_filevault_status(device_channel_id,enrolment_id,state,current_escrow_id) VALUES($1,$2,'escrowed_verified',$3)`, channel, enrolment, escrow)
	service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	session := auth.Session{ID: sid.String(), UserID: user.String(), Scope: auth.GeneralSession}
	read := func(enabled bool) *FileVaultRotation {
		t.Helper()
		got, err := service.DeviceWithFileVaultRotation(ctx, session, device.String(), enabled)
		if err != nil {
			t.Fatal(err)
		}
		return got.MDM.FileVaultRotation
	}
	if got := read(false); got != nil {
		t.Fatalf("off runtime advertised action: %+v", got)
	}
	if got := read(true); got == nil || !got.Available || got.DeviceChannelID != channel || got.Reason != nil {
		t.Fatalf("eligible Owner action: %+v", got)
	}
	for _, tc := range []struct {
		name, change, restore string
		hidden                bool
	}{
		{"non-Owner", `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, `UPDATE access_assignments SET role='owner' WHERE user_id=$1`, true},
		// Rotation is step-up (#1550), but the console confirms the proof in
		// place when the action is chosen, so the offer does not depend on its
		// age.
		{"missing issued right", `UPDATE mdm_issued_access_rights SET rights_mask=0`, `UPDATE mdm_issued_access_rights SET rights_mask=8191`, false},
		{"open anomaly", `UPDATE mdm_filevault_status SET anomaly_open=true`, `UPDATE mdm_filevault_status SET anomaly_open=false`, false},
		{"inactive enrolment", `UPDATE mdm_enrolments SET checked_out=true`, `UPDATE mdm_enrolments SET checked_out=false`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.hidden {
				exec(tc.change, user)
			} else {
				exec(tc.change)
			}
			got := read(true)
			if tc.hidden {
				if got != nil {
					t.Errorf("advertised forbidden action: %+v", got)
				}
			} else if got == nil || got.Available || got.Reason == nil || *got.Reason == "" {
				t.Errorf("missing disabled reason: %+v", got)
			}
			if tc.hidden {
				exec(tc.restore, user)
			} else {
				exec(tc.restore)
			}
		})
	}
	// A session whose identity ended reads nothing, this offer included.
	exec(`UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp() WHERE user_id=$1`, user)
	if _, err := service.DeviceWithFileVaultRotation(ctx, session, device.String(), true); !errors.Is(err, ErrForbidden) {
		t.Fatalf("read with an inactive identity = %v, want forbidden", err)
	}
	exec(`UPDATE oidc_identities SET state='active',disabled_at=NULL WHERE user_id=$1`, user)
	rotation, rotationCommand := uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'RotateFileVaultKey',$3,clock_timestamp()+interval '1 hour')`, rotationCommand, uuid.NewString(), []byte("BREWMDM-SEALED:RotateFileVaultKey"))
	exec(`INSERT INTO mdm_filevault_rotations(id,device_channel_id,enrolment_id,from_escrow_id,from_prk_generation,reply_key_id,command_id,state,requested_by) VALUES($1,$2,$3,$4,1,$5,$6,'queued',$7)`, rotation, channel, enrolment, escrow, key, rotationCommand, user)
	for _, state := range []string{"queued", "in_flight", "awaiting_confirmation", "unknown_outcome", "completed", "failed"} {
		exec(`UPDATE mdm_filevault_rotations SET state=$2 WHERE id=$1`, rotation, state)
		got := read(true)
		if got == nil || got.State == nil || *got.State != state {
			t.Fatalf("missing latest state %s: %+v", state, got)
		}
		open := state != "completed" && state != "failed"
		if got.Available == open {
			t.Errorf("state %s availability: %+v", state, got)
		}
	}
	var queues, audits int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_enrolment_queue),(SELECT count(*) FROM audit_events WHERE event_type='mdm.filevault.rotation-requested')`).Scan(&queues, &audits); err != nil || queues != 0 || audits != 0 {
		t.Fatalf("read caused rotation effects: queues=%d audits=%d err=%v", queues, audits, err)
	}
}
