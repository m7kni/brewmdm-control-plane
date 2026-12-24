package deviceread

import (
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Enrolment detail reports the current management identity's expiry and
// renewal state across the shipped window, an Owner-saved window, queued and
// failed renewal attempts, missing templates, and expiry (#2876 AC3).
func TestEnrolmentDetailIdentityRenewalStatesAndSavedWindow(t *testing.T) {
	t.Parallel()
	h := startDeviceReadHarness(t)
	ctx := t.Context()
	admin := resolutionSession(t, h, "admin")
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, query, args...); err != nil {
			t.Fatalf("%v: %s", err, query)
		}
	}

	const channel = "identity-renewal-detail-channel"
	enrolment := uuid.New()
	lineage := sha256.Sum256([]byte("synthetic-renewal-detail-lineage"))
	certDigest := sha256.Sum256([]byte("synthetic-renewal-detail-cert"))

	exec(`INSERT INTO mdm_scep_challenges(digest,expires_at,consumed_at) VALUES($1,clock_timestamp()+interval '15 minutes',clock_timestamp())`, lineage[:])
	exec(`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask,issued_at) VALUES($1,8191,clock_timestamp())`, lineage[:])
	exec(`INSERT INTO mdm_devices(device_channel_id,serial_number,model_identifier,operating_system,os_version) VALUES($1,'SYNTHETIC-RENEWAL','Mac1','macOS','27.0')`, channel)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,$2,$2,'device','com.apple.mgmt.test','magic','00',true,1)`, enrolment, channel)
	exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment)

	var expiresAt time.Time
	if err := h.MigrationPool().QueryRow(ctx, `INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,device_channel_id)
 VALUES($1,$2,clock_timestamp()+interval '120 days',$3) RETURNING expires_at`, certDigest[:], []byte("synthetic-renewal-detail-cert"), channel).Scan(&expiresAt); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, certDigest[:], lineage[:])
	exec(`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, channel, certDigest[:])

	service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	expectState := func(stage, wantState string, wantExpiry time.Time) {
		t.Helper()
		detail, err := service.Enrolment(ctx, admin, enrolment.String())
		if err != nil {
			t.Fatalf("%s: Enrolment returned %v", stage, err)
		}
		if detail.Identity == nil {
			t.Fatalf("%s: detail.Identity is nil, want %q", stage, wantState)
		}
		if detail.Identity.State != wantState || !detail.Identity.ExpiresAt.Equal(wantExpiry) {
			t.Fatalf("%s: identity = {state:%q expiresAt:%v}, want {state:%q expiresAt:%v}", stage, detail.Identity.State, detail.Identity.ExpiresAt, wantState, wantExpiry)
		}
	}

	generation := uuid.New()
	exec(`UPDATE mdm_devices SET authentication_generation=$1 WHERE device_channel_id=$2`, generation, channel)
	exec(`INSERT INTO mdm_enrolment_refusals(enrolment_id, authentication_generation, reason) VALUES($1,$2,'certificate')`, enrolment, generation)
	checkWarning := func(want string) {
		t.Helper()
		detail, err := service.Enrolment(ctx, admin, enrolment.String())
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(detail)
		if err != nil {
			t.Fatal(err)
		}
		var wire struct {
			Warning string `json:"checkInWarning"`
		}
		if err := json.Unmarshal(raw, &wire); err != nil || wire.Warning != want {
			t.Fatalf("check-in warning %q, want %q: %v", wire.Warning, want, err)
		}
	}
	checkWarning("certificate")
	exec(`UPDATE mdm_devices SET authentication_generation=$1 WHERE device_channel_id=$2`, uuid.New(), channel)
	checkWarning("")
	// 120-day identity is outside the shipped 90-day window.
	expectState("shipped 90-day window", "current", expiresAt)

	// Widening the Owner setting to 180 days brings the 120-day identity inside
	// the window; without a stored renewal template it reports unavailable.
	exec(`INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at)
 VALUES('mdm.enrolment.identityRenewalDays',to_jsonb(180::integer),1,$1,$2,clock_timestamp())`, uuid.MustParse(admin.UserID), uuid.MustParse(admin.ID))
	expectState("saved 180-day window without template", "unavailable", expiresAt)

	// Retaining the renewal profile template makes the identity due.
	exec(`INSERT INTO mdm_identity_renewal_profiles(lineage_sha256,template) VALUES($1,$2)`, lineage[:], []byte("synthetic-renewal-template"))
	expectState("saved 180-day window with template", "due", expiresAt)

	// An unexpired queued renewal command reports pending.
	firstCmd, firstQueue := uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'InstallProfile',$3,clock_timestamp()+interval '24 hours')`, firstCmd, firstCmd.String(), []byte("BREWMDM-SEALED:InstallProfile"))
	exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,1,'queued')`, firstQueue, enrolment, firstCmd)
	exec(`INSERT INTO mdm_identity_renewal_attempts(enrolment_id,command_id,predecessor_sha256,created_at) VALUES($1,$2,$3,clock_timestamp()-interval '1 day')`, enrolment, firstCmd, certDigest[:])
	expectState("queued renewal attempt", "pending", expiresAt)

	// A failed renewal command reports failed.
	exec(`UPDATE mdm_enrolment_queue SET state='failed' WHERE id=$1`, firstQueue)
	expectState("failed renewal attempt", "failed", expiresAt)

	// The accepted retry is pending until the device adopts it. An older
	// failed attempt must not mask this retry.
	secondCmd, secondQueue := uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'InstallProfile',$3,clock_timestamp()+interval '24 hours')`, secondCmd, secondCmd.String(), []byte("BREWMDM-SEALED:InstallProfile"))
	exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,2,'acknowledged')`, secondQueue, enrolment, secondCmd)
	exec(`INSERT INTO mdm_identity_renewal_attempts(enrolment_id,command_id,predecessor_sha256,created_at) VALUES($1,$2,$3,clock_timestamp())`, enrolment, secondCmd, certDigest[:])
	expectState("acknowledged retry after a failed attempt", "pending", expiresAt)

	// A shorter window affects future scheduling, not the attempt already
	// in progress. Its deadline and failure are still shown on the record.
	exec(`UPDATE runtime_settings SET value=to_jsonb(30::integer),revision=revision+1 WHERE key='mdm.enrolment.identityRenewalDays'`)
	expectState("acknowledged retry after narrowing the window", "pending", expiresAt)
	exec(`UPDATE mdm_commands SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, secondCmd)
	expectState("timed-out retry outside the new window", "failed", expiresAt)

	// The record names the CA that signed the identity.
	issuerOf := func() EnrolmentIdentityIssuer {
		t.Helper()
		detail, err := service.Enrolment(ctx, admin, enrolment.String())
		if err != nil || detail.Identity == nil {
			t.Fatalf("Enrolment = %+v, %v", detail.Identity, err)
		}
		return detail.Identity.Issuer
	}
	if got := issuerOf(); got != (EnrolmentIdentityIssuer{Kind: "built-in"}) {
		t.Fatalf("issuer of a built-in identity = %+v", got)
	}

	// A CA of the operator's own may issue for less than the renewal window.
	// Its identity is due from halfway, not from the day it was issued.
	issuer := uuid.New()
	exec(`INSERT INTO mdm_enrolment_issuers(id,kind,state,display_name,url_scheme,url_host,connection_dek_generation,connection_aad_version,connection_nonce,connection_ciphertext,connection_tag,
 trust_anchor_der,trust_anchor_sha256,trust_not_after,saved_by_user_id,saved_at,activated_by_user_id,activated_at)
 VALUES($1,'external-scep','active','Corporate device CA','https','ca.example.test',1,1,decode(repeat('00',12),'hex'),'\x01',decode(repeat('00',16),'hex'),
 '\x01',decode(repeat('00',32),'hex'),clock_timestamp()+interval '5 years',$2,clock_timestamp(),$2,clock_timestamp())`, issuer, uuid.MustParse(admin.UserID))
	exec(`DELETE FROM mdm_identity_renewal_attempts WHERE enrolment_id=$1`, enrolment)
	short := func(issuedDaysAgo, remainingDays int) time.Time {
		t.Helper()
		var expiry time.Time
		if err := h.MigrationPool().QueryRow(ctx, `UPDATE mdm_scep_identities SET issuer_id=$2,issued_at=clock_timestamp()-make_interval(days=>$3),expires_at=clock_timestamp()+make_interval(days=>$4) WHERE certificate_sha256=$1 RETURNING expires_at`,
			certDigest[:], issuer, issuedDaysAgo, remainingDays).Scan(&expiry); err != nil {
			t.Fatal(err)
		}
		return expiry
	}
	expectState("fresh external identity shorter than the window", "current", short(5, 20))
	if got := issuerOf(); got != (EnrolmentIdentityIssuer{Kind: "external", ID: issuer.String(), Name: "Corporate device CA"}) {
		t.Fatalf("issuer of an external identity = %+v", got)
	}
	expectState("external identity past half its life", "due", short(15, 10))

	// An identity past its NotAfter reports expired.
	var expiredAt time.Time
	if err := h.MigrationPool().QueryRow(ctx, `UPDATE mdm_scep_identities SET expires_at=clock_timestamp()-interval '1 minute' WHERE certificate_sha256=$1 RETURNING expires_at`, certDigest[:]).Scan(&expiredAt); err != nil {
		t.Fatal(err)
	}
	expectState("expired identity", "expired", expiredAt)
}
