package deviceread

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// An enrolment whose profile a person signed in for names them, through a
// renewal, until it installs another profile; and an Owner binding its agent
// makes them that device's custodian without replacing one already recorded
// (#1574 AC2).
func TestASignedInEnrolmentNamesItsPersonAndGivesItsAgentACustodian(t *testing.T) {
	t.Parallel()
	h := startDeviceReadHarness(t)
	ctx := context.Background()
	admin := resolutionSession(t, h, "admin")
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, query, args...); err != nil {
			t.Fatalf("%v: %s", err, query)
		}
	}
	const channel = "signed-in-channel"
	user, identity, enrolment := uuid.New(), uuid.New(), uuid.New()
	exec("INSERT INTO users(id,role,state) VALUES ($1,NULL,'active')", user)
	// The administrator's sign-in made the connection that issues this identity.
	exec("INSERT INTO oidc_identities(id,connection_id,issuer,subject,user_id) SELECT $1,id,issuer,'person',$2 FROM oidc_connections", identity, user)
	for _, lineage := range []string{"signed-in", "owner"} {
		exec("INSERT INTO mdm_scep_challenges(digest,expires_at) VALUES (sha256(convert_to($1,'UTF8')),clock_timestamp()+interval '15 minutes')", lineage)
		exec("INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask,issued_at) VALUES (sha256(convert_to($1,'UTF8')),8191,clock_timestamp())", lineage)
	}
	exec("INSERT INTO user_enrolment_sign_ins(id,user_id,oidc_identity_id,authority_digest,token_digest,created_at,expires_at,profile_challenge_sha256,profile_issued_at) VALUES (gen_random_uuid(),$1,$2,sha256('fixture-authority'),sha256('t'),clock_timestamp(),clock_timestamp()+interval '30 minutes',sha256('signed-in'),clock_timestamp())", user, identity)
	exec("INSERT INTO mdm_devices(device_channel_id,serial_number,model_identifier,operating_system,os_version) VALUES ($1,'SERIAL','Mac1','macOS','14.0')", channel)
	exec("INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES ($1,$2,$2,'device','topic','magic','00',true,1)", enrolment, channel)
	authenticate := func(certificate, lineage string) {
		t.Helper()
		exec("INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,device_channel_id) VALUES (sha256(convert_to($1,'UTF8')),convert_to($1,'UTF8'),clock_timestamp()+interval '1 year',$2)", certificate, channel)
		exec("INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES (sha256(convert_to($1,'UTF8')),sha256(convert_to($2,'UTF8')))", certificate, lineage)
		exec("INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES ($1,sha256(convert_to($2,'UTF8')))", channel, certificate)
	}
	service, err := NewServiceWithUserEnrolment(h.MigrationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	read := func() *EnrolmentSignedInUser {
		t.Helper()
		detail, err := service.Enrolment(ctx, admin, enrolment.String())
		if err != nil {
			t.Fatal(err)
		}
		return detail.EnrolledBy
	}
	authenticate("first", "signed-in")
	authenticate("renewed", "signed-in")
	if got := read(); got == nil || got.Provider != "https://issuer.testdb.invalid" || got.SubjectID != "person" || got.UserName != nil || got.SignedInAt.IsZero() {
		t.Fatalf("enrolled by = %+v", got)
	}

	// A bind that finds a custodian leaves it alone.
	held := resolutionAgent(t, h, admin.UserID)
	exec("INSERT INTO device_directory_assignments(id,device_id,kind,source,verified,started_at) VALUES (gen_random_uuid(),$1,'shared','manual',false,clock_timestamp())", held)
	err = pgx.BeginFunc(ctx, h.MigrationPool(), func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		return assignSignedInCustodian(ctx, tx, channel, held, now)
	})
	if err != nil {
		t.Fatal(err)
	}
	exec("UPDATE managed_endpoints SET status='revoked' WHERE id=$1", held)
	exec("DELETE FROM device_fact_heads WHERE device_id=$1", held)

	agent := resolutionAgent(t, h, admin.UserID)
	if bound, err := service.ResolveCorrelation(ctx, admin, channel, &agent, "signed-in-bind-key-0001"); err != nil || bound.Status != "verified" {
		t.Fatalf("bind = %+v, %v", bound, err)
	}
	count := func(query string, args ...any) (n int) {
		t.Helper()
		if err := h.MigrationPool().QueryRow(ctx, query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count("SELECT count(*) FROM device_directory_assignments WHERE device_id=$1 AND kind='user' AND verified AND source='enrolment' AND enrolment_id=$2 AND subject_id='person' AND ended_at IS NULL", agent, enrolment); n != 1 {
		t.Errorf("custodian of the bound agent = %d, want 1", n)
	}
	if n := count("SELECT count(*) FROM audit_events WHERE event_type='device.directory-assignment.set' AND actor_user_id=$1 AND subject_id=$2", user, agent); n != 1 {
		t.Errorf("custodian audits = %d, want 1", n)
	}
	if n := count("SELECT count(*) FROM device_directory_assignments WHERE device_id=$1 AND kind='shared' AND ended_at IS NULL", held); n != 1 {
		t.Error("an existing custodian was replaced")
	}

	// Another profile's lineage ends the claim.
	authenticate("owner-issued", "owner")
	if got := read(); got != nil {
		t.Errorf("enrolment under another profile still names %+v", got)
	}
}
