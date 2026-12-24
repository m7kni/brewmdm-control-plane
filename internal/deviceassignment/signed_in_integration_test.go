package deviceassignment

import (
	"errors"
	"testing"

	"github.com/google/uuid"
)

// A person who signed in to enrol is a verified holder even where the directory
// has not provisioned them, and never once their account, identity or directory
// record is not active. Nothing but an enrolment may claim it (#1574).
func TestASignedInPersonIsAVerifiedHolderWhileActive(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	signedIn := func(subject string) (user, identity string) {
		user, identity = uuid.NewString(), uuid.NewString()
		f.exec(`INSERT INTO users(id,role,state) VALUES($1,NULL,'active')`, user)
		f.exec(`INSERT INTO oidc_identities(id,connection_id,issuer,subject,user_id) SELECT $1,id,issuer,$2,$3 FROM oidc_connections`, identity, subject, user)
		return user, identity
	}
	input := func(subject, identity string) Input {
		return Input{DeviceID: f.device(), Source: SourceEnrolment, EnrolmentID: uuid.NewString(), Provider: testIssuer, SubjectID: subject, SignInIdentityID: uuid.MustParse(identity)}
	}
	_, activeID := signedIn("active")
	result, err := f.assign(input("active", activeID))
	if err != nil || !result.Assignment.Verified || result.Assignment.Source != SourceEnrolment {
		t.Fatalf("active person = %#v, %v", result, err)
	}
	var pinned string
	if err := f.harness.ApplicationPool().QueryRow(f.ctx, `SELECT oidc_identity_id::text FROM device_directory_assignments WHERE id=$1`, result.Assignment.ID).Scan(&pinned); err != nil || pinned != activeID {
		t.Fatal("the enrolment did not pin the exact signed-in identity")
	}
	without := input("active", activeID)
	without.SignInIdentityID = uuid.Nil
	if _, err := f.assign(without); !errors.Is(err, ErrUnresolved) {
		t.Errorf("the same person without a sign-in = %v, want unresolved", err)
	}
	disabled, disabledID := signedIn("disabled")
	if _, err := f.harness.AdminPool().Exec(f.ctx, `UPDATE users SET state='disabled' WHERE id=$1`, disabled); err != nil {
		t.Fatal(err)
	}
	deprovisioned, identity := signedIn("deprovisioned")
	f.exec(`INSERT INTO scim_identities(id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at,deactivated_at) VALUES($1,'x','x',$2,$3,$4,'deprovisioned',false,clock_timestamp(),clock_timestamp(),clock_timestamp())`, uuid.NewString(), deprovisioned, identity, testIssuer)
	for subject, id := range map[string]string{"disabled": disabledID, "deprovisioned": identity, "stranger": uuid.NewString()} {
		if _, err := f.assign(input(subject, id)); !errors.Is(err, ErrUnresolved) {
			t.Errorf("%s = %v, want unresolved", subject, err)
		}
	}
	manual := operator(f, f.device())
	manual.Provider, manual.SubjectID, manual.SignInIdentityID = testIssuer, "active", uuid.MustParse(activeID)
	if _, err := f.assign(manual); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("an operator claiming a sign-in = %v, want invalid", err)
	}
}
