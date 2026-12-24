package servicecert_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/google/uuid"

	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/servicecert"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

func (c *testCustody) OpenEmailIdentity(ctx context.Context, id string, sealed brewcrypto.SealedEmailIdentity) ([]byte, error) {
	return c.OpenMDMServiceCertificateChallenge(ctx, id, brewcrypto.SealedMDMServiceCertificateChallenge{Nonce: sealed.Nonce, Ciphertext: sealed.Ciphertext, Tag: sealed.Tag})
}

func TestServiceCertificateUsesOnlyLinkedDirectoryEmail(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	var logs bytes.Buffer
	f.ctx = obs.WithLogger(f.ctx, slog.New(slog.NewJSONHandler(&logs, nil)))
	const channel, account, email = "directory-mail-mac", "fixture-account", "fixture-mail-canary@example.test"
	// The Owner's sign-in made the instance's one connection.
	var issuer string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT issuer FROM oidc_connections`).Scan(&issuer); err != nil {
		t.Fatal(err)
	}
	mac := f.enrol(t, channel, "macos", "Mac", "macOS")
	user := f.enrolUser(t, channel, "user-matching", account)
	other := f.enrolUser(t, channel, "user-other", "another-account")
	endpoint, person, identity, contact := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.h.ApplicationPool().Exec(f.ctx, sql, args...); err != nil {
			t.Fatalf("seed or change directory fixture: %v", err)
		}
	}
	exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,authority_version,created_at,platform,homebrew_prefix) VALUES($1,'Fixture Mac','test','active',$2,1,clock_timestamp(),'macos','/opt/homebrew')`, endpoint, f.owner.UserID)
	exec(`INSERT INTO users(id,state) VALUES($1,'active')`, person)
	exec(`INSERT INTO oidc_identities(id,connection_id,issuer,subject,user_id) SELECT $1,id,issuer,'fixture-subject',$2 FROM oidc_connections`, identity, person)
	exec(`INSERT INTO scim_identities(id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at) VALUES($1,'fixture-subject',$2,$3,$4,$5,'fixture-subject',true,clock_timestamp(),clock_timestamp())`, uuid.New(), account, person, identity, issuer)
	sealed, err := f.custody.SealMDMServiceCertificateChallenge(f.ctx, contact.String(), []byte(email))
	if err != nil {
		t.Fatal(err)
	}
	index := sha256.Sum256([]byte("fixture-contact-index"))
	exec(`INSERT INTO user_email_identities(id,user_id,blind_index_version,blind_index,nonce,ciphertext,tag,state,source,oidc_identity_id) VALUES($1,$2,1,$3,$4,$5,$6,'verified','oidc',$7)`, contact, person, index[:], sealed.Nonce, sealed.Ciphertext, sealed.Tag, identity)
	exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'high','high','{}',$4,clock_timestamp())`, uuid.New(), channel, endpoint, make([]byte, 32))
	exec(`INSERT INTO device_directory_assignments(id,device_id,kind,provider,subject_id,source,verified,assigned_by_user_id,started_at) VALUES($1,$2,'user',$3,'fixture-subject','manual',true,$4,clock_timestamp())`, uuid.New(), endpoint, issuer, f.owner.UserID)

	settings := userSettings()
	settings.Subject = []servicecert.SubjectAttribute{{Type: "CN", Value: "{{user_email}}"}}
	settings.SubjectAltName = servicecert.SubjectAltName{RFC822Name: "{{user_email}}"}
	const slug = "linked-directory-mail"
	if _, err := f.service.Save(f.ctx, f.owner, slug, servicecert.Input{Settings: settings, Challenge: []byte(canary)}); err != nil {
		t.Fatalf("save email template: %v", err)
	}
	refuse := func(target uuid.UUID) {
		t.Helper()
		if _, err := f.service.Deliver(f.ctx, f.owner, slug, target.String(), false); !errors.Is(err, servicecert.ErrTemplateUnresolved) || f.queued(t, target) != 0 {
			t.Fatal("an ineligible or unresolved email was not refused before queueing")
		}
	}
	refuse(user) // A heuristic correlation is not enough for directory data.
	exec(`UPDATE mdm_agent_device_correlations SET status='verified',confidence='verified' WHERE device_channel_id=$1`, channel)
	refuse(other) // An unrelated local user on this same Mac does not get the email.
	if _, err := f.service.Deliver(f.ctx, f.owner, slug, user.String(), false); err != nil {
		t.Fatalf("the linked directory email did not resolve: %v", err)
	}
	scepCommandUUID, profile := f.deliver(t, user)
	scep := profile.payload(t, "com.apple.security.scep")["PayloadContent"].(map[string]any)
	if scep["Subject"].([]any)[0].([]any)[0].([]any)[1] != email || scep["SubjectAltName"].(map[string]any)["rfc822Name"] != email {
		t.Fatal("the served certificate profile did not contain the expected directory email")
	}
	f.result(t, user, scepCommandUUID, "Acknowledged")
	readback, err := f.service.List(f.ctx, f.owner)
	raw, marshalErr := json.Marshal(readback)
	if err != nil || marshalErr != nil || !bytes.Contains(raw, []byte("{{user_email}}")) || bytes.Contains(raw, []byte(email)) {
		t.Fatal("readback did not retain only the template")
	}
	if f.queued(t, mac) != 0 || strings.Contains(f.dump(t), email) || strings.Contains(logs.String(), email) {
		t.Fatal("an expanded value reached the wrong channel, storage or logs")
	}

	acmeSettings := userSettings()
	acmeSettings.Issuer = servicecert.IssuerACME
	acmeSettings.CAURL = "https://acme.example.test/directory"
	acmeSettings.KeySize = 256
	acmeSettings.KeyUsage = 1
	acmeSettings.ACME = &servicecert.ACME{KeyType: servicecert.ACMEKeyTypeEC}
	acmeSettings.Subject = []servicecert.SubjectAttribute{{Type: "CN", Value: "{{user_email}}"}}
	acmeSettings.SubjectAltName = servicecert.SubjectAltName{RFC822Name: "{{user_email}}"}
	const acmeSlug = "linked-directory-mail-acme"
	if _, err := f.service.Save(f.ctx, f.owner, acmeSlug, servicecert.Input{Settings: acmeSettings, Challenge: []byte("acme-{{user_email}}")}); err != nil {
		t.Fatalf("save ACME email template: %v", err)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, acmeSlug, other.String(), false); !errors.Is(err, servicecert.ErrTemplateUnresolved) {
		t.Fatalf("unrelated user ACME delivery = %v, want ErrTemplateUnresolved", err)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, acmeSlug, user.String(), false); err != nil {
		t.Fatalf("the linked directory email did not resolve for ACME: %v", err)
	}
	acmeCommandUUID, acme := f.deliverACME(t, user)
	if acme["ClientIdentifier"] != "acme-"+email || acme["SubjectAltName"].(map[string]any)["rfc822Name"] != email {
		t.Fatalf("delivered ACME payload did not contain the expected directory email: %v", acme)
	}
	f.result(t, user, acmeCommandUUID, "Acknowledged")
	acmeReadback, err := f.service.List(f.ctx, f.owner)
	acmeRaw, marshalErr := json.Marshal(acmeReadback)
	if err != nil || marshalErr != nil || !bytes.Contains(acmeRaw, []byte("{{user_email}}")) || bytes.Contains(acmeRaw, []byte(email)) {
		t.Fatal("ACME readback did not retain only the template")
	}
	if f.queued(t, mac) != 0 || strings.Contains(f.dump(t), email) || strings.Contains(logs.String(), email) {
		t.Fatal("an expanded ACME value reached the wrong channel, storage or logs")
	}
}
