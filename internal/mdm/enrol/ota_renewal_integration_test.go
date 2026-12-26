package enrol

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
)

// An attested identity renews at the built-in CA over ACME, also while an
// operator's own CA is active.
func TestOTAReplacementKeepsEnrolmentAndRenewsACME(t *testing.T) {
	t.Run("no external issuer", func(t *testing.T) { testOTAReplacementRenewsACME(t, false) })
	t.Run("an external issuer active", func(t *testing.T) { testOTAReplacementRenewsACME(t, true) })
}

func testOTAReplacementRenewsACME(t *testing.T, externalIssuer bool) {
	t.Helper()
	f := newIdentityFixture(t)
	ctx := f.ctx
	service := renewalCheckin(t, f)
	renewal := NewIdentityRenewal(f.pool, &f.authority, &issuerTestSigner{authority: f.authority}, nil)
	queue := command.NewPostgresQueue(f.pool).WithRequireIssuedIdentity(true).WithSecretMaterialiser(renewal)
	channel := mdm.Enrollment{UDID: "ota-test-device"}
	first, installed := issueRenewalFixtureWithRights(t, f, time.Hour, true, AccessRights)
	authenticateRenewalTestIdentity(ctx, t, service, first, channel)
	tokenUpdateRenewalTestIdentity(ctx, t, service, first, channel)
	id, err := queue.ResolveEnrolment(ctx, first, &channel)
	if err != nil {
		t.Fatal(err)
	}
	var profile struct {
		PayloadUUID    string
		PayloadContent []struct{ PayloadUUID string }
	}
	if err := plist.Unmarshal(installed.Payload, &profile); err != nil || len(profile.PayloadContent) != 2 {
		t.Fatal("initial profile", err)
	}
	predecessor := sha256.Sum256(first.Raw)
	digest := sha256.Sum256(installed.Signed)
	if _, err = f.pool.Exec(ctx, `WITH actor AS (INSERT INTO users(id,state) VALUES(gen_random_uuid(),'active') RETURNING id), assigned AS (INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM actor)
 INSERT INTO mdm_profile_issuance_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,challenge_sha256,profile_uuid,mdm_uuid,scep_uuid,profile_sha256,access_rights,issued_at,expires_at)
 SELECT gen_random_uuid(),$1,actor.id,$1,p.challenge_sha256,$2,$3,$4,$1,8191,now(),now()+interval '15 minutes' FROM actor CROSS JOIN mdm_issued_profile_identities p WHERE p.certificate_sha256=$5`, digest[:], profile.PayloadUUID, profile.PayloadContent[1].PayloadUUID, profile.PayloadContent[0].PayloadUUID, predecessor[:]); err != nil {
		t.Fatal(err)
	}
	if _, err = f.pool.Exec(ctx, `UPDATE mdm_devices SET serial_number='SERIAL',apple_silicon=true WHERE device_channel_id=$1`, channel.UDID); err != nil {
		t.Fatal(err)
	}
	// Unlike the installation-only fixture, this downloaded profile grants
	// device queries. Its first TokenUpdate queues the bootstrap inventory poll.
	info, err := queue.ReportAndNextWithCertificate(ctx, id, first, &channel, command.Result{Status: "Idle"})
	if err != nil || info.Command == nil || info.Command.RequestType != "DeviceInformation" {
		t.Fatalf("expected enrolment DeviceInformation: %v", err)
	}
	answer, err := plist.Marshal(map[string]any{
		"UDID": channel.UDID, "CommandUUID": info.Command.UUID, "Status": "Acknowledged",
		"QueryResponses": map[string]any{"ProductName": "Mac15,6", "OSVersion": "26.0", "IsSupervised": false},
	})
	if err != nil {
		t.Fatal(err)
	}
	idle, err := queue.ReportAndNextWithCertificate(ctx, id, first, &channel, command.Result{CommandUUID: info.Command.UUID, Status: "Acknowledged", Raw: answer})
	if err != nil || idle.Command != nil {
		t.Fatalf("expected idle after enrolment inventory: %v", err)
	}
	revision := otaRevision(predecessor[:])
	// Only the fixture owner may seed the ADE projection. Both requests use the application role.
	setADE := func(ade bool) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET ade=$2 WHERE id=$1`, id, ade); err != nil {
			t.Fatal(err)
		}
	}
	setADE(true)
	if err := pgx.BeginFunc(ctx, f.pool, func(tx pgx.Tx) error {
		if got, err := ACMEReplacementRevision(ctx, tx, id); err != nil || got != "" {
			t.Fatalf("offered ADE migration: %v", err)
		}
		if err := QueueACMEReplacement(ctx, tx, id, uuid.New(), revision); !errors.Is(err, ErrReplacementRefused) {
			t.Fatalf("ADE accepted: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	setADE(false)
	if err := pgx.BeginFunc(ctx, f.pool, func(tx pgx.Tx) error {
		if got, err := ACMEReplacementRevision(ctx, tx, id); err != nil || got != hex.EncodeToString(revision[:]) {
			t.Fatalf("missing OTA choice: %v", err)
		}
		return QueueACMEReplacement(ctx, tx, id, uuid.New(), revision)
	}); err != nil {
		t.Fatal(err)
	}
	offer := func(signer *x509.Certificate) (string, string) {
		t.Helper()
		reply, err := queue.ReportAndNextWithCertificate(ctx, id, signer, &channel, command.Result{Status: "Idle"})
		if err != nil || reply.Command == nil || reply.Command.RequestType != "InstallProfile" {
			t.Fatalf("expected replacement profile: %v", err)
		}
		var wire struct{ Command struct{ Payload []byte } }
		if err := plist.Unmarshal(reply.Body, &wire); err != nil {
			t.Fatal(err)
		}
		signed, err := pkcs7.Parse(wire.Command.Payload)
		if err != nil || !VerifyProfile(Profile{Signed: wire.Command.Payload, Payload: signed.Content}, f.authority.chain(), time.Now()) || CheckReplacement(installed.Payload, signed.Content) != nil {
			t.Fatal("invalid profile replacement", err)
		}
		var next struct {
			PayloadUUID    string
			PayloadContent []struct {
				PayloadType, PayloadUUID, IdentityCertificateUUID, ClientIdentifier, DirectoryURL string
				HardwareBound, Attest                                                             bool
			}
		}
		if err := plist.Unmarshal(signed.Content, &next); err != nil || next.PayloadUUID != profile.PayloadUUID || len(next.PayloadContent) != 2 {
			t.Fatal("wrong profile", err)
		}
		identity, management := next.PayloadContent[0], next.PayloadContent[1]
		if identity.PayloadType != "com.apple.security.acme" || !identity.HardwareBound || !identity.Attest || identity.DirectoryURL != "https://original-mdm.example.test/mdm/v1/acme/directory" || len(identity.ClientIdentifier) != 43 || identity.PayloadUUID != management.IdentityCertificateUUID || management.PayloadUUID != profile.PayloadContent[1].PayloadUUID || bytes.Contains(signed.Content, []byte("com.apple.security.scep")) {
			t.Fatal("wrong replacement payload")
		}
		return identity.ClientIdentifier, reply.Command.UUID
	}
	challenge, commandUUID := offer(first)
	f.authority.CertificateLifetime = 4 * time.Hour
	successor, _, _ := issueAttestedFixture(t, f, challenge)
	f.authority.CertificateLifetime = 0
	if _, err := queue.ResolveEnrolment(ctx, first, &channel); err != nil {
		t.Fatal("premature signer change", err)
	}
	authenticateRenewalTestIdentity(ctx, t, service, successor, channel)
	tokenUpdateRenewalTestIdentity(ctx, t, service, successor, channel)
	if got, err := queue.ResolveEnrolment(ctx, successor, &channel); err != nil || got != id {
		t.Fatal("lost enrolment", err)
	}
	if err := f.store.AuthorizeCertificate(ctx, successor); err == nil {
		t.Fatal("attested signer authorised for SCEP")
	}
	raw, err := plist.Marshal(map[string]string{"UDID": channel.UDID, "CommandUUID": commandUUID, "Status": "Acknowledged"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := queue.ReportAndNextWithCertificate(ctx, id, successor, &channel, command.Result{CommandUUID: commandUUID, Status: "Acknowledged", Raw: raw}); err != nil {
		t.Fatal(err)
	}
	if externalIssuer {
		// Its certificates run for a second, so it could extend nothing.
		issuer := seedActiveIssuer(t, f)
		if _, err := f.h.MigrationPool().Exec(ctx, `INSERT INTO mdm_enrolment_issuer_health(issuer_id,last_issued_at,last_issued_lifetime_seconds,consecutive_failures) VALUES($1,clock_timestamp(),1,0)`, issuer); err != nil {
			t.Fatal(err)
		}
		bindActiveIssuer(t, issuer)
	}
	if err := renewal.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if next, _ := offer(successor); next == challenge {
		t.Fatal("reused challenge")
	}
}
