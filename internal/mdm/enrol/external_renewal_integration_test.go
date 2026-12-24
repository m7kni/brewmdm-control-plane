package enrol

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
)

// requireRenewalReservation checks that token is live, reserved for issuer and
// bound to the replacement of predecessor. A renewal keeps the rights of the
// enrolment it continues, so its token must have no rights row of its own.
func requireRenewalReservation(ctx context.Context, t *testing.T, pool *pgxpool.Pool, token string, predecessor [32]byte, issuer uuid.UUID) {
	t.Helper()
	digest := sha256.Sum256([]byte(token))
	var protocol string
	var reservedFor uuid.NullUUID
	var live, ownRights bool
	if err := pool.QueryRow(ctx, `SELECT c.protocol,c.issuer_id,c.consumed_at IS NULL AND c.expires_at>clock_timestamp(),
 EXISTS(SELECT 1 FROM mdm_issued_profile_rights r WHERE r.challenge_sha256=c.digest)
 FROM mdm_scep_challenges c JOIN mdm_identity_renewal_attempts a ON a.challenge_sha256=c.digest
 WHERE c.digest=$1 AND a.predecessor_sha256=$2 AND a.successor_sha256 IS NULL`, digest[:], predecessor[:]).Scan(&protocol, &reservedFor, &live, &ownRights); err != nil {
		t.Fatalf("read the renewal's reservation: %v", err)
	}
	if protocol != "scep-external" || reservedFor.UUID != issuer || !live || ownRights {
		t.Fatalf("the renewal's token: protocol %q, for the active issuer %t, live %t, rights of its own %t", protocol, reservedFor.UUID == issuer, live, ownRights)
	}
}

// A device enrolled by automated enrolment keeps its history when its identity
// moves to the operator's CA: the successor is recorded in the same lineage,
// under the issuer its replacement profile was rendered for and no other. The
// CA's clock runs two minutes ahead, inside what the relay allows.
func TestAutomatedEnrolmentRenewsThroughTheActiveIssuer(t *testing.T) {
	f := newIdentityFixture(t)
	ctx := f.ctx
	f.authority.CertificateLifetime = 40 * 24 * time.Hour
	first := f.issued(t)
	f.authority.CertificateLifetime = 0
	activateIdentityFixture(t, f, first)
	config := fixtureConfig(t)
	config.Issuance = ProfileIssuance{challenge: f.challenge, accessRights: AccessRights}
	if err := pgx.BeginFunc(ctx, f.pool, func(tx pgx.Tx) error { return RetainRenewalProfile(ctx, tx, f.digest, config) }); err != nil {
		t.Fatal(err)
	}
	predecessor := sha256.Sum256(first.Raw)
	if _, err := f.h.MigrationPool().Exec(ctx, `UPDATE mdm_scep_identities SET issued_at=issued_at-interval '41 days' WHERE certificate_sha256=$1`, predecessor[:]); err != nil {
		t.Fatal(err)
	}
	issuer := seedActiveIssuer(t, f)
	bindActiveIssuer(t, issuer)
	renewal := NewIdentityRenewal(f.pool, &f.authority, &issuerTestSigner{authority: f.authority}, nil)
	if err := renewal.Sweep(ctx); err != nil {
		t.Fatal(err)
	}

	// The enrolment also has its own commands; the device fails those.
	queue := command.NewPostgresQueue(f.pool).WithRequireIssuedIdentity(true).WithSecretMaterialiser(renewal)
	channel := mdm.Enrollment{UDID: "UDID"}
	enrolment, err := queue.ResolveEnrolment(ctx, first, &channel)
	if err != nil {
		t.Fatal(err)
	}
	report := command.Result{Status: "Idle"}
	var content []byte
	for range 10 {
		reply, err := queue.ReportAndNextWithCertificate(ctx, enrolment, first, &channel, report)
		if err != nil {
			t.Fatal(err)
		}
		if reply.Command == nil {
			break
		}
		if reply.Command.RequestType == "InstallProfile" {
			var wire struct{ Command struct{ Payload []byte } }
			if err := plist.Unmarshal(reply.Body, &wire); err != nil {
				t.Fatal(err)
			}
			signed, err := pkcs7.Parse(wire.Command.Payload)
			if err != nil {
				t.Fatal(err)
			}
			content = signed.Content
			break
		}
		raw, err := plist.Marshal(map[string]string{"UDID": channel.UDID, "CommandUUID": reply.Command.UUID, "Status": "Error"})
		if err != nil {
			t.Fatal(err)
		}
		report = command.Result{CommandUUID: reply.Command.UUID, Status: "Error", Raw: raw}
	}
	if content == nil {
		t.Fatal("the device was sent no replacement profile")
	}
	token := requireExternalShape(t, content)
	requireRenewalReservation(ctx, t, f.pool, token, predecessor, issuer)

	template := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: token}, KeyUsage: x509.KeyUsageDigitalSignature,
		NotBefore: time.Now().Add(2 * time.Minute), NotAfter: time.Now().Add(60 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &f.clientKey.PublicKey, f.clientKey)
	if err != nil {
		t.Fatal(err)
	}
	successor, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if accepted, err := f.store.ConsumeAndRecordExternal(ctx, token, uuid.New(), successor); accepted || err == nil {
		t.Fatalf("another issuer spent the token: %t, %v", accepted, err)
	}
	if accepted, err := f.store.ConsumeAndRecordExternal(ctx, token, issuer, successor); err != nil || !accepted {
		t.Fatalf("the successor was refused: %t, %v", accepted, err)
	}
	if !f.recordedUnder(t, successor, issuer) {
		t.Fatal("the successor is not recorded under its issuer")
	}
	next := sha256.Sum256(successor.Raw)
	var sameHistory bool
	if err := f.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_ade_bridge_renewals r
 JOIN mdm_ade_bridge_events e ON e.challenge_sha256=r.challenge_sha256 AND e.renewal_certificate_sha256=r.successor_certificate_sha256 AND e.kind='renewed'
 JOIN mdm_identity_renewal_attempts a ON a.successor_sha256=r.successor_certificate_sha256 AND a.predecessor_sha256=r.predecessor_certificate_sha256
 WHERE r.successor_certificate_sha256=$1 AND r.predecessor_certificate_sha256=$2 AND r.challenge_sha256=$3)`, next[:], predecessor[:], f.digest[:]).Scan(&sameHistory); err != nil || !sameHistory {
		t.Fatalf("the successor is not in the enrolment's history: %v", err)
	}
	if accepted, _ := f.store.ConsumeAndRecordExternal(ctx, token, issuer, successor); accepted {
		t.Fatal("a spent token was accepted again")
	}
}
