package deviceread

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	wire "github.com/micromdm/nanomdm/mdm"
)

// Issue #2941 (a re-enrolled device reappears on its existing record): a
// retired device that enrols again from a freshly issued profile comes back
// on the record it had, as one row. Retirement keeps denying its old
// identity, an exact replay of the retirement still returns its receipt, and
// the returned enrolment can be retired again.
func TestFleetRetiredDeviceReturnsToItsRecord(t *testing.T) {
	t.Parallel()
	h := startDeviceReadHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	reader, session := reenrolmentFleetReader(ctx, t, h)
	owner, sid := uuid.MustParse(session.UserID), uuid.MustParse(session.ID)
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	checkinService := checkin.NewPostgresService(h.ApplicationPool(), nil)
	checkinService.RequireIssuedIdentity()
	const channel = "synthetic-retired-device-channel"
	device := wire.Enrollment{UDID: channel}
	original, originalToken := enrolFleetIdentity(ctx, t, h, checkinService, channel, "before-retirement")
	page, err := reader.Enrolments(ctx, session, "", EnrolmentListActive, limits)
	if err != nil || len(page.Enrolments) != 1 || page.NextCursor != nil {
		t.Fatalf("new device not listed exactly once: rows=%d err=%v", len(page.Enrolments), err)
	}
	id := page.Enrolments[0].EnrolmentID
	target := uuid.MustParse(id)

	life, err := enrolmentlife.New(enrolmentlife.Config{
		Pool: h.ApplicationPool(), Audit: audit.NewPostgresAppender(), Custody: &onboarding.PostgresCustody{},
		Signer: noFleetProfileSigner{}, SigningChain: []*x509.Certificate{original},
	})
	if err != nil {
		t.Fatal(err)
	}
	retirement := func() enrolmentlife.RetirementRequest {
		digest, fingerprint := enrolmentlife.Digests(uuid.NewString(), &target)
		return enrolmentlife.RetirementRequest{EnrolmentID: target, IssueRequest: enrolmentlife.IssueRequest{
			OwnerUserID: owner, SessionID: sid, IdempotencyDigest: digest, RequestFingerprint: fingerprint,
		}}
	}
	first := retirement()
	receipt, err := life.Retire(ctx, first)
	if err != nil {
		t.Fatalf("Owner retirement: %v", err)
	}
	requireFleetEnrolmentState(ctx, t, reader, session, id, "retired")
	if err := checkinService.TokenUpdateWithCertificate(ctx, original, originalToken); !errors.Is(err, checkin.ErrUnauthenticated) {
		t.Fatalf("retired identity TokenUpdate: %v, want unauthenticated", err)
	}

	// A freshly issued profile names no device. The device that installs it
	// reports the same device channel and comes back on its existing record.
	fresh := issueFleetReentryIdentity(ctx, t, h, "after-retirement")
	if err := checkinService.AuthenticateWithCertificate(ctx, fresh, &wire.Authenticate{Enrollment: device, SerialNumber: fleetReenrolmentSerial}); err != nil {
		t.Fatalf("retired device could not enrol again from a freshly issued profile: %v", err)
	}
	freshToken := &wire.TokenUpdate{Enrollment: device, Push: wire.Push{Topic: "topic", PushMagic: "magic"}}
	if err := freshToken.SetTokenString("00"); err != nil {
		t.Fatal(err)
	}
	if err := checkinService.TokenUpdateWithCertificate(ctx, fresh, freshToken); err != nil {
		t.Fatalf("TokenUpdate after re-enrolment: %v", err)
	}
	requireFleetEnrolmentState(ctx, t, reader, session, id, "active")
	detail, err := reader.Enrolment(ctx, session, id)
	if err != nil {
		t.Fatal(err)
	}
	history := detail.History
	if len(history) != 2 || history[0].Kind != "reinstated" || !history[0].At.After(receipt.RetiredAt) ||
		history[1].Kind != "retired" || !history[1].At.Equal(receipt.RetiredAt) {
		t.Fatalf("reinstated device history=%+v, want the reinstatement and exact retirement", history)
	}
	for _, state := range []EnrolmentListState{"", EnrolmentListAll} {
		listed, err := reader.Enrolments(ctx, session, "", state, limits)
		if err != nil || len(listed.Enrolments) != 1 || listed.NextCursor != nil || listed.Enrolments[0].EnrolmentID != id || listed.Enrolments[0].State != "active" {
			t.Fatalf("list %q after re-enrolment: rows=%d err=%v, want the original record once and active", state, len(listed.Enrolments), err)
		}
	}

	readCheckinState := func() (uuid.UUID, int32) {
		t.Helper()
		var generation uuid.UUID
		var tally int32
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT d.authentication_generation, e.token_update_tally
 FROM mdm_enrolments e JOIN mdm_devices d USING (device_channel_id) WHERE e.id=$1`, target).Scan(&generation, &tally); err != nil {
			t.Fatal(err)
		}
		return generation, tally
	}
	generation, tally := readCheckinState()

	// TokenUpdate maps a retired lineage to unauthenticated. Authenticate
	// returns the lineage barrier's refusal before replacing the signer.
	if err := checkinService.TokenUpdateWithCertificate(ctx, original, originalToken); !errors.Is(err, checkin.ErrUnauthenticated) {
		t.Fatalf("retired identity TokenUpdate after return: %v, want unauthenticated", err)
	}
	if err := checkinService.AuthenticateWithCertificate(ctx, original, &wire.Authenticate{Enrollment: device, SerialNumber: fleetReenrolmentSerial}); !errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
		t.Fatalf("retired identity Authenticate after return: %v, want enrolment authority refusal", err)
	}
	if afterGeneration, afterTally := readCheckinState(); afterGeneration != generation || afterTally != tally {
		t.Fatalf("denied check-ins changed the returned generation or token tally: same generation=%t, tally %d -> %d", afterGeneration == generation, tally, afterTally)
	}
	if err := checkinService.AuthorizeCertificate(ctx, fresh, &device); err != nil {
		t.Fatalf("fresh signer lost authority after denied check-ins: %v", err)
	}
	var revoked, detached bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT revoked_at IS NOT NULL,
 NOT EXISTS (SELECT 1 FROM mdm_certificate_auth_associations WHERE device_channel_id=$2 AND certificate_sha256=identity.certificate_sha256)
 FROM mdm_scep_identities identity WHERE identity.certificate_sha256=sha256($1::bytea)`, original.Raw, channel).Scan(&revoked, &detached); err != nil || !revoked || !detached {
		t.Fatalf("retired identity after denied check-ins: revoked=%t detached=%t err=%v, want revoked and unbound from the returned channel", revoked, detached, err)
	}
	after, err := reader.Enrolment(ctx, session, id)
	if err != nil || after.Enrolment.EnrolmentID != id || after.Enrolment.State != "active" || !slices.Equal(after.History, history) {
		t.Fatalf("denied check-ins changed the returned record: state=%q history=%+v err=%v", after.Enrolment.State, after.History, err)
	}

	// An exact replay returns the original receipt and changes nothing.
	replayed, err := life.Retire(ctx, first)
	if err != nil || replayed.RetirementID != receipt.RetirementID {
		t.Fatalf("replay of the first retirement after re-enrolment: receipt match=%v err=%v", replayed.RetirementID == receipt.RetirementID, err)
	}
	requireFleetEnrolmentState(ctx, t, reader, session, id, "active")

	// The returned enrolment can be retired again, with its own receipt.
	second, err := life.Retire(ctx, retirement())
	if err != nil || second.RetirementID == receipt.RetirementID {
		t.Fatalf("second retirement: new receipt=%v err=%v", second.RetirementID != receipt.RetirementID, err)
	}
	requireFleetEnrolmentState(ctx, t, reader, session, id, "retired")
	if err := checkinService.TokenUpdateWithCertificate(ctx, fresh, freshToken); !errors.Is(err, checkin.ErrUnauthenticated) {
		t.Fatalf("fresh identity TokenUpdate after second retirement: %v, want unauthenticated", err)
	}
	if listed, err := reader.Enrolments(ctx, session, "", "", limits); err != nil || len(listed.Enrolments) != 0 {
		t.Fatalf("retired record in the default list: rows=%d err=%v", len(listed.Enrolments), err)
	}
}

// issueFleetReentryIdentity stores a freshly issued, unbound profile identity,
// as profile issuance and SCEP do. It never calls a certificate service.
func issueFleetReentryIdentity(ctx context.Context, t *testing.T, h *testdb.Harness, lineage string) *x509.Certificate {
	t.Helper()
	cert := &x509.Certificate{Raw: []byte("synthetic-fleet-identity:" + lineage), NotAfter: time.Now().Add(time.Hour)}
	challenge, digest := sha256.Sum256([]byte("synthetic-fleet-profile:"+lineage)), sha256.Sum256(cert.Raw)
	reenrolmentExec(ctx, t, h, `INSERT INTO mdm_scep_challenges(digest,expires_at,consumed_at) VALUES($1,clock_timestamp()+interval '15 minutes',clock_timestamp())`, challenge[:])
	reenrolmentExec(ctx, t, h, `INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) VALUES($1,8191)`, challenge[:])
	reenrolmentExec(ctx, t, h, `INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at) VALUES($1,$2,$3)`, digest[:], cert.Raw, cert.NotAfter)
	reenrolmentExec(ctx, t, h, `INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, digest[:], challenge[:])
	return cert
}
