package enrolmentlife

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	wire "github.com/micromdm/nanomdm/mdm"
)

func seedForeignLineageIdentity(t *testing.T, h *testdb.Harness, raw string) *x509.Certificate {
	t.Helper()
	certificate := &x509.Certificate{Raw: []byte(raw), NotAfter: time.Now().Add(time.Hour)}
	digest := sha256.Sum256(certificate.Raw)
	lineage := sha256.Sum256([]byte("foreign lineage:" + raw))
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_scep_challenges(digest,expires_at,consumed_at) VALUES($1,clock_timestamp()+interval '15 minutes',clock_timestamp())`, []any{lineage[:]}},
		{`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) VALUES($1,8191)`, []any{lineage[:]}},
		{`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at) VALUES($1,$2,$3)`, []any{digest[:], certificate.Raw, certificate.NotAfter}},
		{`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, []any{digest[:], lineage[:]}},
	} {
		if _, err := h.ApplicationPool().Exec(context.Background(), stmt.sql, stmt.args...); err != nil {
			t.Fatal(err)
		}
	}
	return certificate
}

func releaseRequest(owner IssueRequest, target uuid.UUID) ReleaseRequest {
	owner.IdempotencyDigest, owner.RequestFingerprint = ReleaseDigests(uuid.NewString(), target)
	return ReleaseRequest{IssueRequest: owner, EnrolmentID: target}
}

func TestLifecycleReceiptOnlyNeverStartsAnOperation(t *testing.T) {
	t.Parallel()
	for _, operation := range []string{"retire", "release"} {
		t.Run(operation, func(t *testing.T) {
			h := lifecycleDatabase(t)
			ctx := context.Background()
			owner := lifecycleOwner(t, h)
			fixture := seedRetirement(t, h)
			service := &Service{config: Config{Pool: h.ApplicationPool(), Audit: audit.NewPostgresAppender()}}
			key := uuid.NewString()
			run := func(key string, receiptOnly bool) (uuid.UUID, error) {
				request := owner
				request.ReceiptOnly = receiptOnly
				if operation == "retire" {
					request.IdempotencyDigest, request.RequestFingerprint = Digests(key, &fixture.target)
					receipt, err := service.Retire(ctx, RetirementRequest{IssueRequest: request, EnrolmentID: fixture.target})
					return receipt.RetirementID, err
				}
				request.IdempotencyDigest, request.RequestFingerprint = ReleaseDigests(key, fixture.target)
				receipt, err := service.Release(ctx, ReleaseRequest{IssueRequest: request, EnrolmentID: fixture.target})
				return receipt.ReleaseID, err
			}
			if id, err := run(key, true); !errors.Is(err, ErrConflict) || id != uuid.Nil {
				t.Fatalf("receipt-only request with no receipt returned %s, %v", id, err)
			}
			var enabled, receipts, audits int
			err := h.ApplicationPool().QueryRow(ctx, `SELECT
				(SELECT count(*) FROM mdm_enrolments WHERE device_channel_id=$1 AND enabled),
				(SELECT count(*) FROM mdm_enrolment_retirement_receipts)+(SELECT count(*) FROM mdm_device_channel_release_receipts),
				(SELECT count(*) FROM audit_events WHERE event_type IN ('mdm.enrolment.retired','mdm.enrolment.channel-released'))`, fixture.channel).Scan(&enabled, &receipts, &audits)
			if err != nil || enabled != 2 || receipts != 0 || audits != 0 {
				t.Fatalf("receipt-only changed state: %d enabled, %d receipts, %d audits, %v", enabled, receipts, audits, err)
			}
			committed, err := run(key, false)
			if err != nil || committed == uuid.Nil {
				t.Fatalf("normal request returned %s, %v", committed, err)
			}
			if replay, err := run(key, true); err != nil || replay != committed {
				t.Fatalf("exact receipt recovery returned %s, %v, want %s", replay, err, committed)
			}
			if id, err := run(uuid.NewString(), true); !errors.Is(err, ErrConflict) || id != uuid.Nil {
				t.Fatalf("different receipt key returned %s, %v", id, err)
			}
		})
	}
}

// BMC-0323: an Owner release lets a re-enrolment from another profile lineage
// Authenticate onto a channel that could not send CheckOut. An identity refused
// before the release is not spent (#2884): it is the re-enrolment.
func TestReleaseAuditsAndLetsANewLineageReenrol(t *testing.T) {
	t.Parallel()
	h := lifecycleDatabase(t)
	ctx := context.Background()
	owner := lifecycleOwner(t, h)
	f := seedRetirement(t, h)
	s := &Service{config: Config{Pool: h.ApplicationPool(), Audit: audit.NewPostgresAppender()}}
	c := checkin.NewPostgresService(h.ApplicationPool(), nil)
	c.RequireIssuedIdentity()
	refused := seedForeignLineageIdentity(t, h, "identity refused before release")
	authenticate := &wire.Authenticate{Enrollment: wire.Enrollment{UDID: f.channel}}
	if err := c.AuthenticateWithCertificate(ctx, refused, authenticate); !errors.Is(err, checkin.ErrChannelRebindRefused) {
		t.Fatalf("new lineage before release error=%v, want refusal", err)
	}
	// The refusal revokes nothing: neither the refused identity nor the held
	// channel's own identity and its lineage sibling.
	refusedDigest := sha256.Sum256(refused.Raw)
	var refusedRevoked, lineageRevoked int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT
  (SELECT count(*) FROM mdm_scep_identities WHERE certificate_sha256=$1 AND revoked_at IS NOT NULL),
  (SELECT count(*) FROM mdm_scep_identities WHERE certificate_sha256<>$1 AND revoked_at IS NOT NULL)`, refusedDigest[:]).Scan(&refusedRevoked, &lineageRevoked); err != nil || refusedRevoked != 0 || lineageRevoked != 0 {
		t.Fatalf("refusal revoked refused=%d others=%d err=%v, want 0 and 0", refusedRevoked, lineageRevoked, err)
	}

	r := releaseRequest(owner, f.target)
	receipt, err := s.Release(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if !receipt.Valid() || receipt.EnrolmentCount != 2 || receipt.TargetEnrolmentID != f.target || receipt.ReleasedByOwnerUserID != owner.OwnerUserID {
		t.Fatalf("wrong release receipt: %+v", receipt)
	}
	replay, err := s.Release(ctx, r)
	if err != nil || !reflect.DeepEqual(receipt, replay) {
		t.Fatalf("replay differs err=%v %+v %+v", err, receipt, replay)
	}
	var enabled, revoked, tombstones, associations, queued int
	var data []byte
	var actor, subject uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT
  (SELECT count(*) FROM mdm_enrolments WHERE device_channel_id=$1 AND enabled),
  (SELECT count(*) FROM mdm_scep_identities WHERE revoked_at IS NOT NULL),
  (SELECT count(*) FROM mdm_retired_device_channels),
  (SELECT count(*) FROM mdm_certificate_auth_associations WHERE device_channel_id=$1),
  (SELECT count(*) FROM mdm_enrolment_queue WHERE state='queued')`, f.channel).Scan(&enabled, &revoked, &tombstones, &associations, &queued); err != nil {
		t.Fatal(err)
	}
	if enabled != 0 || revoked != 0 || tombstones != 0 || associations != 1 || queued != 1 {
		t.Fatalf("release effects enabled=%d revoked=%d tombstones=%d associations=%d queued=%d", enabled, revoked, tombstones, associations, queued)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT actor_user_id,subject_id,data FROM audit_events WHERE event_type='mdm.enrolment.channel-released'`).Scan(&actor, &subject, &data); err != nil {
		t.Fatalf("exactly one release audit: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(data, &payload); err != nil {
		t.Fatal(err)
	}
	if actor != owner.OwnerUserID || subject != receipt.ReleaseID || payload["targetEnrolmentId"] != f.target.String() || payload["enrolmentCount"] != float64(2) || len(payload) != 4 {
		t.Fatalf("release audit actor=%s subject=%s data=%s", actor, subject, data)
	}

	// The identity refused before the release re-enrols the channel.
	reenrolment := refused
	if err := c.AuthenticateWithCertificate(ctx, reenrolment, authenticate); err != nil {
		t.Fatalf("re-enrolment after release error=%v", err)
	}
	token := &wire.TokenUpdate{Enrollment: authenticate.Enrollment, Push: wire.Push{Topic: "topic", PushMagic: "magic"}}
	if err := token.SetTokenString("00"); err != nil {
		t.Fatal(err)
	}
	if err := c.TokenUpdateWithCertificate(ctx, reenrolment, token); err != nil {
		t.Fatalf("re-enrolment TokenUpdate error=%v", err)
	}
	if err := c.TokenUpdateWithCertificate(ctx, f.certificate, token); err == nil {
		t.Fatal("released former identity regained the re-enrolled channel")
	}
}

func TestReleaseRefusesUnauthorisedNothingEnabledAndRetiredChannels(t *testing.T) {
	t.Parallel()
	h := lifecycleDatabase(t)
	ctx := context.Background()
	owner := lifecycleOwner(t, h)
	f := seedRetirement(t, h)
	s := &Service{config: Config{Pool: h.ApplicationPool(), Audit: audit.NewPostgresAppender()}}

	stranger := owner
	stranger.SessionID = uuid.New()
	if _, err := s.Release(ctx, releaseRequest(stranger, f.target)); !errors.Is(err, ErrForbidden) {
		t.Fatalf("unknown session release error=%v, want forbidden", err)
	}
	operator, session := uuid.New(), uuid.New()
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'operator',false FROM person`, []any{operator}},
		{`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',sha256($3),sha256($4),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, []any{session, operator, []byte(session.String()), []byte(operator.String())}},
	} {
		if _, err := h.ApplicationPool().Exec(ctx, stmt.sql, stmt.args...); err != nil {
			t.Fatal(err)
		}
	}
	testdb.SignIn(ctx, t, h.ApplicationPool(), session)
	nonOwner := owner
	nonOwner.OwnerUserID, nonOwner.SessionID = operator, session
	if _, err := s.Release(ctx, releaseRequest(nonOwner, f.target)); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator release error=%v, want forbidden", err)
	}
	var audits, receipts, enabled int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM audit_events WHERE event_type='mdm.enrolment.channel-released'),(SELECT count(*) FROM mdm_device_channel_release_receipts),(SELECT count(*) FROM mdm_enrolments WHERE enabled)`).Scan(&audits, &receipts, &enabled); err != nil || audits != 0 || receipts != 0 || enabled != 2 {
		t.Fatalf("refused releases left audits=%d receipts=%d enabled=%d err=%v", audits, receipts, enabled, err)
	}

	if _, err := s.Release(ctx, releaseRequest(owner, f.target)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Release(ctx, releaseRequest(owner, f.target)); !errors.Is(err, ErrConflict) {
		t.Fatalf("release with nothing enabled error=%v, want conflict", err)
	}
	if _, err := s.Release(ctx, releaseRequest(owner, uuid.New())); !errors.Is(err, ErrConflict) {
		t.Fatalf("release of unknown enrolment error=%v, want conflict", err)
	}
	retire := owner
	retire.IdempotencyDigest, retire.RequestFingerprint = Digests(uuid.NewString(), &f.target)
	if _, err := s.Retire(ctx, RetirementRequest{IssueRequest: retire, EnrolmentID: f.target}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Release(ctx, releaseRequest(owner, f.target)); !errors.Is(err, ErrConflict) {
		t.Fatalf("release of retired channel error=%v, want conflict", err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `DELETE FROM mdm_device_channel_release_receipts`); err == nil {
		t.Fatal("application deleted release receipts")
	}
}
