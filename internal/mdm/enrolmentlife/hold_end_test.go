package enrolmentlife

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	wire "github.com/micromdm/nanomdm/mdm"
)

// seedIssuanceFor records an Owner's profile issuance whose challenge is the
// lineage seedForeignLineageIdentity gave raw.
func seedIssuanceFor(t *testing.T, h *testdb.Harness, owner uuid.UUID, raw string) uuid.UUID {
	t.Helper()
	lineage := sha256.Sum256([]byte("foreign lineage:" + raw))
	issuance := uuid.New()
	if _, err := h.MigrationPool().Exec(context.Background(), `WITH issue AS MATERIALIZED (SELECT clock_timestamp() AS at) INSERT INTO mdm_profile_issuance_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,challenge_sha256,profile_uuid,mdm_uuid,scep_uuid,profile_sha256,access_rights,issued_at,expires_at) VALUES($1,$2,$3,$2,$2,$4,$5,$6,$2,8191,(SELECT at FROM issue),(SELECT at FROM issue)+interval '15 minutes')`, issuance, lineage[:], owner, uuid.New(), uuid.New(), uuid.New()); err != nil {
		t.Fatal(err)
	}
	return issuance
}

func holdEndRequest(owner IssueRequest, issuance uuid.UUID) HoldEndRequest {
	owner.IdempotencyDigest, owner.RequestFingerprint = HoldEndDigests(uuid.NewString(), issuance)
	return HoldEndRequest{IssueRequest: owner, IssuanceID: issuance}
}

func identityRevoked(t *testing.T, h *testdb.Harness, raw []byte) bool {
	t.Helper()
	digest := sha256.Sum256(raw)
	var revoked bool
	if err := h.MigrationPool().QueryRow(context.Background(), `SELECT revoked_at IS NOT NULL FROM mdm_scep_identities WHERE certificate_sha256=$1`, digest[:]).Scan(&revoked); err != nil {
		t.Fatal(err)
	}
	return revoked
}

// #2884: an Owner can end a first-enrolment hold
// early. A stalled first install holds a channel that has no enrolment; a
// second profile is refused; ending the hold through that profile's issuance
// revokes the stalled install's identity, so the refused identity enrols.
func TestEndFirstEnrolmentHoldLetsTheRefusedProfileEnrol(t *testing.T) {
	t.Parallel()
	h := lifecycleDatabase(t)
	ctx := context.Background()
	owner := lifecycleOwner(t, h)
	s := &Service{config: Config{Pool: h.ApplicationPool(), Audit: audit.NewPostgresAppender()}}
	c := checkin.NewPostgresService(h.ApplicationPool(), nil)
	c.RequireIssuedIdentity()
	authenticate := &wire.Authenticate{Enrollment: wire.Enrollment{UDID: "synthetic-first-hold-channel"}}
	stalled := seedForeignLineageIdentity(t, h, "stalled first install")
	if err := c.AuthenticateWithCertificate(ctx, stalled, authenticate); err != nil {
		t.Fatal(err)
	}
	const second = "second profile refused by the hold"
	refused := seedForeignLineageIdentity(t, h, second)
	issuance := seedIssuanceFor(t, h, owner.OwnerUserID, second)
	if err := c.AuthenticateWithCertificate(ctx, refused, authenticate); !errors.Is(err, checkin.ErrChannelRebindRefused) {
		t.Fatalf("second profile inside the first-enrolment hold error=%v, want refusal", err)
	}

	r := holdEndRequest(owner, issuance)
	receipt, err := s.EndFirstEnrolmentHold(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if !receipt.Valid() || receipt.IdentityCount != 1 || receipt.TargetIssuanceID != issuance || receipt.EndedByOwnerUserID != owner.OwnerUserID {
		t.Fatalf("wrong hold end receipt: %+v", receipt)
	}
	replay, err := s.EndFirstEnrolmentHold(ctx, r)
	if err != nil || !reflect.DeepEqual(receipt, replay) {
		t.Fatalf("replay differs err=%v %+v %+v", err, receipt, replay)
	}
	if !identityRevoked(t, h, stalled.Raw) || identityRevoked(t, h, refused.Raw) {
		t.Fatalf("hold end revoked stalled=%t refused=%t, want true and false", identityRevoked(t, h, stalled.Raw), identityRevoked(t, h, refused.Raw))
	}
	var actor, subject uuid.UUID
	var data []byte
	if err := h.MigrationPool().QueryRow(ctx, `SELECT actor_user_id,subject_id,data FROM audit_events WHERE event_type='mdm.enrolment.first-hold-ended'`).Scan(&actor, &subject, &data); err != nil {
		t.Fatalf("exactly one hold end audit: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(data, &payload); err != nil {
		t.Fatal(err)
	}
	if actor != owner.OwnerUserID || subject != receipt.HoldEndID || payload["targetIssuanceId"] != issuance.String() || payload["identityCount"] != float64(1) || len(payload) != 4 {
		t.Fatalf("hold end audit actor=%s subject=%s data=%s", actor, subject, data)
	}

	// The refused identity now enrols the channel.
	if err := c.AuthenticateWithCertificate(ctx, refused, authenticate); err != nil {
		t.Fatalf("refused identity after the hold ended error=%v", err)
	}
	token := &wire.TokenUpdate{Enrollment: authenticate.Enrollment, Push: wire.Push{Topic: "topic", PushMagic: "magic"}}
	if err := token.SetTokenString("00"); err != nil {
		t.Fatal(err)
	}
	if err := c.TokenUpdateWithCertificate(ctx, refused, token); err != nil {
		t.Fatalf("refused identity TokenUpdate after the hold ended error=%v", err)
	}
	if err := c.TokenUpdateWithCertificate(ctx, stalled, token); err == nil {
		t.Fatal("the stalled install regained the channel")
	}
	// No timed first-enrolment hold remains to end.
	if _, err := s.EndFirstEnrolmentHold(ctx, holdEndRequest(owner, issuance)); !errors.Is(err, ErrConflict) {
		t.Fatalf("second hold end error=%v, want conflict", err)
	}
}

// Only the first-enrolment hold the retry time reports can be ended: an
// enrolled channel's hold, an unknown issuance and a mismatched replay are
// refused, and nothing is revoked or audited.
func TestEndFirstEnrolmentHoldRefusesOtherHolds(t *testing.T) {
	t.Parallel()
	h := lifecycleDatabase(t)
	ctx := context.Background()
	owner := lifecycleOwner(t, h)
	f := seedRetirement(t, h)
	s := &Service{config: Config{Pool: h.ApplicationPool(), Audit: audit.NewPostgresAppender()}}
	c := checkin.NewPostgresService(h.ApplicationPool(), nil)
	c.RequireIssuedIdentity()
	const raw = "profile refused by an enrolled channel"
	refused := seedForeignLineageIdentity(t, h, raw)
	issuance := seedIssuanceFor(t, h, owner.OwnerUserID, raw)
	if err := c.AuthenticateWithCertificate(ctx, refused, &wire.Authenticate{Enrollment: wire.Enrollment{UDID: f.channel}}); !errors.Is(err, checkin.ErrChannelRebindRefused) {
		t.Fatalf("enrolled channel error=%v, want refusal", err)
	}
	for name, target := range map[string]uuid.UUID{"enrolled channel": issuance, "unknown issuance": uuid.New()} {
		if _, err := s.EndFirstEnrolmentHold(ctx, holdEndRequest(owner, target)); !errors.Is(err, ErrConflict) {
			t.Fatalf("%s: error=%v, want conflict", name, err)
		}
	}
	unauthorised := holdEndRequest(owner, issuance)
	unauthorised.SessionID = uuid.New()
	if _, err := s.EndFirstEnrolmentHold(ctx, unauthorised); !errors.Is(err, ErrForbidden) {
		t.Fatalf("unknown session error=%v, want forbidden", err)
	}
	var revoked, audits int
	if err := h.MigrationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_scep_identities WHERE revoked_at IS NOT NULL),(SELECT count(*) FROM audit_events WHERE event_type='mdm.enrolment.first-hold-ended')`).Scan(&revoked, &audits); err != nil || revoked != 0 || audits != 0 {
		t.Fatalf("refused hold ends left revoked=%d audits=%d err=%v", revoked, audits, err)
	}
}
