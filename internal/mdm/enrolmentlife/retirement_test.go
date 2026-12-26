package enrolmentlife

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"io/fs"
	"os"
	"reflect"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	wire "github.com/micromdm/nanomdm/mdm"
)

func lifecycleDatabase(t *testing.T) *testdb.Harness {
	t.Helper()
	files := fstest.MapFS{}
	directory := os.DirFS("../../../db/schema")
	names, err := fs.Glob(directory, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		data, err := fs.ReadFile(directory, name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: data}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	return h
}
func lifecycleOwner(t *testing.T, h *testdb.Harness) IssueRequest {
	t.Helper()
	ctx := context.Background()
	owner, session := uuid.New(), uuid.New()
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, []any{owner}},
		{`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',sha256($3),sha256($4),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, []any{session, owner, []byte(session.String()), []byte(owner.String())}},
	} {
		if _, err := h.ApplicationPool().Exec(ctx, stmt.sql, stmt.args...); err != nil {
			t.Fatal(err)
		}
	}
	testdb.SignIn(ctx, t, h.ApplicationPool(), session)
	key, fingerprint := Digests(uuid.NewString(), nil)
	return IssueRequest{OwnerUserID: owner, SessionID: session, IdempotencyDigest: key, RequestFingerprint: fingerprint, Platform: enrol.PlatformMacOS}
}

type retirementFixture struct {
	target        uuid.UUID
	userEnrolment uuid.UUID
	certificate   *x509.Certificate
	key           *rsa.PrivateKey
	sibling       *x509.Certificate
	digest        [32]byte
	channel       string
}

func seedRetirement(t *testing.T, h *testdb.Harness) retirementFixture {
	t.Helper()
	return seedRetirementWithTopic(t, h, "topic")
}

func seedRetirementWithTopic(t *testing.T, h *testdb.Harness, topic string) retirementFixture {
	t.Helper()
	ctx := context.Background()
	certificate, key := retirementIdentity(t, 1)
	siblingCertificate, _ := retirementIdentity(t, 2)
	f := retirementFixture{target: uuid.New(), certificate: certificate, key: key, sibling: siblingCertificate, channel: "synthetic-retirement-channel"}
	f.digest = sha256.Sum256(f.certificate.Raw)
	lineage := sha256.Sum256([]byte("synthetic-profile-lineage"))
	sibling := sha256.Sum256(f.sibling.Raw)
	f.userEnrolment = uuid.New()
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_devices(device_channel_id) VALUES($1)`, []any{f.channel}},
		{`INSERT INTO mdm_users(user_channel_id,device_channel_id) VALUES('synthetic-user',$1)`, []any{f.channel}},
		{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,$3,'magic','00',1)`, []any{f.target, f.channel, topic}},
		{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,user_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2||':synthetic-user',$2,'synthetic-user','user',true,$3,'magic','00',1)`, []any{f.userEnrolment, f.channel, topic}},
		{`INSERT INTO mdm_scep_challenges(digest,expires_at,consumed_at) VALUES($1,clock_timestamp()+interval '15 minutes',clock_timestamp())`, []any{lineage[:]}},
		{`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) VALUES($1,8191)`, []any{lineage[:]}},
		{`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,device_channel_id,expires_at) VALUES($1,$2,$3,$4)`, []any{f.digest[:], f.certificate.Raw, f.channel, f.certificate.NotAfter}},
		{`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at) VALUES($1,$2,$3)`, []any{sibling[:], f.sibling.Raw, f.sibling.NotAfter}},
		{`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$3),($2,$3)`, []any{f.digest[:], sibling[:], lineage[:]}},
		{`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, []any{f.channel, f.digest[:]}},
		{`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191),($2,8191)`, []any{f.target, f.userEnrolment}},
		{`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES('22222222-2222-4222-8222-222222222222','synthetic-command','DeviceInformation','payload',clock_timestamp()+interval '1 hour')`, nil},
		{`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES('33333333-3333-4333-8333-333333333333',$1,'22222222-2222-4222-8222-222222222222',1,'queued')`, []any{f.target}},
	} {
		if _, err := h.ApplicationPool().Exec(ctx, stmt.sql, stmt.args...); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func TestRetirementPreservesProvenanceAndRefusesResurrection(t *testing.T) {
	t.Parallel()
	h := lifecycleDatabase(t)
	ctx := context.Background()
	owner := lifecycleOwner(t, h)
	f := seedRetirement(t, h)
	owner.IdempotencyDigest, owner.RequestFingerprint = Digests(uuid.NewString(), &f.target)
	s := &Service{config: Config{Pool: h.ApplicationPool(), Audit: audit.NewPostgresAppender()}}
	r := RetirementRequest{IssueRequest: owner, EnrolmentID: f.target}
	receipt, err := s.Retire(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if !receipt.Valid() || len(receipt.EnrolmentIDs) != 2 || receipt.IdentityCount != 2 || receipt.LineageCount != 1 || receipt.ParkedCommandCount != 1 {
		t.Fatalf("wrong retirement counts: %+v", receipt)
	}
	replay, err := s.Retire(ctx, r)
	if err != nil || !reflect.DeepEqual(receipt, replay) {
		t.Fatalf("replay differs err=%v", err)
	}
	var archives, associations, revoked, enabled, commands, audits, outbox int
	err = h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_issued_access_rights_archive),(SELECT count(*) FROM mdm_certificate_auth_associations),(SELECT count(*) FROM mdm_scep_identities WHERE revoked_at IS NOT NULL),(SELECT count(*) FROM mdm_enrolments WHERE enabled),(SELECT count(*) FROM mdm_commands),(SELECT count(*) FROM audit_events WHERE event_type='mdm.enrolment.retired'),(SELECT count(*) FROM outbox_events)`).Scan(&archives, &associations, &revoked, &enabled, &commands, &audits, &outbox)
	if err != nil {
		t.Fatal(err)
	}
	if archives != 2 || associations != 1 || revoked != 0 || enabled != 0 || commands != 1 || audits != 1 || outbox != 1 {
		t.Fatalf("wrong preserved effects %d %d %d %d %d %d %d", archives, associations, revoked, enabled, commands, audits, outbox)
	}
	c := checkin.NewPostgresService(h.ApplicationPool(), nil)
	if err := c.Authenticate(ctx, &wire.Authenticate{Enrollment: wire.Enrollment{UDID: f.channel}}); err == nil {
		t.Fatal("legacy Authenticate resurrected retired channel")
	}
	c.RequireIssuedIdentity()
	if err := c.AuthenticateWithCertificate(ctx, f.sibling, &wire.Authenticate{Enrollment: wire.Enrollment{UDID: "invented-other-channel"}}); err == nil {
		t.Fatal("unbound retired lineage authenticated a different channel")
	}
	if err := c.TokenUpdateWithCertificate(ctx, f.certificate, &wire.TokenUpdate{Enrollment: wire.Enrollment{UDID: f.channel}, Topic: "topic", PushMagic: "magic", Token: []byte{0}}); err == nil {
		t.Fatal("TokenUpdate resurrected retired channel")
	}
	if err := enrol.NewPostgresIdentityStore(h.ApplicationPool()).RecordRenewedCertificate(ctx, f.certificate, &x509.Certificate{Raw: []byte("renewed-after-retirement"), NotAfter: time.Now().Add(time.Hour)}); err == nil {
		t.Fatal("retired identity renewed")
	}
	r.IdempotencyDigest, r.RequestFingerprint = Digests(uuid.NewString(), &f.target)
	if _, err := s.Retire(ctx, r); !errors.Is(err, ErrConflict) {
		t.Fatalf("second retirement=%v", err)
	}
	// The current tombstone may be moved into mdm_device_channel_reinstatements
	// by a qualifying Authenticate (#2941), so the history it moves into is the
	// table the application role must not delete from.
	for _, table := range []string{"mdm_device_channel_reinstatements", "mdm_retired_profile_lineages", "mdm_enrolment_retirement_receipts"} {
		if _, err := h.ApplicationPool().Exec(ctx, `DELETE FROM `+table); err == nil {
			t.Fatalf("application deleted %s", table)
		}
	}
}

func TestRetirementEndsDirectoryAssignmentsOfTheChannelAndItsEnrolments(t *testing.T) {
	t.Parallel()
	h := lifecycleDatabase(t)
	ctx := context.Background()
	owner := lifecycleOwner(t, h)
	f := seedRetirement(t, h)
	endpoint := func() uuid.UUID {
		id := uuid.New()
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,authority_version,created_at,platform,homebrew_prefix) VALUES($1,$2,'test','active',$3,1,clock_timestamp(),'macos','/opt/homebrew')`, id, "Retirement assignment Mac "+id.String(), owner.OwnerUserID); err != nil {
			t.Fatal(err)
		}
		return id
	}
	correlated, enrolled, unrelated := endpoint(), endpoint(), endpoint()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}'::jsonb,sha256('evidence'),clock_timestamp())`, uuid.New(), f.channel, correlated); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		device    uuid.UUID
		source    string
		enrolment any
	}{{correlated, "manual", nil}, {enrolled, "enrolment", f.userEnrolment}, {unrelated, "manual", nil}} {
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO device_directory_assignments(id,device_id,kind,source,verified,enrolment_id,started_at) VALUES($1,$2,'shared',$3,false,$4,clock_timestamp() - interval '1 hour')`, uuid.New(), row.device, row.source, row.enrolment); err != nil {
			t.Fatal(err)
		}
	}
	native := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO device_directory_assignments(id,target_enrolment_id,kind,source,verified,assigned_by_user_id,started_at) VALUES($1,$2,'shared','manual',false,$3,clock_timestamp())`, native, f.target, owner.OwnerUserID); err != nil {
		t.Fatal(err)
	}
	owner.IdempotencyDigest, owner.RequestFingerprint = Digests(uuid.NewString(), &f.target)
	s := &Service{config: Config{Pool: h.ApplicationPool(), Audit: audit.NewPostgresAppender()}}
	if _, err := s.Retire(ctx, RetirementRequest{IssueRequest: owner, EnrolmentID: f.target}); err != nil {
		t.Fatal(err)
	}
	var retired bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT ended_at IS NOT NULL AND end_reason='retired' FROM device_directory_assignments WHERE id=$1 AND target_enrolment_id=$2`, native, f.target).Scan(&retired); err != nil || !retired {
		t.Fatalf("native assignment not ended by retirement: %v", err)
	}
	live := func(device uuid.UUID) (n int, reason string) {
		err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FILTER (WHERE ended_at IS NULL), coalesce(max(end_reason), '') FROM device_directory_assignments WHERE device_id=$1`, device).Scan(&n, &reason)
		if err != nil {
			t.Fatal(err)
		}
		return n, reason
	}
	for name, device := range map[string]uuid.UUID{"correlated agent device": correlated, "enrolment-sourced assignment": enrolled} {
		if n, reason := live(device); n != 0 || reason != "retired" {
			t.Fatalf("%s: live=%d reason=%q, want ended as retired", name, n, reason)
		}
	}
	if n, _ := live(unrelated); n != 1 {
		t.Fatalf("unrelated device assignment live=%d, want it left alone", n)
	}
}
