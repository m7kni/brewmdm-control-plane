package enrolmentlife

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	wire "github.com/micromdm/nanomdm/mdm"
)

type returnFixture struct {
	h       *testdb.Harness
	owner   IssueRequest
	service *Service
	device  retirementFixture
	signer  *x509.Certificate
}

func newReturnFixture(t *testing.T, mode string) returnFixture {
	t.Helper()
	ctx := context.Background()
	h := lifecycleDatabase(t)
	owner := lifecycleOwner(t, h)
	f := seedRetirement(t, h)
	owner.IdempotencyDigest, owner.RequestFingerprint = Digests(uuid.NewString(), &f.target)
	s := &Service{config: Config{Pool: h.ApplicationPool(), Audit: audit.NewPostgresAppender()}}
	signer, _ := retirementIdentity(t, 3)
	digest := sha256.Sum256(signer.Raw)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO mdm_scep_challenges(digest,expires_at,consumed_at) VALUES($1,clock_timestamp()+interval '15 minutes',clock_timestamp())`, digest[:])
	exec(`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) VALUES($1,8191)`, digest[:])
	exec(`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at) VALUES($1,$2,$3)`, digest[:], signer.Raw, signer.NotAfter)
	exec(`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$1)`, digest[:])
	exec(`INSERT INTO mdm_identity_renewal_profiles(lineage_sha256,template) VALUES($1,'fixture')`, digest[:])
	person := func() uuid.UUID {
		id := uuid.New()
		exec(`INSERT INTO users(id,state) VALUES($1,'active')`, id)
		return id
	}
	attach := func(user uuid.UUID, cert [32]byte) {
		identity := testdb.EnsureIdentity(ctx, t, h.MigrationPool(), user)
		exec(`INSERT INTO user_enrolment_sign_ins(id,user_id,oidc_identity_id,authority_digest,token_digest,created_at,expires_at,profile_challenge_sha256,profile_issued_at)
 SELECT gen_random_uuid(),$1,$2,sha256('fixture'),$3,clock_timestamp(),clock_timestamp()+interval '30 minutes',challenge_sha256,clock_timestamp() FROM mdm_issued_profile_identities WHERE certificate_sha256=$3`, user, identity, cert[:])
	}
	holder := person()
	attach(holder, f.digest)
	switch mode {
	case "same":
		attach(holder, digest)
	case "employee":
		attach(person(), digest)
	case "link":
	case "attested", "attested-return":
		if mode == "attested-return" {
			attach(person(), digest)
			exec(`UPDATE mdm_devices SET serial_number='synthetic' WHERE device_channel_id=$1`, f.channel)
		} else {
			attach(holder, digest)
		}
		exec(`WITH account AS (INSERT INTO mdm_acme_accounts(id,jwk_thumbprint,jwk_json) VALUES(gen_random_uuid(),$1,'{}') RETURNING id),
 issuance AS (INSERT INTO mdm_acme_orders(id,account_id,challenge_sha256,identifier_dek_generation,identifier_aad_version,identifier_nonce,identifier_ciphertext,identifier_tag,authz_id,challenge_id,challenge_token,expires_at)
 SELECT gen_random_uuid(),id,$1,1,1,substring($1::bytea for 12),$1,substring($1::bytea for 16),gen_random_uuid(),gen_random_uuid(),repeat('a',43),clock_timestamp()+interval '10 minutes' FROM account RETURNING id)
 INSERT INTO mdm_acme_enrolment_attestations(certificate_sha256,order_id,challenge_sha256,attestation_format,attested_spki_sha256,attested_serial,attested_udid,attestation_leaf_sha256,attestation_root_sha256,freshness_verified_at)
 SELECT $1,id,$1,'apple',$1,'synthetic','other-channel',$1,$1,clock_timestamp() FROM issuance`, digest[:])
	default:
		t.Fatal(mode)
	}
	return returnFixture{h, owner, s, f, signer}
}

func (f returnFixture) authenticate(t *testing.T) error {
	t.Helper()
	ctx := context.Background()
	c := retirementCheckin(ctx, t, f.h.ApplicationPool())
	return c.AuthenticateWithCertificate(ctx, f.signer, &wire.Authenticate{Enrollment: wire.Enrollment{UDID: f.device.channel}})
}

// ReturnApprovalFixture exposes the normal lifecycle to the cross-package reader proof.
func ReturnApprovalFixture(t *testing.T) (*testdb.Harness, IssueRequest, *Service, uuid.UUID, func(*testing.T) error) {
	t.Helper()
	f := newReturnFixture(t, "employee")
	return f.h, f.owner, f.service, f.device.target, f.authenticate
}

func TestEnrolmentReturnRechecksStoredSerial(t *testing.T) {
	ctx := t.Context()
	f := newReturnFixture(t, "attested-return")
	if _, err := f.service.Retire(ctx, RetirementRequest{IssueRequest: f.owner, EnrolmentID: f.device.target}); err != nil {
		t.Fatal(err)
	}
	if err := f.authenticate(t); !errors.Is(err, checkin.ErrChannelRebindRefused) {
		t.Fatalf("expected approval request for matching serial: %v", err)
	}
	var id uuid.UUID
	pool := f.h.ApplicationPool()
	if err := pool.QueryRow(ctx, `SELECT id FROM mdm_enrolment_rebind_requests WHERE enrolment_id=$1`, f.device.target).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if err := f.service.ApproveRebind(ctx, f.owner, f.device.target, id); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET serial_number=NULL WHERE device_channel_id=$1`, f.device.channel); err != nil {
		t.Fatal(err)
	}
	if err := f.service.ApproveRebind(ctx, f.owner, f.device.target, id); !errors.Is(err, ErrConflict) {
		t.Fatalf("approval replay after record change: %v", err)
	}
	if err := f.authenticate(t); !errors.Is(err, checkin.ErrUnauthenticated) {
		t.Fatalf("expected refusal after record change: %v", err)
	}
	var retained bool
	if err := pool.QueryRow(ctx, `SELECT r.consumed_at IS NULL AND r.approved_at IS NOT NULL FROM mdm_enrolment_rebind_requests r JOIN mdm_retired_device_channels d USING(device_channel_id,retirement_id) WHERE r.id=$1`, id).Scan(&retained); err != nil || !retained {
		t.Fatalf("expected unconsumed request and original retirement: %v", err)
	}
}

func TestEnrolmentReturnPolicy(t *testing.T) {
	for _, tc := range []struct {
		mode   string
		retire bool
	}{{"employee", true}, {"employee", false}, {"link", false}, {"same", true}, {"attested", true}} {
		name := "checkout"
		if tc.retire {
			name = "retirement"
		}
		t.Run(name+"/"+tc.mode, func(t *testing.T) {
			ctx := context.Background()
			f := newReturnFixture(t, tc.mode)
			if tc.retire {
				if _, err := f.service.Retire(ctx, RetirementRequest{IssueRequest: f.owner, EnrolmentID: f.device.target}); err != nil {
					t.Fatal(err)
				}
			} else {
				if _, err := f.h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET enabled=false,checked_out=true,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE device_channel_id=$1`, f.device.channel); err != nil {
					t.Fatal(err)
				}
			}
			err := f.authenticate(t)
			if tc.mode == "same" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if !errors.Is(err, checkin.ErrUnauthenticated) {
				t.Fatalf("expected return policy refusal, got %v", err)
			}
			var retired, checked, audited bool
			if err := f.h.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(SELECT FROM mdm_retired_device_channels WHERE device_channel_id=e.device_channel_id),e.checked_out,EXISTS(SELECT FROM audit_events WHERE event_type='mdm.enrolment.rebind-refused' AND subject_id=e.id AND data->>'reason'='approval-required') FROM mdm_enrolments e WHERE id=$1`, f.device.target).Scan(&retired, &checked, &audited); err != nil {
				t.Fatal(err)
			}
			if retired != tc.retire || !checked || audited != (tc.mode != "attested") {
				t.Fatalf("retired=%t checkout=%t approval request=%t", retired, checked, audited)
			}
		})
	}
}
