package enrol

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/smallstep/pkcs7"
	"github.com/smallstep/scep"
)

func TestAccountDrivenProfilesCarryTheirRightsThroughSCEP(t *testing.T) {
	t.Parallel()
	f := newIdentityFixture(t)
	// The preparation has released its connection on return. Issuing below
	// uses this same pool, whose application connection cap is one.
	config := fixtureConfig(t)
	storeIssuerPush(f.ctx, t, f.h.ApplicationPool(), f.manager, &config)
	prepared, err := PrepareAccountDrivenPush(f.ctx, f.pool, f.manager)
	if err != nil {
		t.Fatal(err)
	}
	config.PushCertificate = nil
	config.SigningChain = f.authority.chain()
	issuer := AccountDrivenIssuer{Profile: config, Signer: &issuerTestSigner{f.authority}, Push: prepared}
	authority, client, key := f.authority, f.clientCert, f.clientKey
	const account = "employee@managed.example.test"
	for _, family := range []string{"Mac", "iPhone", "iPad"} {
		for _, mode := range []string{"BYOD", "ADDE"} {
			t.Run(family+"/"+mode, func(t *testing.T) {
				var cms []byte
				checkNamespace := family == "Mac" && mode == "ADDE"
				var digest [32]byte
				var rights int64
				err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
					var issueErr error
					cms, digest, rights, issueErr = issuer.Issue(f.ctx, tx, family, mode, account)
					if issueErr != nil || !checkNamespace {
						return issueErr
					}
					return recordAccountDrivenFixtureIssuance(t, f, tx, account, digest[:], rights)
				})
				if err != nil {
					t.Fatal(err)
				}
				signed, err := pkcs7.Parse(cms)
				if err != nil || signed.Verify() != nil {
					t.Fatal("returned profile is missing its CMS signature")
				}
				root := dictionary(t, parsePlist(t, signed.Content))
				payloads := root["PayloadContent"].([]any)
				mdmPayload := payload(t, payloads, "com.apple.mdm")
				if mdmPayload["EnrollmentMode"] != mode || mdmPayload["AssignedManagedAppleID"] != account {
					t.Fatal("profile does not carry its account and mode")
				}
				wantRights, wantKind := int64(8191), "declared-mask"
				if mode == "BYOD" {
					wantRights, wantKind = 0, "fixed-user-enrollment"
					if _, ok := mdmPayload["AccessRights"]; ok {
						t.Fatal("User Enrolment profile declares AccessRights")
					}
				} else if mdmPayload["AccessRights"] != int(wantRights) {
					t.Fatal("Device Enrolment profile lacks its declared AccessRights")
				}
				if rights != wantRights {
					t.Fatalf("reserved mask = %d, want %d", rights, wantRights)
				}

				identity := payload(t, payloads, "com.apple.security.scep")
				challenge := dictionary(t, identity["PayloadContent"])["Challenge"].(string)
				if sha256.Sum256([]byte(challenge)) != digest {
					t.Fatal("delivered challenge differs from the reserved lineage")
				}
				csr := certificateRequest(t, key, "account-driven-client", challenge)
				wire := scepRequest(t, scep.PKCSReq, authority.Certificate, client, key, csr)
				request := func() *httptest.ResponseRecorder {
					out := httptest.NewRecorder()
					r := httptest.NewRequestWithContext(f.ctx, http.MethodPost, "https://mdm.example.test/mdm/v1/scep?operation=PKIOperation", bytes.NewReader(wire))
					authority.ServeHTTP(out, r)
					return out
				}
				if checkNamespace {
					var template []byte
					if err := f.pool.QueryRow(f.ctx, `SELECT template FROM mdm_identity_renewal_profiles WHERE lineage_sha256=$1`, digest[:]).Scan(&template); err != nil {
						t.Fatal(err)
					}
					retained := dictionary(t, parsePlist(t, template))
					renewed := payload(t, retained["PayloadContent"].([]any), "com.apple.mdm")
					if renewed["EnrollmentMode"] != mode || renewed["AssignedManagedAppleID"] != account || bytes.Contains(template, []byte(challenge)) {
						t.Fatal("renewal template lost its binding or retained the original challenge")
					}
					if _, err := f.pool.Exec(f.ctx, `UPDATE scim_identities SET user_name='other@managed.example.test' WHERE external_id='employee'`); err != nil {
						t.Fatal(err)
					}
					if refusal := request(); refusal.Code != http.StatusForbidden {
						t.Fatalf("SCEP after directory rename = %d, want 403", refusal.Code)
					}
					if _, err := f.pool.Exec(f.ctx, `UPDATE scim_identities SET user_name=$1 WHERE external_id='employee'`, account); err != nil {
						t.Fatal(err)
					}
				}
				out := request()
				if out.Code != http.StatusOK {
					t.Fatalf("SCEP response = %d, want 200", out.Code)
				}
				response, err := scep.ParsePKIMessage(out.Body.Bytes(), scep.WithCACerts(authority.chain()))
				if err != nil || response.DecryptPKIEnvelope(client, key) != nil || response.Certificate == nil {
					t.Fatal("SCEP response did not issue a certificate for the profile")
				}
				certDigest := sha256.Sum256(response.Certificate.Raw)
				var stored []byte
				var gotKind string
				var gotRights int64
				err = f.pool.QueryRow(f.ctx, `
					SELECT link.challenge_sha256,r.rights_kind,r.rights_mask
					FROM mdm_issued_profile_identities link
					JOIN mdm_issued_profile_rights r USING(challenge_sha256)
					WHERE link.certificate_sha256=$1`, certDigest[:]).Scan(&stored, &gotKind, &gotRights)
				if err != nil || !bytes.Equal(stored, digest[:]) || gotKind != wantKind || gotRights != wantRights {
					t.Fatalf("issued identity rights = %q/%d, want %q/%d with its challenge: %v", gotKind, gotRights, wantKind, wantRights, err)
				}
				if checkNamespace {
					service := checkin.NewPostgresService(f.pool, nil)
					service.RequireIssuedIdentity()
					auth := mdm.Authenticate{Enrollment: mdm.Enrollment{EnrollmentID: "account-driven-user-channel"}, Topic: "com.apple.mgmt.fixture-topic"}
					if err := service.AuthenticateWithCertificate(f.ctx, response.Certificate, &auth); !errors.Is(err, checkin.ErrUnauthenticated) {
						t.Fatalf("Device Enrolment certificate used with EnrollmentID: %v, want refusal", err)
					}
					auth.Enrollment = mdm.Enrollment{UDID: "account-driven-device-channel"}
					if err := service.AuthenticateWithCertificate(f.ctx, response.Certificate, &auth); err != nil {
						t.Fatalf("same Device Enrolment certificate with UDID was refused: %v", err)
					}
				}
				if replay := request(); replay.Code != http.StatusForbidden {
					t.Fatalf("spent account-driven SCEP challenge returned %d, want 403", replay.Code)
				}
			})
		}
	}
}

// Seed the already-admitted account at the issuer fixture boundary. Exercise the
// same state changes and deferred linkage as a real profile delivery.
func recordAccountDrivenFixtureIssuance(t *testing.T, f *identityFixture, tx pgx.Tx, account string, challenge []byte, rights int64) error {
	t.Helper()
	connection, user, identity, directory, ceremony := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	for _, row := range []struct {
		query string
		args  []any
	}{
		{`INSERT INTO users (id,role,state) VALUES ($1,NULL,'active')`, []any{user}},
		{`INSERT INTO oidc_connections (id,issuer,client_id,client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,config_revision,config_digest)
 VALUES ($1,'https://issuer.example.test','fixture','secret://oidc/test','version/1','client_secret_basic','https://console.example.test/callback','https://issuer.example.test/discovery',sha256('discovery'),'https://issuer.example.test/authorize','https://issuer.example.test/token','https://issuer.example.test/jwks',1,sha256('config'))`, []any{connection}},
		{`INSERT INTO oidc_identities (id,connection_id,issuer,subject,user_id) VALUES ($1,$2,'https://issuer.example.test','employee',$3)`, []any{identity, connection, user}},
		{`INSERT INTO scim_identities (id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at,connection_id)
 VALUES ($1,'employee',$2,$3,$4,'https://issuer.example.test','employee',true,clock_timestamp(),clock_timestamp(),$5)`, []any{directory, account, user, identity, connection}},
		{`INSERT INTO mdm_account_driven_ceremonies (id,state,mode,model_family,request_sha256,signer_sha256,anchor_sha256,start_sha256,expires_at)
 VALUES ($1,'challenged','ADDE','Mac',sha256('request'),sha256('signer'),sha256('anchor'),sha256('reference'),clock_timestamp()+interval '1 minute')`, []any{ceremony}},
		{`UPDATE mdm_account_driven_ceremonies SET state='started',start_sha256=NULL,browser_sha256=sha256('browser'),account=$2 WHERE id=$1`, []any{ceremony, account}},
		{`UPDATE mdm_account_driven_ceremonies SET state='authenticated',oidc_identity_id=$2,user_id=$3,scim_identity_id=$4,token_sha256=sha256('access'),token_expires_at=clock_timestamp()+interval '1 minute' WHERE id=$1`, []any{ceremony, identity, user, directory}},
		{`UPDATE mdm_account_driven_ceremonies SET state='redeemed',challenge_sha256=$2 WHERE id=$1`, []any{ceremony, challenge}},
		{`INSERT INTO mdm_account_driven_issuances (challenge_sha256,rights_kind,rights_mask,ceremony_id,mode,account,oidc_identity_id,user_id)
 VALUES ($1,'declared-mask',$2,$3,'ADDE',$4,$5,$6)`, []any{challenge, rights, ceremony, account, identity, user}},
	} {
		if _, err := tx.Exec(f.ctx, row.query, row.args...); err != nil {
			return err
		}
	}
	return nil
}
