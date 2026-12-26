package enrol

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/smallstep/scep"
)

// seedAgentIssuance stores what an agent credential's issue leaves behind for a
// challenge (#1767): the credential, its admitted use and the receipt.
func seedAgentIssuance(ctx context.Context, t *testing.T, f *identityFixture, challenge string) (token uuid.UUID) {
	t.Helper()
	user, use := uuid.New(), uuid.New()
	token = uuid.New()
	digest := sha256.Sum256([]byte(challenge))
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, []any{user, string(authz.Owner)}},
		{`INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES($1,'builder',sha256($3),$2,clock_timestamp(),clock_timestamp()+interval '1 hour')`, []any{token, user, []byte(token.String())}},
		{`INSERT INTO api_token_scopes(token_id,scope) VALUES($1,'agent:operations'),($1,'agent:enrolment-profiles')`, []any{token}},
		{`INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,request_operation,occurred_at) VALUES($1,'use','api-token',$2,$3,$3,ARRAY['agent:operations'],'POST /api/v1/mdm/enrolment-profiles',clock_timestamp())`, []any{use, user, token}},
		{`INSERT INTO mdm_profile_issuance_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,challenge_sha256,profile_uuid,mdm_uuid,scep_uuid,profile_sha256,access_rights,issued_at,expires_at,agent_use_id)
SELECT $1,sha256($2),$3,sha256($2),$4,$5,$6,$7,sha256($2),8191,issued,issued+interval '15 minutes',$8 FROM (SELECT clock_timestamp() AS issued) AS now`, []any{uuid.New(), []byte(challenge), user, digest[:], uuid.New(), uuid.New(), uuid.New(), use}},
	} {
		if _, err := f.h.ApplicationPool().Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatalf("%v: %s", err, statement.sql)
		}
	}
	testdb.EnsureIdentity(ctx, t, f.h.ApplicationPool(), user)
	return token
}

func deviceCertificate(t *testing.T) *x509.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: "synthetic device"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

// Production serves every challenge through the ADE-configured store, and the
// other compositions through the plain one. Each gates a profile an agent
// credential issued on that credential's live grant, both before it signs and
// again where it accepts the challenge.
func TestAgentIssuedChallengeFollowsItsCredential(t *testing.T) {
	t.Parallel()
	f := newIdentityFixture(t)
	plain := NewPostgresIdentityStore(f.h.ApplicationPool())
	reserve := func() string {
		t.Helper()
		issuance, err := f.store.NewProfileIssuance(f.ctx, AccessRights)
		if err != nil {
			t.Fatal(err)
		}
		return issuance.challenge
	}
	revoke := func(token uuid.UUID) {
		t.Helper()
		if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE api_tokens SET revoked_at=clock_timestamp(),revoked_by_user_id=created_by_user_id WHERE id=$1`, token); err != nil {
			t.Fatal(err)
		}
	}
	consumed := func(challenge string) (n int) {
		t.Helper()
		digest := sha256.Sum256([]byte(challenge))
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM mdm_scep_challenges WHERE digest=$1 AND consumed_at IS NOT NULL)+(SELECT count(*) FROM mdm_issued_profile_identities WHERE challenge_sha256=$1)`, digest[:]).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for name, store := range map[string]*PostgresIdentityStore{"ADE-configured": f.store, "plain": plain} {
		t.Run(name, func(t *testing.T) {
			live := reserve()
			seedAgentIssuance(f.ctx, t, f, live)
			if ok, err := store.CheckChallenge(f.ctx, live); err != nil || !ok {
				t.Fatalf("live check = %t %v", ok, err)
			}
			if ok, err := store.ConsumeAndRecord(f.ctx, live, deviceCertificate(t)); err != nil || !ok || consumed(live) != 2 {
				t.Fatalf("live accept = %t %v", ok, err)
			}
			// Revoked between the check and the accept.
			racing := reserve()
			token := seedAgentIssuance(f.ctx, t, f, racing)
			if ok, err := store.CheckChallenge(f.ctx, racing); err != nil || !ok {
				t.Fatalf("check before revocation = %t %v", ok, err)
			}
			revoke(token)
			if ok, err := store.ConsumeAndRecord(f.ctx, racing, deviceCertificate(t)); err != nil || ok {
				t.Errorf("accept after revocation = %t %v", ok, err)
			}
			if ok, err := store.CheckChallenge(f.ctx, racing); err != nil || ok {
				t.Errorf("check after revocation = %t %v", ok, err)
			}
			if consumed(racing) != 0 {
				t.Error("a refused challenge was consumed")
			}
		})
	}
	t.Run("challenge-only consume", func(t *testing.T) {
		live, withdrawn := reserve(), reserve()
		seedAgentIssuance(f.ctx, t, f, live)
		revoke(seedAgentIssuance(f.ctx, t, f, withdrawn))
		if ok, err := plain.Consume(f.ctx, withdrawn); err != nil || ok || consumed(withdrawn) != 0 {
			t.Errorf("withdrawn consume = %t %v", ok, err)
		}
		if ok, err := plain.Consume(f.ctx, live); err != nil || !ok || consumed(live) != 1 {
			t.Errorf("live consume = %t %v", ok, err)
		}
	})
	t.Run("SCEP request", func(t *testing.T) {
		withdrawn := reserve()
		revoke(seedAgentIssuance(f.ctx, t, f, withdrawn))
		out := f.request(f.ctx, t, scep.PKCSReq, f.clientCert, f.clientKey, withdrawn)
		requireSCEPRefusal(t, out.Code, out.Header().Get("Content-Type"), out.Body.Bytes())
		if out.Code != http.StatusForbidden || consumed(withdrawn) != 0 {
			t.Errorf("withdrawn SCEP = %d", out.Code)
		}
		live := reserve()
		seedAgentIssuance(f.ctx, t, f, live)
		if out := f.request(f.ctx, t, scep.PKCSReq, f.clientCert, f.clientKey, live); out.Code != http.StatusOK {
			t.Errorf("live SCEP = %d %s", out.Code, out.Body)
		}
	})
}
