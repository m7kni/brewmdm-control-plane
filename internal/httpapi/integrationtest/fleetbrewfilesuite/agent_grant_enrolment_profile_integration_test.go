package fleetbrewfilesuite

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
	"github.com/smallstep/pkcs7"
)

type enrolmentProfileSigner struct {
	key         *rsa.PrivateKey
	certificate *x509.Certificate
}

func (s enrolmentProfileSigner) Sign(_ context.Context, payload []byte) ([]byte, error) {
	data, err := pkcs7.NewSignedData(payload)
	if err != nil {
		return nil, err
	}
	data.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	if err := data.AddSigner(s.certificate, s.key, pkcs7.SignerInfoConfig{}); err != nil {
		return nil, err
	}
	return data.Finish()
}

func enrolmentProfileLifecycle(kit *agentKit) *enrolmentlife.Service {
	kit.t.Helper()
	must := func(err error) {
		kit.t.Helper()
		if err != nil {
			kit.t.Fatal(err)
		}
	}
	wrapping, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x47}, 32)})
	must(err)
	var instance string
	must(kit.pool.QueryRow(kit.ctx, "SELECT instance_id FROM brewmdm_instance_identity WHERE singleton").Scan(&instance))
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(kit.pool), wrapping, rand.Reader)
	must(err)
	must(manager.Prepare(kit.ctx))
	custody, err := onboarding.NewPostgresCustody(kit.pool, manager)
	must(err)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	must(err)
	const topic = "com.apple.mgmt.synthetic-agent-enrolment"
	now := time.Now().UTC().Truncate(time.Second)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic agent enrolment signer", ExtraNames: []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}, Value: topic}}}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	must(err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	must(err)
	must(custody.ImportExisting(kit.ctx, keyDER, der, topic, "synthetic account"))
	certificate, err := x509.ParseCertificate(der)
	must(err)
	endpoint := func(path string) *url.URL {
		return &url.URL{Scheme: "https", Host: "mdm.synthetic.invalid", Path: path}
	}
	service, err := enrolmentlife.New(enrolmentlife.Config{Pool: kit.pool, Audit: audit.NewPostgresAppender(), Custody: custody, Signer: enrolmentProfileSigner{key, certificate}, SigningChain: []*x509.Certificate{certificate}, Topic: topic, CheckInURL: endpoint("/mdm/v1/checkin"), ServerURL: endpoint("/mdm/v1/connect"), SCEPURL: endpoint("/mdm/v1/scep")})
	must(err)
	return service
}

// The owner's case end to end, through the production router and the real token
// and issuing services: an Owner gives a credential the capability in the
// console, the credential issues a profile, and revoking it ends both.
func TestAgentCredentialIssuesEnrolmentProfiles(t *testing.T) {
	t.Parallel()
	var logs bytes.Buffer
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		config.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
		config.MDMEnrolmentLifecycle = &httpapi.MDMEnrolmentLifecycleRoutesConfig{Sessions: kit.sessions, Service: enrolmentProfileLifecycle(kit), ExpectedOrigin: agentKitOrigin}
	})
	const route, body = "/api/v1/mdm/enrolment-profiles", `{"platform":"macOS"}`
	expires := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	var minted struct {
		Token  apitoken.Token
		Secret string
	}
	w := kit.console("POST", "/api/v1/access/api-tokens", `{"name":"mac builder","scopes":["agent:operations","agent:enrolment-profiles"],"expiresAt":"`+expires+`"}`, "")
	if w.Code != http.StatusCreated {
		t.Fatalf("console mint = %d %s", w.Code, w.Body)
	}
	kit.decode(w, &minted)

	// Refused: nothing is issued and the refusal carries no profile.
	before := kit.snapshot("mdm_scep_challenges", "mdm_profile_issuance_receipts", "audit_events", "api_agent_resource_effects")
	readOnly, err := kit.tokens.EnableReadScopes().Mint(kit.ctx, kit.owner, apitoken.MintInput{Name: "reader", Scopes: []apitoken.Scope{apitoken.FleetRead}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	fleet, err := kit.tokens.Mint(kit.ctx, kit.owner, apitoken.MintInput{Name: "fleet", Scopes: []apitoken.Scope{apitoken.FleetConfigExport, apitoken.FleetConfigPlan, apitoken.FleetConfigApply}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		secret string
		want   int
	}{
		"credential minted without it": {kit.grant.Secret, http.StatusForbidden},
		"read-scoped token":            {readOnly.Secret, http.StatusForbidden},
		"fleet-configuration token":    {fleet.Secret, http.StatusForbidden},
		"unknown bearer":               {"bmdm_" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32)), http.StatusUnauthorized},
	} {
		if w := kit.bearer(c.secret, "POST", route, body, "refused-"+uuid.NewString()); w.Code != c.want {
			t.Errorf("%s = %d %s, want %d", name, w.Code, w.Body, c.want)
		}
	}
	kit.unchanged(before)

	// Issued, replayed and shown.
	w = kit.bearer(minted.Secret, "POST", route, body, "agent-enrolment-key-0001")
	if w.Code != http.StatusCreated {
		t.Fatalf("agent issue = %d %s", w.Code, w.Body)
	}
	response := bytes.Clone(w.Body.Bytes())
	var issued, replay enrolmentlife.IssueResult
	kit.decode(w, &issued)
	if !issued.Valid() || issued.Receipt.IssuedByOwnerUserID.String() != kit.owner.UserID || issued.Platform != enrol.PlatformMacOS {
		t.Fatalf("agent receipt = %+v", issued.Receipt)
	}
	w = kit.bearer(minted.Secret, "POST", route, body, "agent-enrolment-key-0001")
	kit.decode(w, &replay)
	if w.Code != http.StatusOK || replay.Profile != nil || !reflect.DeepEqual(replay.Receipt, issued.Receipt) {
		t.Fatalf("replay = %d %+v", w.Code, replay.Receipt)
	}
	var list struct{ Profiles []enrolmentlife.IssuedProfile }
	w = kit.console("GET", route, "", "")
	if w.Code != http.StatusOK {
		t.Fatalf("console list = %d %s", w.Code, w.Body)
	}
	kit.decode(w, &list)
	if len(list.Profiles) != 1 || list.Profiles[0].IssuanceID != issued.Receipt.IssuanceID || list.Profiles[0].Credential == nil || list.Profiles[0].Credential.Name != "mac builder" || list.Profiles[0].State != "unused" {
		t.Errorf("console list = %+v", list.Profiles)
	}
	// Another credential's list is its own, so this one is not in it.
	list.Profiles = nil
	w = kit.bearer(kit.grant.Secret, "GET", route, "", "")
	kit.decode(w, &list)
	if w.Code != http.StatusOK || len(list.Profiles) != 0 {
		t.Errorf("another credential's list = %d %+v", w.Code, list.Profiles)
	}

	// An Owner whose provider identity has ended can no longer issue
	// in the browser, and neither can the credential they minted.
	if _, err := kit.h.MigrationPool().Exec(kit.ctx, "UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp() WHERE user_id=$1", kit.owner.UserID); err != nil {
		t.Fatal(err)
	}
	if w := kit.console("POST", route, body, "browser-enrolment-key-0001"); w.Code != http.StatusUnauthorized {
		t.Errorf("a browser session whose identity ended = %d %s", w.Code, w.Body)
	}
	if w := kit.bearer(minted.Secret, "POST", route, body, "agent-enrolment-key-0002"); w.Code != http.StatusForbidden {
		t.Errorf("a credential whose Owner's identity ended = %d %s", w.Code, w.Body)
	}
	if _, err := kit.h.MigrationPool().Exec(kit.ctx, "UPDATE oidc_identities SET state='active',disabled_at=NULL WHERE user_id=$1", kit.owner.UserID); err != nil {
		t.Fatal(err)
	}

	// Revocation in the console ends the credential and its unused profile.
	if w := kit.console("DELETE", "/api/v1/access/api-tokens/"+minted.Token.ID, "", ""); w.Code != http.StatusNoContent {
		t.Fatalf("revoke = %d %s", w.Code, w.Body)
	}
	for _, key := range []string{"agent-enrolment-key-0001", "agent-enrolment-key-0003"} {
		if w := kit.bearer(minted.Secret, "POST", route, body, key); w.Code != http.StatusUnauthorized {
			t.Errorf("after revocation, key %s = %d %s", key, w.Code, w.Body)
		}
	}
	w = kit.console("GET", route, "", "")
	kit.decode(w, &list)
	if len(list.Profiles) != 1 || list.Profiles[0].State != "withdrawn" {
		t.Errorf("list after revocation = %+v", list.Profiles)
	}

	// No log line carries the profile, the challenge or the credential.
	signed, err := pkcs7.Parse(issued.Profile)
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.StdEncoding.EncodeToString(issued.Profile)
	_, after, found := strings.Cut(string(signed.Content), "<key>Challenge</key>")
	challenge := ""
	if found {
		_, after, _ = strings.Cut(after, "<string>")
		challenge, _, _ = strings.Cut(after, "</string>")
	}
	if len(challenge) != 43 || !bytes.Contains(response, []byte(encoded)) {
		t.Fatalf("canaries: challenge %d bytes, response carries profile=%t", len(challenge), bytes.Contains(response, []byte(encoded)))
	}
	digest := sha256.Sum256([]byte(challenge))
	var rows int
	if err := kit.pool.QueryRow(kit.ctx, "SELECT count(*) FROM mdm_scep_challenges WHERE digest=$1 AND consumed_at IS NULL", digest[:]).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("challenge canary matches %d rows, %v", rows, err)
	}
	for name, canary := range map[string]string{"profile": encoded[:48], "challenge": challenge, "credential": minted.Secret} {
		if strings.Contains(logs.String(), canary) {
			t.Errorf("a log line carries the %s", name)
		}
	}
	if logs.Len() == 0 {
		t.Error("the router logged nothing, so the canary check proved nothing")
	}
}
