package enrol

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/smallstep/pkcs7"
)

// bindActiveIssuer routes profile reservations to issuer, as composition does
// for the active external issuer. The binding is process-wide, so a test that
// uses it does not run in parallel.
func bindActiveIssuer(t *testing.T, issuer uuid.UUID) {
	t.Helper()
	BindExternalReserver(&fixedReserver{reservation: ExternalReservation{IssuerID: issuer, CAChallenge: externalTestChallenge}, active: true})
	t.Cleanup(func() { BindExternalReserver(nil) })
}

// requireExternalShape checks what a device reads from an external profile:
// BrewMDM's own SCEP URL, the CA's challenge, and a subject that is only the
// one-time token. It answers the token.
func requireExternalShape(t *testing.T, content []byte) string {
	t.Helper()
	settings := dictionary(t, payload(t, dictionary(t, parsePlist(t, content))["PayloadContent"].([]any), "com.apple.security.scep")["PayloadContent"])
	if settings["URL"] != "https://mdm.example.test/mdm/v1/scep" || settings["Challenge"] != externalTestChallenge {
		t.Fatalf("SCEP URL = %v, carries the CA challenge: %t", settings["URL"], settings["Challenge"] == externalTestChallenge)
	}
	var name []any
	if subject, ok := settings["Subject"].([]any); ok && len(subject) == 1 {
		if set, ok := subject[0].([]any); ok && len(set) == 1 {
			name, _ = set[0].([]any)
		}
	}
	if len(name) != 2 || name[0] != "CN" {
		t.Fatalf("SCEP subject = %v, want one common name", settings["Subject"])
	}
	token, ok := name[1].(string)
	if !ok || !ExternalToken(token) {
		t.Fatal("the SCEP subject is not a one-time token")
	}
	return token
}

// requireExternalReservation checks that token is live and reserved for issuer.
func requireExternalReservation(ctx context.Context, t *testing.T, pool *pgxpool.Pool, token string, issuer uuid.UUID) {
	t.Helper()
	digest := sha256.Sum256([]byte(token))
	var reserved bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_scep_challenges c JOIN mdm_issued_profile_rights r ON r.challenge_sha256=c.digest
 WHERE c.digest=$1 AND c.protocol='scep-external' AND c.issuer_id=$2 AND c.consumed_at IS NULL)`, digest[:], issuer).Scan(&reserved); err != nil || !reserved {
		t.Fatalf("the token is not reserved for the active issuer: %v", err)
	}
}

func signedContent(t *testing.T, raw []byte) []byte {
	t.Helper()
	signed, err := pkcs7.Parse(raw)
	if err != nil || signed.Verify() != nil {
		t.Fatal("the profile is not signed")
	}
	return signed.Content
}

// With an external issuer active, a profile from account-driven enrolment and
// one from the host command carry the external shape.
func TestAccountDrivenAndHostProfilesCarryTheExternalShape(t *testing.T) {
	f := newIdentityFixture(t)
	config := fixtureConfig(t)
	storeIssuerPush(f.ctx, t, f.h.ApplicationPool(), f.manager, &config)
	prepared, err := PrepareAccountDrivenPush(f.ctx, f.pool, f.manager)
	if err != nil {
		t.Fatal(err)
	}
	config.SigningChain = f.authority.chain()
	signer := &issuerTestSigner{f.authority}
	issuer := seedActiveIssuer(t, f)
	bindActiveIssuer(t, issuer)

	accountDriven := config
	accountDriven.PushCertificate = nil
	for _, mode := range []string{"BYOD", "ADDE"} {
		t.Run("account-driven "+mode, func(t *testing.T) {
			var raw []byte
			var digest [32]byte
			if err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
				var issueErr error
				raw, digest, _, issueErr = AccountDrivenIssuer{Profile: accountDriven, Signer: signer, Push: prepared}.Issue(f.ctx, tx, "iPhone", mode, "employee@managed.example.test")
				return issueErr
			}); err != nil {
				t.Fatal(err)
			}
			token := requireExternalShape(t, signedContent(t, raw))
			if sha256.Sum256([]byte(token)) != digest {
				t.Fatal("the lineage returned to the caller is not the token's")
			}
			requireExternalReservation(f.ctx, t, f.pool, token, issuer)
		})
	}
	t.Run("host command", func(t *testing.T) {
		raw, err := NewPostgresIdentityStore(f.pool).IssueHostProfile(f.ctx, config, AccessRights, signer)
		if err != nil {
			t.Fatal(err)
		}
		token := requireExternalShape(t, signedContent(t, raw))
		requireExternalReservation(f.ctx, t, f.pool, token, issuer)
	})
}

// With the identity protocol at acme, an active external issuer changes
// nothing: the profile is the same bytes, but for the one-time identifier.
func TestAttestedProfileIgnoresTheActiveIssuer(t *testing.T) {
	f := newDeviceIdentityFixture(t, time.Hour, true)
	issuer := seedActiveIssuer(t, f)
	config := fixtureConfig(t)
	render := func() []byte {
		t.Helper()
		var digest [32]byte
		if err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
			var now time.Time
			err := tx.QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&now)
			if err == nil {
				config.Issuance, digest, err = ReserveDeviceProfile(f.ctx, tx, AccessRights, now)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		var builtIn bool
		if err := f.pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_scep_challenges WHERE digest=$1 AND protocol='acme' AND issuer_id IS NULL)`, digest[:]).Scan(&builtIn); err != nil || !builtIn {
			t.Fatalf("the identifier is not reserved for the built-in CA: %v", err)
		}
		profile, err := Generate(f.ctx, config, &recordingSigner{})
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Count(profile.Payload, []byte(config.Issuance.challenge)) == 0 {
			t.Fatal("the profile does not carry its identifier")
		}
		return bytes.ReplaceAll(profile.Payload, []byte(config.Issuance.challenge), []byte("one-time-identifier"))
	}
	before := render()
	bindActiveIssuer(t, issuer)
	after := render()
	if !bytes.Equal(before, after) || bytes.Contains(after, []byte(externalTestChallenge)) {
		t.Fatal("an active external issuer changed an attested profile")
	}
}

// acmeAccount is a registered ACME client of one issuer.
type acmeAccount struct {
	issuer     *ACMEIssuer
	key        *ecdsa.PrivateKey
	nonce, kid string
}

func newACMEAccount(t *testing.T, issuer *ACMEIssuer) *acmeAccount {
	t.Helper()
	client := &acmeAccount{issuer: issuer, key: acmeTestKey(t)}
	response := httptest.NewRecorder()
	issuer.ServeHTTP(response, httptest.NewRequest(http.MethodHead, issuer.base+"new-nonce", nil))
	client.nonce = response.Header().Get("Replay-Nonce")
	registered := client.post(t, "new-account", acmeJSON{})
	client.kid = registered.Header().Get("Location")
	if registered.Code != http.StatusCreated || client.kid == "" {
		t.Fatalf("new-account = HTTP %d", registered.Code)
	}
	return client
}

func (client *acmeAccount) post(t *testing.T, endpoint string, body acmeJSON) *httptest.ResponseRecorder {
	t.Helper()
	url := client.issuer.base + endpoint
	options := (&jose.SignerOptions{EmbedJWK: client.kid == ""}).WithHeader("url", url).WithHeader("nonce", client.nonce)
	if client.kid != "" {
		options.WithHeader("kid", client.kid)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: client.key}, options)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.Sign(raw)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, url, strings.NewReader(signed.FullSerialize()))
	request.Header.Set("Content-Type", "application/jose+json")
	response := httptest.NewRecorder()
	client.issuer.ServeHTTP(response, request)
	client.nonce = response.Header().Get("Replay-Nonce")
	return response
}

// The ACME endpoint opens an order only for an identifier reserved for ACME.
// An external token is refused by its length. A value of the right length
// whose reservation is external, or is for built-in SCEP, is refused by the
// reservation's protocol.
func TestACMENewOrderRefusesExternalTokens(t *testing.T) {
	t.Parallel()
	f := newDeviceIdentityFixture(t, time.Hour, true)
	issuer := seedActiveIssuer(t, f)
	reserve := func(reserver ExternalReserver) string {
		t.Helper()
		var issuance ProfileIssuance
		if err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
			var err error
			issuance, _, err = reserveProfileIssuanceWith(f.ctx, tx, AccessRights, time.Now(), "scep", false, reserver)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return issuance.challenge
	}
	external := reserve(&fixedReserver{reservation: ExternalReservation{IssuerID: issuer, CAChallenge: externalTestChallenge}, active: true})
	builtIn, fenced := reserve(nil), reserve(nil)
	fencedDigest := sha256.Sum256([]byte(fenced))
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_scep_challenges SET protocol='scep-external',issuer_id=$2 WHERE digest=$1`, fencedDigest[:], issuer); err != nil {
		t.Fatal(err)
	}
	server, err := NewACMEIssuer("https://device.example.test", &f.authority, f.store, f.manager)
	if err != nil {
		t.Fatal(err)
	}
	client := newACMEAccount(t, server)
	order := func(identifier string) *httptest.ResponseRecorder {
		t.Helper()
		return client.post(t, "new-order", acmeJSON{"identifiers": []acmeJSON{{"type": "permanent-identifier", "value": identifier}}})
	}
	orders := func() int {
		t.Helper()
		var count int
		if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_acme_orders`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	for name, identifier := range map[string]string{
		"an external token":                          external,
		"an identifier with an external reservation": fenced,
		"a built-in SCEP challenge":                  builtIn,
	} {
		response := order(identifier)
		if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "rejectedIdentifier") {
			t.Errorf("new-order with %s = HTTP %d", name, response.Code)
		}
	}
	if opened := orders(); opened != 0 {
		t.Fatalf("refused identifiers opened %d orders", opened)
	}
	// The same client with an identifier reserved for ACME gets its order.
	if response := order(f.challenge); response.Code != http.StatusCreated || orders() != 1 {
		t.Fatalf("new-order with an ACME identifier = HTTP %d", response.Code)
	}
}
