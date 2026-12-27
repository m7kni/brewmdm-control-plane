package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
	"github.com/smallstep/scep"
	"github.com/smallstep/scep/x509util"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/accountdriven"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/servicecert"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// readySignIn is an identity provider that is up, so account-driven enrolment
// reads what the device or browser presents instead of answering that sign-in
// is unavailable. Begin succeeds: reaching it would redirect, which fails the
// test.
type readySignIn struct{}

func (readySignIn) Ready(context.Context) bool { return true }

func (readySignIn) Begin(context.Context, uuid.UUID, string) (oidc.AuthorizationRequest, error) {
	return oidc.AuthorizationRequest{URL: "https://sign-in.example.test/authorise", BrowserCorrelation: "synthetic-correlation"}, nil
}

func (readySignIn) Complete(context.Context, uuid.UUID, string, string, string, func(pgx.Tx, oidc.EnrolmentIdentity) error) error {
	return oidc.ErrUnavailable
}

func (readySignIn) Cancel(context.Context, uuid.UUID, string, string) error {
	return oidc.ErrUnavailable
}

func (readySignIn) Recheck(context.Context, pgx.Tx, uuid.UUID, uuid.UUID) error {
	return oidc.ErrUnavailable
}

// tokenRoutes is the device-facing MDM surface on one router. The agent API,
// which has device keys and sessions of its own, is not part of it.
type tokenRoutes struct {
	origin    string
	router    chi.Router
	client    *http.Client
	authority *enrol.SCEPAuthority
}

func mountTokenRoutes(t *testing.T, h *testdb.Harness) tokenRoutes {
	t.Helper()
	pool := h.ApplicationPool()
	process, err := config.LoadOperational(os.LookupEnv)
	if err != nil {
		t.Fatal(err)
	}
	manager, factory, err := mdmImportCrypto(t.Context(), process, pool)
	if err != nil {
		t.Fatal(err)
	}
	prep, err := newMDMPreparations(process, pool, factory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { enrol.BindExternalReserver(nil) })
	routes, err := newMDMRuntime(process, pool, manager, prep.core, prep.credentials, prep.escrow, prep.verifier, nil)
	if err != nil {
		t.Fatal(err)
	}
	out := tokenRoutes{origin: process.MDMDeviceOrigin(), router: chi.NewRouter(), authority: routes.SCEP.(*mdmSCEPHandler).authority}
	limits, err := adminapi.ServiceCertificateLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if routes.ServiceCA, err = servicecert.NewBuiltInCA(pool, manager, limits, out.origin); err != nil {
		t.Fatal(err)
	}
	if routes.AccountDriven, err = accountdriven.NewHandler(accountdriven.Config{
		Pool: pool, Manager: manager, Verifier: prep.verifier, Origin: out.origin, Provider: readySignIn{},
		Offer: accountdriven.SettingsOffer(pool), OfferTx: accountdriven.SettingsOfferTx,
		Issuer: enrol.AccountDrivenIssuer{Signer: mdmEnrollmentSigner{out.authority}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := httpapi.MountMDMRoutes(out.router, *routes); err != nil {
		t.Fatal(err)
	}
	// A package manifest is fetched by an identifier shaped like a token.
	applications, err := appinstall.NewService(pool, out.origin)
	if err != nil {
		t.Fatal(err)
	}
	if err := httpapi.MountMDMApplicationRoutes(out.router, httpapi.MDMApplicationRoutesConfig{Sessions: auth.NewStore(pool), Service: applications, ExpectedOrigin: process.PublicOrigin, ManifestBytes: 1 << 20}); err != nil {
		t.Fatal(err)
	}
	out.client = &http.Client{Transport: lifecycleTransportFixture(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme+"://"+r.URL.Host != out.origin {
			return nil, errors.New("unexpected mounted fixture origin")
		}
		return out.serve(r).Result(), nil
	})}
	return out
}

func (routes tokenRoutes) serve(request *http.Request) *httptest.ResponseRecorder {
	response := httptest.NewRecorder()
	routes.router.ServeHTTP(response, request)
	return response
}

var routeParameter = regexp.MustCompile(`\{[^}]+\}`)

// present puts value everywhere the route could read a credential from: the
// path parameter, the bearer token, the enrolment cookies, the device headers,
// the body and, when asked, the query.
func (routes tokenRoutes) present(t *testing.T, method, pattern, value string, query bool) *httptest.ResponseRecorder {
	t.Helper()
	target := routes.origin + routeParameter.ReplaceAllLiteralString(pattern, value)
	if query {
		values := url.Values{"code": {value}, "state": {value}, "token": {value}, "challenge": {value}, "user-identifier": {"employee@managed.example.test"}}
		if strings.HasSuffix(pattern, "/scep") {
			values = url.Values{"operation": {"PKIOperation"}, "message": {value}}
		}
		target += "?" + values.Encode()
	}
	var body io.Reader
	if method == http.MethodPost || method == http.MethodPut {
		body = strings.NewReader(value)
	}
	request := httptest.NewRequestWithContext(t.Context(), method, target, body)
	encoded := base64.StdEncoding.EncodeToString([]byte(value))
	request.Header.Set("Authorization", "Bearer "+value)
	request.Header.Set("X-Apple-Aspen-Deviceinfo", encoded)
	request.Header.Set("Mdm-Signature", encoded)
	if strings.Contains(pattern, "/acme/") {
		request.Header.Set("Content-Type", "application/jose+json")
	}
	for _, name := range []string{"__Host-brewmdm-ade-auth-binding", "__Host-brewmdm-psso-binding", "__Host-brewmdm-account-driven"} {
		request.AddCookie(&http.Cookie{Name: name, Value: uuid.NewString() + "." + value + "." + value}) // #nosec G124 -- a request cookie carries no attributes.
	}
	return routes.serve(request)
}

// signersFrom is when every certificate from namedSigner starts to be valid. It
// is one instant for the whole run, so no result depends on which second a
// certificate was made in.
var signersFrom = time.Now().Add(-time.Minute)

// namedSigner is a device key with a certificate it signed itself, whose
// common name is the value under test. Each has a serial number of its own: the
// server knows a device by its exact certificate, and an RSA key signs the same
// contents the same way every time.
func namedSigner(t *testing.T, key *rsa.PrivateKey, commonName string) *x509.Certificate {
	t.Helper()
	serial := uuid.New()
	template := &x509.Certificate{
		SerialNumber: new(big.Int).SetBytes(serial[:]), Subject: pkix.Name{CommonName: commonName}, NotBefore: signersFrom, NotAfter: signersFrom.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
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

// mdmDevice signs its MDM messages with certificate.
func (routes tokenRoutes) mdmDevice(certificate *x509.Certificate, key *rsa.PrivateKey) *protocol.Transport {
	return protocol.NewTransport(protocol.WithClient(routes.client), protocol.WithSignMessage(), protocol.WithMDMURLs(routes.origin+mdm.ConnectPath, routes.origin+mdm.CheckInPath),
		protocol.WithIdentityProvider(func(context.Context) (*x509.Certificate, crypto.PrivateKey, error) { return certificate, key, nil }))
}

// sendMDM sends one signed MDM message and answers its status.
func sendMDM(t *testing.T, message map[string]any, send func(context.Context, io.Reader) (*http.Response, error)) int {
	t.Helper()
	body, err := plist.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	response, err := send(t.Context(), bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	return response.StatusCode
}

// requestCertificate sends a well-formed SCEP request with the given subject
// and challenge password.
func (routes tokenRoutes) requestCertificate(t *testing.T, key *rsa.PrivateKey, kind scep.MessageType, commonName, challenge string) int {
	t.Helper()
	der, err := x509util.CreateCertificateRequest(rand.Reader, &x509util.CertificateRequest{
		CertificateRequest: x509.CertificateRequest{Subject: pkix.Name{CommonName: commonName}}, ChallengePassword: challenge,
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	message, err := scep.NewCSRRequest(csr, &scep.PKIMessage{MessageType: kind, Recipients: []*x509.Certificate{routes.authority.Certificate}, SignerCert: namedSigner(t, key, commonName), SignerKey: key})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, routes.origin+"/mdm/v1/scep?operation=PKIOperation", bytes.NewReader(message.Raw))
	request.Header.Set("Content-Type", "application/x-pki-message")
	return routes.serve(request).Code
}

// acmeClient is a registered account on one of the two ACME endpoints.
type acmeClient struct {
	routes           tokenRoutes
	base, nonce, kid string
	key              *ecdsa.PrivateKey
}

func newACMEClient(t *testing.T, routes tokenRoutes, path string) *acmeClient {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client := &acmeClient{routes: routes, base: routes.origin + path, key: key}
	client.nonce = routes.serve(httptest.NewRequestWithContext(t.Context(), http.MethodHead, client.base+"new-nonce", nil)).Header().Get("Replay-Nonce")
	registered := client.post(t, "new-account", "", map[string]any{})
	if client.kid = registered.Header().Get("Location"); registered.Code != http.StatusCreated || client.kid == "" {
		t.Fatalf("%snew-account = HTTP %d", path, registered.Code)
	}
	return client
}

// post sends a signed request naming the account kid. A nil body is
// POST-as-GET.
func (client *acmeClient) post(t *testing.T, endpoint, kid string, body any) *httptest.ResponseRecorder {
	t.Helper()
	target := client.base + endpoint
	options := (&jose.SignerOptions{EmbedJWK: kid == ""}).WithHeader("url", target).WithHeader("nonce", client.nonce)
	if kid != "" {
		options.WithHeader("kid", kid)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: client.key}, options)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte{}
	if body != nil {
		if raw, err = json.Marshal(body); err != nil {
			t.Fatal(err)
		}
	}
	signed, err := signer.Sign(raw)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, target, strings.NewReader(signed.FullSerialize()))
	request.Header.Set("Content-Type", "application/jose+json")
	response := client.routes.serve(request)
	client.nonce = response.Header().Get("Replay-Nonce")
	return response
}

// Every device-facing MDM route, by whether it asks for a credential. The test
// below fails when the router mounts a route that is not listed, so a new route
// has to be classified and is then probed with the rest.
var (
	openDeviceRoutes = []string{
		"GET " + accountdriven.DiscoveryPath,
		"GET /mdm/v1/acme/directory", "GET /mdm/v1/acme/new-nonce", "HEAD /mdm/v1/acme/new-nonce",
		"GET " + enrol.ServiceACMEPath + "directory", "GET " + enrol.ServiceACMEPath + "new-nonce", "HEAD " + enrol.ServiceACMEPath + "new-nonce",
	}
	credentialDeviceRoutes = []string{
		"POST " + accountdriven.EnrollmentPath, "GET " + accountdriven.AuthenticationPattern, "GET " + accountdriven.EmployeeCallbackPath,
		"GET " + enrol.PlatformSSOStartPattern, "GET " + oidc.PlatformSSOCallbackPath, "GET " + enrol.ADEWebPath, "GET " + oidc.ADECallbackPath,
		"POST " + enrol.WatchEnrollmentPath, "POST /mdm/v1/ade/enroll", "PUT " + mdm.CheckInPath, "PUT " + mdm.ConnectPath,
		"GET /mdm/v1/applications/{manifestId}/manifest",
		"GET /mdm/v1/scep", "POST /mdm/v1/scep",
		"POST /mdm/v1/acme/new-account", "POST /mdm/v1/acme/new-order", "POST /mdm/v1/acme/account/{acmeId}", "POST /mdm/v1/acme/account/{acmeId}/orders", "POST /mdm/v1/acme/order/{acmeId}",
		"POST /mdm/v1/acme/authz/{acmeId}", "POST /mdm/v1/acme/chall/{acmeId}", "POST /mdm/v1/acme/order/{acmeId}/finalize", "POST /mdm/v1/acme/cert/{acmeId}",
		"POST " + enrol.ServiceACMEPath + "new-account", "POST " + enrol.ServiceACMEPath + "new-order",
		"POST " + enrol.ServiceACMEPath + "account/{acmeId}", "POST " + enrol.ServiceACMEPath + "account/{acmeId}/orders", "POST " + enrol.ServiceACMEPath + "order/{acmeId}", "POST " + enrol.ServiceACMEPath + "authz/{acmeId}",
		"POST " + enrol.ServiceACMEPath + "chall/{acmeId}", "POST " + enrol.ServiceACMEPath + "order/{acmeId}/finalize", "POST " + enrol.ServiceACMEPath + "cert/{acmeId}",
		"GET " + servicecert.ServiceSCEPPath, "POST " + servicecert.ServiceSCEPPath,
		"GET " + servicecert.ServiceCAIssuerPathPrefix + "{issuerId}" + servicecert.ServiceCACRLSuffix,
		"GET " + servicecert.ServiceCAIssuerPathPrefix + "{issuerId}" + servicecert.ServiceCACertificateSuffix,
	}
)

// A one-time enrolment token is worth nothing once it is spent, and the digest
// BrewMDM keeps of it, the lineage of every later renewal, was never a
// credential. Each value is presented to every device-facing MDM route, first
// in every place a route could read it and then inside well-formed SCEP, ACME
// and MDM messages.
func TestNoDeviceRouteAcceptsASpentTokenOrLineageDigest(t *testing.T) {
	ctx := t.Context()
	h, _, _, _ := hostRenewalFixture(t)
	// Platform SSO routes are mounted only with a device origin of their own.
	t.Setenv("BREWMDM_MDM_DEVICE_ORIGIN", splitDeviceOrigin)
	routes := mountTokenRoutes(t, h)

	classified := map[string]bool{}
	for _, route := range openDeviceRoutes {
		classified[route] = true
	}
	for _, route := range credentialDeviceRoutes {
		classified[route] = false
	}
	mounted := map[string]bool{}
	if err := chi.Walk(routes.router, func(method, pattern string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if !strings.HasPrefix(pattern, "/api/v1/") { // The console half of the package routes.
			mounted[method+" "+pattern] = true
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, route := range slices.Sorted(maps.Keys(mounted)) {
		if _, ok := classified[route]; !ok {
			t.Errorf("%s is mounted but not listed here: say whether it asks for a credential", route)
		}
	}
	for _, route := range slices.Sorted(maps.Keys(classified)) {
		if !mounted[route] {
			t.Errorf("%s is listed here but not mounted", route)
		}
	}
	if t.Failed() {
		t.FailNow()
	}

	// One active external issuer with a live token, and one live built-in
	// challenge. The issuer's connection cannot be opened, so a request that
	// gets as far as its CA answers 503.
	issuer, owner := uuid.New(), uuid.New()
	exec := func(statement string, arguments ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, statement, arguments...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO mdm_enrolment_issuers(id,kind,state,display_name,url_scheme,url_host,
 connection_dek_generation,connection_aad_version,connection_nonce,connection_ciphertext,connection_tag,
 trust_anchor_der,trust_anchor_sha256,trust_not_after,saved_by_user_id,saved_at,activated_by_user_id,activated_at)
VALUES($1,'external-scep','active','Fixture CA','https','ca.example.test',1,1,decode(repeat('00',12),'hex'),'\x01',decode(repeat('00',16),'hex'),
 '\x01',decode(repeat('00',32),'hex'),clock_timestamp()+interval '1 year',$2,clock_timestamp(),$2,clock_timestamp())`, issuer, owner)
	reserve := func(value, protocolName string, reservedFor *uuid.UUID) {
		t.Helper()
		digest := sha256.Sum256([]byte(value))
		if err := pgx.BeginFunc(ctx, h.MigrationPool(), func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO mdm_scep_challenges(digest,expires_at,protocol,issuer_id) VALUES($1,now()+interval '15 minutes',$2,$3)`, digest[:], protocolName, reservedFor); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask,issued_at,rights_kind) VALUES($1,$2,now(),'declared-mask')`, digest[:], enrol.AccessRights)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	material := make([]byte, 80)
	if _, err := rand.Read(material); err != nil {
		t.Fatal(err)
	}
	token, neverIssued := hex.EncodeToString(material[:16]), hex.EncodeToString(material[16:32])
	challenge := base64.RawURLEncoding.EncodeToString(material[32:64])
	reserve(token, "scep-external", &issuer)
	reserve(challenge, "scep", nil)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	// Controls: while they are live, both are credentials. The token gets past
	// admission to the issuer, and the challenge gets a certificate.
	const caChallenge = "operator-ca-static-challenge"
	if status := routes.requestCertificate(t, key, scep.PKCSReq, token, caChallenge); status != http.StatusServiceUnavailable {
		t.Fatalf("a live external token = HTTP %d, want 503 from its unreachable issuer", status)
	}
	redeemMountedHostChallenge(t, routes.client, routes.origin+"/mdm/v1/scep", routes.authority.SigningChain(), challenge, uuid.NewString())
	// Spend the token as the relay does once the CA has answered.
	recorded := namedSigner(t, key, token)
	if accepted, err := enrol.NewPostgresIdentityStore(h.ApplicationPool()).ConsumeAndRecordExternal(ctx, token, issuer, recorded); err != nil || !accepted {
		t.Fatalf("the live token was not consumed: %t, %v", accepted, err)
	}

	ledger := func() string {
		t.Helper()
		var state string
		if err := h.MigrationPool().QueryRow(ctx, `SELECT concat_ws('/',
 (SELECT count(*) FROM mdm_scep_challenges),(SELECT count(*) FROM mdm_scep_challenges WHERE consumed_at IS NOT NULL),(SELECT count(*) FROM mdm_issued_profile_rights),
 (SELECT count(*) FROM mdm_scep_identities),(SELECT count(*) FROM mdm_devices),(SELECT count(*) FROM mdm_enrolments),
 (SELECT count(*) FROM mdm_acme_orders),(SELECT count(*) FROM mdm_service_acme_orders),(SELECT count(*) FROM mdm_service_ca_issued_certificates))`).Scan(&state); err != nil {
			t.Fatal(err)
		}
		return state
	}
	before := ledger()
	if before != "2/2/2/2/0/0/0/0/0" {
		t.Fatalf("ledger before the probes = %s, want two spent reservations and their identities", before)
	}

	tokenLineage, challengeLineage := sha256.Sum256([]byte(token)), sha256.Sum256([]byte(challenge))
	spent := map[string]string{
		"the spent external token":                 token,
		"the spent external token as a UUID":       uuid.MustParse(token).String(),
		"the external lineage digest in hex":       hex.EncodeToString(tokenLineage[:]),
		"the external lineage digest in base64url": base64.RawURLEncoding.EncodeToString(tokenLineage[:]),
		"the spent built-in challenge":             challenge,
		"the built-in lineage digest in hex":       hex.EncodeToString(challengeLineage[:]),
		"the built-in lineage digest in base64url": base64.RawURLEncoding.EncodeToString(challengeLineage[:]),
	}
	enrolmentACME, serviceACME := newACMEClient(t, routes, "/mdm/v1/acme/"), newACMEClient(t, routes, enrol.ServiceACMEPath)
	for _, name := range slices.Sorted(maps.Keys(spent)) {
		value := spent[name]
		t.Run(name, func(t *testing.T) {
			for _, route := range slices.Sorted(maps.Keys(classified)) {
				method, pattern, _ := strings.Cut(route, " ")
				for _, query := range []bool{false, true} {
					response := routes.present(t, method, pattern, value, query)
					if !classified[route] {
						if response.Code < http.StatusBadRequest {
							t.Errorf("%s (query %t) = HTTP %d, want a refusal", route, query, response.Code)
						}
						continue
					}
					// An open route answers the same whoever asks.
					control := routes.present(t, method, pattern, neverIssued, query)
					if response.Code != control.Code || !bytes.Equal(response.Body.Bytes(), control.Body.Bytes()) {
						t.Errorf("%s (query %t) = HTTP %d, but HTTP %d or another body for a value never issued", route, query, response.Code, control.Code)
					}
				}
			}

			// SCEP: as the subject, as the challenge password and as both.
			for _, kind := range []scep.MessageType{scep.PKCSReq, scep.RenewalReq} {
				for _, request := range [][2]string{{value, caChallenge}, {"device", value}, {value, value}} {
					if status := routes.requestCertificate(t, key, kind, request[0], request[1]); status != http.StatusForbidden {
						t.Errorf("SCEP message type %s with the value as subject %t, as challenge %t = HTTP %d, want 403", kind, request[0] == value, request[1] == value, status)
					}
				}
			}

			// ACME: as an order identifier, as a resource and as an account.
			for _, client := range []*acmeClient{enrolmentACME, serviceACME} {
				order := map[string]any{"identifiers": []map[string]string{{"type": "permanent-identifier", "value": value}}}
				if response := client.post(t, "new-order", client.kid, order); response.Code != http.StatusBadRequest {
					t.Errorf("%snew-order = HTTP %d, want 400", client.base, response.Code)
				}
				for _, resource := range []string{"account/", "order/", "authz/", "chall/", "cert/"} {
					if response := client.post(t, resource+value, client.kid, nil); response.Code < http.StatusBadRequest {
						t.Errorf("%s%s = HTTP %d, want a refusal", client.base, resource, response.Code)
					}
				}
				if response := client.post(t, "account/"+value+"/orders", client.kid, nil); response.Code < http.StatusBadRequest {
					t.Errorf("%saccount orders = HTTP %d, want a refusal", client.base, response.Code)
				}
				if response := client.post(t, "order/"+value+"/finalize", client.kid, map[string]string{"csr": value}); response.Code < http.StatusBadRequest {
					t.Errorf("%sorder finalize = HTTP %d, want a refusal", client.base, response.Code)
				}
				if response := client.post(t, "new-order", client.base+"account/"+value, order); response.Code < http.StatusBadRequest {
					t.Errorf("%snew-order as another account = HTTP %d, want a refusal", client.base, response.Code)
				}
			}

			// MDM: a signed message whose signer is only named after the value.
			device := routes.mdmDevice(namedSigner(t, key, value), key)
			for _, exchange := range []struct {
				message map[string]any
				send    func(context.Context, io.Reader) (*http.Response, error)
			}{
				{map[string]any{"MessageType": "Authenticate", "UDID": value, "Topic": "com.apple.mgmt.fixture"}, device.DoCheckIn},
				{map[string]any{"UDID": value, "Status": "Idle"}, device.DoReportResultsAndFetchNext},
			} {
				if status := sendMDM(t, exchange.message, exchange.send); status != http.StatusBadRequest {
					t.Errorf("signed message %v = HTTP %d, want 400", exchange.message["MessageType"], status)
				}
			}
		})
	}
	if after := ledger(); after != before {
		t.Fatalf("ledger = %s after the probes, was %s", after, before)
	}

	// Control: the message the probes sent is one the server accepts, from the
	// certificate that was recorded when the token was spent and no other.
	authenticate := map[string]any{"MessageType": "Authenticate", "UDID": token, "Topic": "com.apple.mgmt.fixture"}
	if status := sendMDM(t, authenticate, routes.mdmDevice(recorded, key).DoCheckIn); status != http.StatusOK {
		t.Fatalf("Authenticate from the recorded certificate = HTTP %d, want 200", status)
	}
}
