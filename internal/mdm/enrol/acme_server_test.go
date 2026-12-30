package enrol

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/suppliedkey/suppliedkeytest"
	"github.com/smallstep/scep"
)

func acmeTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func appleTestObject(t *testing.T, ca SCEPAuthority, key *ecdsa.PrivateKey, serial, token string) []byte {
	t.Helper()
	return appleTestObjectWithUDID(t, ca, key, serial, token, "")
}

func appleTestObjectWithUDID(t *testing.T, ca SCEPAuthority, key *ecdsa.PrivateKey, serial, token, udid string) []byte {
	t.Helper()
	now := time.Now()
	leaf := &x509.Certificate{SerialNumber: randomSerial(), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 9, 1}, Value: []byte(serial)}}}
	if udid != "" {
		leaf.ExtraExtensions = append(leaf.ExtraExtensions, pkix.Extension{Id: asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 9, 2}, Value: []byte(udid)})
	}
	if token != "" {
		hash := sha256.Sum256([]byte(token))
		leaf.ExtraExtensions = append(leaf.ExtraExtensions, pkix.Extension{Id: asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 11, 1}, Value: hash[:]})
	}
	raw, err := x509.CreateCertificate(rand.Reader, leaf, ca.Certificate, &key.PublicKey, ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	obj, err := cbor.Marshal(map[string]any{"fmt": "apple", "attStmt": map[string]any{"x5c": [][]byte{raw, ca.Certificate.Raw}}})
	if err != nil {
		t.Fatal(err)
	}
	return obj
}

func TestAppleACMEFreshnessAndRoot(t *testing.T) {
	ca := hierarchyFixture(t, 1)
	key := acmeTestKey(t)
	root, err := pinnedAppleRoot()
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(root.Raw)) != "ccf59ef8fcb3017d97f8b5fa6fa90e7a3f9283f76b55ac6cf6eda8b8b949f05b" {
		t.Fatal("Apple Enterprise Attestation Root pin changed")
	}
	valid := appleTestObject(t, ca, key, "SERIAL", "fresh")
	now := time.Now()
	if _, err = verifyAppleEvidence(valid, "fresh", ca.Root, now); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		object []byte
		root   *x509.Certificate
		at     time.Time
	}{
		{"missing freshness", appleTestObject(t, ca, key, "SERIAL", ""), ca.Root, now},
		{"wrong token", appleTestObject(t, ca, key, "SERIAL", "other"), ca.Root, now},
		{"missing serial", appleTestObject(t, ca, key, "", "fresh"), ca.Root, now},
		{"untrusted", valid, root, now},
		{"expired", valid, ca.Root, now.Add(2 * time.Hour)},
	} {
		if _, err = verifyAppleEvidence(test.object, "fresh", test.root, test.at); err == nil {
			t.Error(test.name)
		}
	}
}

// Attestation evidence brings its own issuers. None of them is used to verify
// anything when its key is one that Apple does not issue.
func TestAppleACMERefusesOversizedIssuersWithoutVerifying(t *testing.T) {
	root, err := pinnedAppleRoot()
	if err != nil {
		t.Fatal(err)
	}
	object, err := cbor.Marshal(map[string]any{"fmt": "apple", "attStmt": map[string]any{"x5c": suppliedkeytest.Chain(t)}})
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	if _, err := verifyAppleEvidence(object, "fresh", root, started); !errors.Is(err, ErrIdentityRefused) {
		t.Errorf("error = %v, want %v", err, ErrIdentityRefused)
	}
	if elapsed := time.Since(started); elapsed > suppliedkeytest.Budget {
		t.Errorf("refusal took %s, want under %s: the oversized key was used", elapsed.Round(time.Millisecond), suppliedkeytest.Budget)
	}
}

func TestACMEProfileReplacement(t *testing.T) {
	for _, variant := range []Variant{VariantOTAMacOS, VariantOTAIOS} {
		config := fixtureConfig(t)
		config.Variant = variant
		previous, err := Generate(t.Context(), config, &recordingSigner{})
		if err != nil {
			t.Fatal(err)
		}
		config.Issuance.acme = true
		config.SCEPUUID = "99999999-9999-4999-8999-999999999999"
		next, err := Generate(t.Context(), config, &recordingSigner{})
		if err != nil {
			t.Fatal(err)
		}
		if err = CheckReplacement(previous.Payload, next.Payload); err != nil {
			t.Fatal(err)
		}
		content := dictionary(t, parsePlist(t, next.Payload))["PayloadContent"].([]any)
		identity := payload(t, content, "com.apple.security.acme")
		if identity["ClientIdentifier"] != config.Issuance.challenge || identity["DirectoryURL"] != "https://mdm.example.test/mdm/v1/acme/directory" || identity["HardwareBound"] != true || identity["Attest"] != true || identity["KeySize"] != 256 || identity["KeyType"] != "ECSECPrimeRandom" || payload(t, content, "com.apple.mdm")["IdentityCertificateUUID"] != identity["PayloadUUID"] {
			t.Fatal("incorrect ACME identity")
		}
		for _, field := range []string{"KeyIsExtractable", "AllowAllAppsAccess"} {
			if v, present := identity[field]; present != (variant.Platform == PlatformMacOS) || present && v != false {
				t.Error(field)
			}
		}
	}
}

func TestACMEADEIssuance(t *testing.T) {
	t.Parallel()
	f := newDeviceIdentityFixture(t, time.Hour, true)
	if ok, err := f.store.CheckChallenge(f.ctx, f.challenge); ok || err != nil {
		t.Fatal("SCEP accepted ACME challenge", err)
	}
	refused := f.request(f.ctx, t, scep.PKCSReq, f.clientCert, f.clientKey, f.challenge)
	requireSCEPRefusal(t, refused.Code, refused.Header().Get("Content-Type"), refused.Body.Bytes())
	assertInitialIdentityRollback(t, f)
	leaf, acceptedAt, polledAt := issueAttestedFixture(t, f, f.challenge)
	digest := sha256.Sum256(leaf.Raw)
	var receiptTime time.Time
	err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT a.freshness_verified_at FROM mdm_acme_enrolment_attestations a
 JOIN mdm_ade_enrolment_bridges b USING(challenge_sha256)
 JOIN audit_events log ON log.subject_id=a.order_id AND log.event_type='mdm.enrolment.acme-identity-issued'
 WHERE a.certificate_sha256=$1 AND b.initial_certificate_sha256=$1 AND a.challenge_sha256=$2 AND a.attested_serial='SERIAL'`, digest[:], f.digest[:]).Scan(&receiptTime)
	if err != nil {
		t.Fatal("missing exact ADE receipt", err)
	}
	if !polledAt.Equal(receiptTime) || !acceptedAt.Equal(receiptTime) {
		t.Fatal("challenge validation time differs from the issued certificate's attestation receipt")
	}
	activateIdentityFixture(t, f, leaf)
	if err = f.store.AuthorizeCertificate(f.ctx, leaf); err == nil {
		t.Fatal("SCEP renewal accepted an attested identity")
	}
	if err = f.store.AuthorizeIssuedCertificate(f.ctx, leaf); err != nil {
		t.Fatal("issued identity refused after check-in", err)
	}
}

func issueAttestedFixture(t *testing.T, f *identityFixture, identifier string) (*x509.Certificate, time.Time, time.Time) {
	t.Helper()
	return issueAttestedFixtureWithUDID(t, f, identifier, "")
}

func issueAttestedFixtureWithUDID(t *testing.T, f *identityFixture, identifier, udid string) (*x509.Certificate, time.Time, time.Time) {
	t.Helper()
	s, err := NewACMEIssuer("https://device.example.test", &f.authority, f.store, f.manager)
	if err != nil {
		t.Fatal(err)
	}
	ca := hierarchyFixture(t, 1)
	s.root = ca.Root
	account, device := acmeTestKey(t), acmeTestKey(t)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest("HEAD", s.base+"new-nonce", nil))
	nonce, kid := w.Header().Get("Replay-Nonce"), ""
	if nonce == "" || w.Code != 200 {
		t.Fatal("missing nonce")
	}
	post := func(url string, body any, want int) *httptest.ResponseRecorder {
		t.Helper()
		opts := (&jose.SignerOptions{EmbedJWK: kid == ""}).WithHeader("url", url).WithHeader("nonce", nonce)
		if kid != "" {
			opts.WithHeader("kid", kid)
		}
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: account}, opts)
		if err != nil {
			t.Fatal(err)
		}
		raw := []byte{}
		if body != nil {
			raw, err = json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
		}
		signed, err := signer.Sign(raw)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("POST", url, strings.NewReader(signed.FullSerialize()))
		r.Header.Set("Content-Type", "application/jose+json")
		result := httptest.NewRecorder()
		s.ServeHTTP(result, r)
		if result.Code != want {
			t.Fatalf("%s status %d, want %d", r.URL.Path, result.Code, want)
		}
		nonce = result.Header().Get("Replay-Nonce")
		return result
	}
	used := nonce
	result := post(s.base+"new-account", acmeJSON{}, 201)
	kid = result.Header().Get("Location")
	nonce = used
	if !bytes.Contains(post(kid, nil, 400).Body.Bytes(), []byte("badNonce")) {
		t.Fatal("nonce replay")
	}
	reserve, err := f.store.NewProfileIssuance(f.ctx, AccessRights)
	if err != nil {
		t.Fatal(err)
	}
	order := func(identifier string, code int) *httptest.ResponseRecorder {
		return post(s.base+"new-order", acmeJSON{"identifiers": []acmeJSON{{"type": "permanent-identifier", "value": identifier}}}, code)
	}
	order(reserve.challenge, 400)
	result = order(identifier, 201)
	location := result.Header().Get("Location")
	firstKey, firstID := account, kid
	account, kid = acmeTestKey(t), ""
	kid = post(s.base+"new-account", acmeJSON{}, 201).Header().Get("Location")
	post(location, nil, 403)
	account, kid = firstKey, firstID
	var created struct {
		Authorizations                []string
		Finalize, Status, Certificate string
	}
	if json.Unmarshal(result.Body.Bytes(), &created) != nil || len(created.Authorizations) != 1 || created.Status != "pending" {
		t.Fatal("order")
	}
	type wireChallenge struct {
		Token, URL, Type, Status string
		Validated                *time.Time
	}
	readChallenge := func() wireChallenge {
		t.Helper()
		var authz struct{ Challenges []wireChallenge }
		if json.Unmarshal(post(created.Authorizations[0], nil, 200).Body.Bytes(), &authz) != nil || len(authz.Challenges) != 1 {
			t.Fatal("authz")
		}
		return authz.Challenges[0]
	}
	challenge := readChallenge()
	attestation := func(serial string) acmeJSON {
		return acmeJSON{"attObj": acmeEncoding.EncodeToString(appleTestObjectWithUDID(t, ca, device, serial, challenge.Token, udid))}
	}
	post(challenge.URL, attestation("OTHER"), 403)
	if pending := readChallenge(); pending.Status != "pending" || pending.Validated != nil {
		t.Fatal("refused attestation changed the pending challenge")
	}
	var accepted wireChallenge
	if err = json.Unmarshal(post(challenge.URL, attestation("SERIAL"), 200).Body.Bytes(), &accepted); err != nil || accepted.Status != "valid" || accepted.Validated == nil || accepted.Validated.IsZero() {
		t.Fatal("valid challenge is missing its RFC 3339 validation time", err)
	}
	csr := func(key *ecdsa.PrivateKey) acmeJSON {
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
		if err != nil {
			t.Fatal(err)
		}
		return acmeJSON{"csr": acmeEncoding.EncodeToString(der)}
	}
	post(created.Finalize, csr(account), 400)
	post(created.Finalize, csr(device), 200)
	post(created.Finalize, csr(device), 400)
	if json.Unmarshal(post(location, nil, 200).Body.Bytes(), &created) != nil || created.Status != "valid" {
		t.Fatal("order not valid")
	}
	block, _ := pem.Decode(post(created.Certificate, nil, 200).Body.Bytes())
	if block == nil {
		t.Fatal("missing certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || leaf.CheckSignatureFrom(f.authority.Certificate) != nil || !device.PublicKey.Equal(leaf.PublicKey) {
		t.Fatal("wrong issuer or leaf")
	}
	polled := readChallenge()
	if polled.Status != "valid" || polled.Validated == nil {
		t.Fatal("missing challenge validation")
	}
	return leaf, *accepted.Validated, *polled.Validated
}

func TestACMEADEAdmission(t *testing.T) {
	for _, tc := range []struct {
		product, version string
		want             bool
	}{
		{"MacBookPro16,1", "15.0", false}, {"MacBookAir10,1", "13.6", false}, {"MacBookPro18,3", "14.0", true}, {"Mac16,1", "27.0", true}, {"VirtualMac2,1", "27.0", false}, {"iPhone15,2", "15.1", false}, {"iPhone15,2", "16.0", true},
	} {
		device, known := adeDevicePlatform(tc.product)
		if !known || acmeADEEligible(device, machineinfo.Metadata{Product: tc.product, OSVersion: tc.version}) != tc.want {
			t.Errorf("unexpected eligibility for %s on %s", tc.product, tc.version)
		}
	}
}

func TestACMEAccountReturnsOrdersURLAndListsOrders(t *testing.T) {
	t.Parallel()
	f := newDeviceIdentityFixture(t, time.Hour, true)
	enrolIssuer, err := NewACMEIssuer("https://device.example.test", &f.authority, f.store, f.manager)
	if err != nil {
		t.Fatal(err)
	}
	serviceIdentifier := acmeToken()
	serviceDigest := sha256.Sum256([]byte(serviceIdentifier))
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_service_ca_issuance_tokens(token_sha256,enrolment_id,configuration_id,revision,generation,protocol,expires_at)
 VALUES($1,$2,$3,1,1,'acme',clock_timestamp()+interval '1 hour')`, serviceDigest[:], uuid.New(), uuid.New()); err != nil {
		t.Fatal(err)
	}
	serviceIssuer, err := NewServiceACMEIssuer("https://device.example.test", f.pool, f.manager, func(context.Context, pgx.Tx, []byte, string, *x509.CertificateRequest) (*x509.Certificate, *x509.Certificate, error) {
		return nil, nil, ErrIdentityRefused
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name       string
		issuer     *ACMEIssuer
		identifier string
		service    bool
	}{
		{"enrolment", enrolIssuer, f.challenge, false},
		{"service-ca", serviceIssuer, serviceIdentifier, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			tc.issuer.ServeHTTP(w, httptest.NewRequest(http.MethodHead, tc.issuer.base+"new-nonce", nil))
			nonce := w.Header().Get("Replay-Nonce")
			if nonce == "" || w.Code != http.StatusOK {
				t.Fatalf("new-nonce = %d, nonce=%q", w.Code, nonce)
			}

			post := func(signerKey *ecdsa.PrivateKey, url, kid string, body any) *httptest.ResponseRecorder {
				t.Helper()
				opts := (&jose.SignerOptions{EmbedJWK: kid == ""}).WithHeader("url", url).WithHeader("nonce", nonce)
				if kid != "" {
					opts.WithHeader("kid", kid)
				}
				signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: signerKey}, opts)
				if err != nil {
					t.Fatal(err)
				}
				raw := []byte{}
				if body != nil {
					raw, err = json.Marshal(body)
					if err != nil {
						t.Fatal(err)
					}
				}
				signed, err := signer.Sign(raw)
				if err != nil {
					t.Fatal(err)
				}
				req := httptest.NewRequest(http.MethodPost, url, strings.NewReader(signed.FullSerialize()))
				req.Header.Set("Content-Type", "application/jose+json")
				res := httptest.NewRecorder()
				tc.issuer.ServeHTTP(res, req)
				if next := res.Header().Get("Replay-Nonce"); next != "" {
					nonce = next
				}
				return res
			}

			accountKey := acmeTestKey(t)
			created := post(accountKey, tc.issuer.base+"new-account", "", acmeJSON{})
			if created.Code != http.StatusCreated {
				t.Fatalf("new-account = %d %s, want 201", created.Code, created.Body.String())
			}
			accountURL := created.Header().Get("Location")
			if !strings.HasPrefix(accountURL, tc.issuer.base+"account/") {
				t.Fatalf("new-account Location = %q, want prefix %q", accountURL, tc.issuer.base+"account/")
			}
			wantOrders := accountURL + "/orders"

			var acct struct {
				Status string `json:"status"`
				Orders string `json:"orders"`
			}
			if err := json.Unmarshal(created.Body.Bytes(), &acct); err != nil || acct.Status != "valid" || acct.Orders != wantOrders {
				t.Errorf("new-account body = %s (err=%v), want status=valid and orders=%q", created.Body.String(), err, wantOrders)
			}

			existing := post(accountKey, tc.issuer.base+"new-account", "", acmeJSON{"onlyReturnExisting": true})
			if existing.Code != http.StatusOK || existing.Header().Get("Location") != accountURL {
				t.Fatalf("onlyReturnExisting new-account = %d Location=%q, want 200 %q", existing.Code, existing.Header().Get("Location"), accountURL)
			}
			acct = struct {
				Status string `json:"status"`
				Orders string `json:"orders"`
			}{}
			if err := json.Unmarshal(existing.Body.Bytes(), &acct); err != nil || acct.Status != "valid" || acct.Orders != wantOrders {
				t.Errorf("onlyReturnExisting body = %s (err=%v), want status=valid and orders=%q", existing.Body.String(), err, wantOrders)
			}

			fetched := post(accountKey, accountURL, accountURL, nil)
			if fetched.Code != http.StatusOK {
				t.Fatalf("POST-as-GET %s = %d %s, want 200", accountURL, fetched.Code, fetched.Body.String())
			}
			acct = struct {
				Status string `json:"status"`
				Orders string `json:"orders"`
			}{}
			if err := json.Unmarshal(fetched.Body.Bytes(), &acct); err != nil || acct.Status != "valid" || acct.Orders != wantOrders {
				t.Errorf("account body = %s (err=%v), want status=valid and orders=%q", fetched.Body.String(), err, wantOrders)
			}

			emptyOrders := post(accountKey, wantOrders, accountURL, nil)
			if emptyOrders.Code != http.StatusOK {
				t.Fatalf("POST-as-GET %s = %d %s, want 200", wantOrders, emptyOrders.Code, emptyOrders.Body.String())
			}
			var orderList struct {
				Orders []string `json:"orders"`
			}
			if err := json.Unmarshal(emptyOrders.Body.Bytes(), &orderList); err != nil || orderList.Orders == nil || len(orderList.Orders) != 0 {
				t.Fatalf("empty orders = %s (err=%v), want {\"orders\":[]}", emptyOrders.Body.String(), err)
			}

			orderRes := post(accountKey, tc.issuer.base+"new-order", accountURL, acmeJSON{"identifiers": []acmeJSON{{"type": "permanent-identifier", "value": tc.identifier}}})
			if orderRes.Code != http.StatusCreated {
				t.Fatalf("new-order = %d %s, want 201", orderRes.Code, orderRes.Body.String())
			}
			orderURL := orderRes.Header().Get("Location")
			if !strings.HasPrefix(orderURL, tc.issuer.base+"order/") {
				t.Fatalf("new-order Location = %q, want prefix %q", orderURL, tc.issuer.base+"order/")
			}

			populated := post(accountKey, wantOrders, accountURL, nil)
			if populated.Code != http.StatusOK {
				t.Fatalf("POST-as-GET %s after order = %d %s, want 200", wantOrders, populated.Code, populated.Body.String())
			}
			orderList = struct {
				Orders []string `json:"orders"`
			}{}
			if err := json.Unmarshal(populated.Body.Bytes(), &orderList); err != nil || len(orderList.Orders) != 1 || orderList.Orders[0] != orderURL {
				t.Fatalf("orders after new-order = %s (err=%v), want [%q]", populated.Body.String(), err, orderURL)
			}

			nonEmpty := post(accountKey, wantOrders, accountURL, acmeJSON{"unexpected": true})
			if nonEmpty.Code != http.StatusBadRequest || !strings.Contains(nonEmpty.Body.String(), "urn:ietf:params:acme:error:malformed") {
				t.Errorf("non-empty payload on orders = %d %s, want 400 malformed", nonEmpty.Code, nonEmpty.Body.String())
			}

			otherKey := acmeTestKey(t)
			otherCreated := post(otherKey, tc.issuer.base+"new-account", "", acmeJSON{})
			if otherCreated.Code != http.StatusCreated {
				t.Fatalf("other new-account = %d %s, want 201", otherCreated.Code, otherCreated.Body.String())
			}
			otherKid := otherCreated.Header().Get("Location")
			foreign := post(otherKey, wantOrders, otherKid, nil)
			if foreign.Code != http.StatusForbidden || !strings.Contains(foreign.Body.String(), "urn:ietf:params:acme:error:unauthorized") {
				t.Errorf("foreign account on orders = %d %s, want 403 unauthorized", foreign.Code, foreign.Body.String())
			}

			orderID := strings.TrimPrefix(orderURL, tc.issuer.base+"order/")
			if tc.service {
				if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_service_acme_orders SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, orderID); err != nil {
					t.Fatal(err)
				}
			} else {
				if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_acme_orders SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, orderID); err != nil {
					t.Fatal(err)
				}
			}
			afterExpiry := post(accountKey, wantOrders, accountURL, nil)
			if afterExpiry.Code != http.StatusOK {
				t.Fatalf("POST-as-GET %s after expiry = %d %s, want 200", wantOrders, afterExpiry.Code, afterExpiry.Body.String())
			}
			orderList = struct {
				Orders []string `json:"orders"`
			}{}
			if err := json.Unmarshal(afterExpiry.Body.Bytes(), &orderList); err != nil || orderList.Orders == nil || len(orderList.Orders) != 0 {
				t.Fatalf("orders after expiry = %s (err=%v), want {\"orders\":[]}", afterExpiry.Body.String(), err)
			}
		})
	}
}
