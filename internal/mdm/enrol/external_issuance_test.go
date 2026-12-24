package enrol

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/smallstep/scep"
	"github.com/smallstep/scep/x509util"
)

const (
	externalTestSubject   = "0123456789abcdef0123456789abcdef"
	externalTestChallenge = "operator-ca-static-challenge"
)

// recordingTx records statements instead of running them. Only Exec is
// implemented: a reservation and a retained template make no other call.
type recordingTx struct {
	pgx.Tx
	statements []string
	arguments  [][]any
}

func (tx *recordingTx) Exec(_ context.Context, statement string, arguments ...any) (pgconn.CommandTag, error) {
	tx.statements = append(tx.statements, statement)
	tx.arguments = append(tx.arguments, arguments)
	return pgconn.CommandTag{}, nil
}

type fixedReserver struct {
	reservation ExternalReservation
	active      bool
	err         error
	calls       int
}

func (reserver *fixedReserver) ActiveExternalIssuer(context.Context, pgx.Tx) (ExternalReservation, bool, error) {
	reserver.calls++
	return reserver.reservation, reserver.active, reserver.err
}

func TestExternalTokenShape(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]bool{
		externalTestSubject:                  true,
		strings.ToUpper(externalTestSubject): false,
		externalTestSubject[:31]:             false,
		externalTestSubject + "0":            false,
		"0123456789abcdef0123456789abcdeg":   false,
		"":                                   false,
		"7CF2A510-2F81-40A4-AC4D-3456592F1":  false,
	} {
		if got := ExternalToken(value); got != want {
			t.Errorf("ExternalToken(%q) = %t, want %t", value, got, want)
		}
	}
}

// The reservation is the one place that decides which issuer a profile is
// for. An active external issuer takes SCEP profiles only, and its token is
// fenced from the built-in paths by its protocol value.
func TestReservationFencesExternalTokensByProtocol(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Now().UTC()
	issuer := uuid.MustParse("22222222-2222-4222-8222-222222222222")
	active := func() *fixedReserver {
		return &fixedReserver{reservation: ExternalReservation{IssuerID: issuer, CAChallenge: externalTestChallenge}, active: true}
	}

	t.Run("SCEP with an active external issuer", func(t *testing.T) {
		t.Parallel()
		tx, reserver := &recordingTx{}, active()
		issuance, digest, err := reserveProfileIssuanceWith(ctx, tx, AccessRights, now, "scep", false, reserver)
		if err != nil {
			t.Fatal(err)
		}
		if !ExternalToken(issuance.challenge) || issuance.caChallenge != externalTestChallenge || issuance.acme || digest != sha256.Sum256([]byte(issuance.challenge)) {
			t.Fatalf("issuance = %+v", issuance)
		}
		if len(tx.statements) != 2 || !strings.Contains(tx.statements[0], "'scep-external'") || !strings.Contains(tx.statements[0], "issuer_id") {
			t.Fatalf("statements = %q", tx.statements)
		}
		if len(tx.arguments[0]) != 3 || !bytes.Equal(tx.arguments[0][0].([]byte), digest[:]) || tx.arguments[0][2] != any(issuer) {
			t.Fatalf("token arguments = %v", tx.arguments[0])
		}
		if expiry, ok := tx.arguments[0][1].(time.Time); !ok || !expiry.Equal(now.Add(15*time.Minute)) {
			t.Fatalf("token expiry = %v", tx.arguments[0][1])
		}
	})

	for name, fixture := range map[string]struct {
		protocol string
		reserver ExternalReserver
		consults int
	}{
		"ACME stays on the built-in CA":       {"acme", active(), 0},
		"SCEP with no active external issuer": {"scep", &fixedReserver{}, 1},
		"SCEP before composition binds":       {"scep", nil, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tx := &recordingTx{}
			issuance, digest, err := reserveProfileIssuanceWith(ctx, tx, AccessRights, now, fixture.protocol, false, fixture.reserver)
			if err != nil {
				t.Fatal(err)
			}
			if len(issuance.challenge) != 43 || issuance.caChallenge != "" || issuance.acme != (fixture.protocol == "acme") || digest != sha256.Sum256([]byte(issuance.challenge)) {
				t.Fatalf("issuance = %+v", issuance)
			}
			if len(tx.statements) != 2 || strings.Contains(tx.statements[0], "scep-external") || len(tx.arguments[0]) != 3 || tx.arguments[0][2] != any(fixture.protocol) {
				t.Fatalf("statements = %q, arguments = %v", tx.statements, tx.arguments)
			}
			if reserver, ok := fixture.reserver.(*fixedReserver); ok && reserver.calls != fixture.consults {
				t.Fatalf("reserver consulted %d times, want %d", reserver.calls, fixture.consults)
			}
		})
	}

	t.Run("a failing or incomplete issuer reserves nothing", func(t *testing.T) {
		t.Parallel()
		for _, reserver := range []*fixedReserver{
			{err: errors.New("issuer store unavailable")},
			{reservation: ExternalReservation{IssuerID: issuer}, active: true},
		} {
			tx := &recordingTx{}
			if _, _, err := reserveProfileIssuanceWith(ctx, tx, AccessRights, now, "scep", false, reserver); err == nil || len(tx.statements) != 0 {
				t.Fatalf("reservation = %v with %d statements", err, len(tx.statements))
			}
		}
	})
}

// An external profile must carry the CA's challenge where the device will put
// it in its request, and BrewMDM's token where BrewMDM can still read it.
func TestExternalProfileCarriesTheCAChallengeAndTheTokenSubject(t *testing.T) {
	t.Parallel()
	builtIn := fixtureConfig(t)
	external := builtIn
	external.Issuance = ProfileIssuance{challenge: externalTestSubject, caChallenge: externalTestChallenge, accessRights: AccessRights}
	read := func(config Config) (map[string]any, []byte) {
		profile, err := Generate(context.Background(), config, &recordingSigner{})
		if err != nil {
			t.Fatal(err)
		}
		content := dictionary(t, parsePlist(t, profile.Payload))["PayloadContent"].([]any)
		settings, ok := payload(t, content, "com.apple.security.scep")["PayloadContent"].(map[string]any)
		if !ok {
			t.Fatal("SCEP settings are missing")
		}
		return settings, profile.Payload
	}
	before, beforeRaw := read(builtIn)
	after, afterRaw := read(external)
	if after["Challenge"] != externalTestChallenge || before["Challenge"] != builtIn.Issuance.challenge {
		t.Fatalf("Challenge = %v (built-in %v)", after["Challenge"], before["Challenge"])
	}
	if bytes.Count(afterRaw, []byte(externalTestSubject)) != 1 || bytes.Count(afterRaw, []byte(externalTestChallenge)) != 1 {
		t.Fatal("the external profile must carry the token once and the CA challenge once")
	}
	// The token replaces the payload UUID in the subject and nowhere else.
	if got, want := bytes.Count(afterRaw, []byte(builtIn.SCEPUUID)), bytes.Count(beforeRaw, []byte(builtIn.SCEPUUID))-1; got != want {
		t.Fatalf("payload UUID appears %d times in the external profile, want %d", got, want)
	}
	if reflect.DeepEqual(before["Subject"], after["Subject"]) {
		t.Fatal("the external subject must differ from the built-in one")
	}
	// Everything but the challenge and the subject is the built-in payload.
	for _, settings := range []map[string]any{before, after} {
		delete(settings, "Challenge")
		delete(settings, "Subject")
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("the external SCEP payload changed more than its challenge and subject:\n%v\n%v", before, after)
	}
}

// The template kept for renewal is the same whoever issued the identity, so
// an operator CA's challenge is never stored outside custody.
func TestRetainedRenewalTemplateIsTheSameForEveryIssuer(t *testing.T) {
	t.Parallel()
	builtIn := fixtureConfig(t)
	external := builtIn
	external.Issuance = ProfileIssuance{challenge: externalTestSubject, caChallenge: externalTestChallenge, accessRights: AccessRights}
	retained := func(config Config) []byte {
		tx := &recordingTx{}
		if err := RetainRenewalProfile(context.Background(), tx, [32]byte{1}, config); err != nil {
			t.Fatal(err)
		}
		if len(tx.arguments) != 1 || len(tx.arguments[0]) != 2 {
			t.Fatalf("retained arguments = %v", tx.arguments)
		}
		return tx.arguments[0][1].([]byte)
	}
	canonical, template := retained(builtIn), retained(external)
	if !bytes.Equal(canonical, template) {
		t.Fatal("an external identity retained a different renewal template")
	}
	if bytes.Contains(template, []byte(externalTestChallenge)) || bytes.Contains(template, []byte(externalTestSubject)) {
		t.Fatal("the retained template holds the CA challenge or the token")
	}
}

func externalRequest(t *testing.T, key *rsa.PrivateKey, template x509util.CertificateRequest) *x509.CertificateRequest {
	t.Helper()
	der, err := x509util.CreateCertificateRequest(rand.Reader, &template, key)
	if err != nil {
		t.Fatal(err)
	}
	request, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	return request
}

func TestExternalRequestAllowList(t *testing.T) {
	t.Parallel()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyUsage, err := asn1.Marshal(asn1.BitString{Bytes: []byte{0x80}, BitLength: 1})
	if err != nil {
		t.Fatal(err)
	}
	subject := pkix.Name{CommonName: externalTestSubject}
	for name, fixture := range map[string]struct {
		token    string
		template x509.CertificateRequest
		want     bool
	}{
		"the token alone":      {externalTestSubject, x509.CertificateRequest{Subject: subject}, true},
		"a key usage ask":      {externalTestSubject, x509.CertificateRequest{Subject: subject, ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Critical: true, Value: keyUsage}}}, true},
		"another token":        {strings.Repeat("f", 32), x509.CertificateRequest{Subject: subject}, false},
		"a malformed token":    {"device-1", x509.CertificateRequest{Subject: pkix.Name{CommonName: "device-1"}}, false},
		"an organisation":      {externalTestSubject, x509.CertificateRequest{Subject: pkix.Name{CommonName: externalTestSubject, Organization: []string{"Example"}}}, false},
		"a second name":        {externalTestSubject, x509.CertificateRequest{Subject: pkix.Name{CommonName: externalTestSubject, ExtraNames: []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "admin"}}}}, false},
		"a DNS name":           {externalTestSubject, x509.CertificateRequest{Subject: subject, DNSNames: []string{"vpn.example.test"}}, false},
		"an email address":     {externalTestSubject, x509.CertificateRequest{Subject: subject, EmailAddresses: []string{"owner@example.com"}}, false},
		"another extension":    {externalTestSubject, x509.CertificateRequest{Subject: subject, ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Value: []byte{0x30, 0x03, 0x01, 0x01, 0xff}}}}, false},
		"an empty common name": {externalTestSubject, x509.CertificateRequest{}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			request := externalRequest(t, key, x509util.CertificateRequest{CertificateRequest: fixture.template, ChallengePassword: externalTestChallenge})
			if got := ExternalRequestAllowed(fixture.token, request); got != fixture.want {
				t.Fatalf("ExternalRequestAllowed = %t, want %t", got, fixture.want)
			}
		})
	}
	if ExternalRequestAllowed(externalTestSubject, nil) {
		t.Fatal("a missing request was allowed")
	}
}

// scriptedExternal is the relay as the SCEP handler sees it. It signs with an
// operator CA of its own, so a reply can be told apart from a built-in one.
type scriptedExternal struct {
	ca        *x509.Certificate
	key       *rsa.PrivateKey
	admitted  bool
	admitErr  error
	issueErr  error
	recorded  bool
	recordErr error
	calls     []string
}

func (external *scriptedExternal) Admit(_ context.Context, token string) (bool, error) {
	external.calls = append(external.calls, "admit "+token)
	return external.admitted, external.admitErr
}

func (external *scriptedExternal) Issue(_ context.Context, _ string, request *x509.CertificateRequest) (ExternalIssued, error) {
	external.calls = append(external.calls, "issue")
	if external.issueErr != nil {
		return ExternalIssued{}, external.issueErr
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(77), RawSubject: request.RawSubject, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(365 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, external.ca, request.PublicKey, external.key)
	if err != nil {
		return ExternalIssued{}, err
	}
	certificate, err := x509.ParseCertificate(der)
	return ExternalIssued{IssuerID: uuid.MustParse("22222222-2222-4222-8222-222222222222"), Certificate: certificate}, err
}

func (external *scriptedExternal) Record(context.Context, string, ExternalIssued) (bool, error) {
	external.calls = append(external.calls, "record")
	return external.recorded, external.recordErr
}

func (external *scriptedExternal) Abandon(context.Context, ExternalIssued) {
	external.calls = append(external.calls, "abandon")
}

// The handler keeps the device-facing transport and relays only a first
// enrolment whose subject is a live external token. Every refusal keeps its
// own status, and nothing is recorded unless the certificate is delivered.
func TestSCEPAuthorityRelaysOnlyAdmittedExternalTokens(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	ca, caKey := certificateAuthority(t, now, now.Add(2*365*24*time.Hour))
	operator, operatorKey := certificateAuthority(t, now, now.Add(2*365*24*time.Hour))
	clientKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	serve := func(external *scriptedExternal, messageType scep.MessageType, commonName string) (*x509.Certificate, int, []byte) {
		authority := SCEPAuthority{
			Certificate: ca, Root: ca, Key: caKey, RenewalWindow: 30 * 24 * time.Hour, Now: func() time.Time { return now },
			Challenges: &singleUseChallenges{remaining: map[string]bool{}}, Revocations: &renewalAuthorizer{err: errors.New("unknown identity")},
		}
		if external != nil {
			external.ca, external.key = operator, operatorKey
			authority.External = external
		}
		csr := certificateRequest(t, clientKey, commonName, externalTestChallenge)
		signer := selfSignedCertificate(t, now, clientKey, commonName)
		response := serveSCEPRequest(authority, scepRequest(t, messageType, ca, signer, clientKey, csr))
		return signer, response.Code, response.Body.Bytes()
	}

	t.Run("an admitted token is signed by the operator CA and answered by BrewMDM", func(t *testing.T) {
		t.Parallel()
		external := &scriptedExternal{admitted: true, recorded: true}
		signer, status, body := serve(external, scep.PKCSReq, externalTestSubject)
		if status != http.StatusOK {
			t.Fatalf("status = %d, body = %s", status, body)
		}
		// The reply is BrewMDM's own: only the built-in certificate signs it.
		reply, err := scep.ParsePKIMessage(body, scep.WithCACerts([]*x509.Certificate{ca}))
		if err != nil {
			t.Fatal(err)
		}
		if reply.MessageType != scep.CertRep || reply.PKIStatus != scep.SUCCESS {
			t.Fatalf("reply = %s %s", reply.MessageType, reply.PKIStatus)
		}
		if err := reply.DecryptPKIEnvelope(signer, clientKey); err != nil {
			t.Fatal(err)
		}
		if reply.Certificate.CheckSignatureFrom(operator) != nil || reply.Certificate.CheckSignatureFrom(ca) == nil {
			t.Fatal("the delivered certificate is not the operator CA's")
		}
		if !reply.Certificate.PublicKey.(*rsa.PublicKey).Equal(&clientKey.PublicKey) {
			t.Fatal("the delivered certificate does not carry the device key")
		}
		if want := []string{"admit " + externalTestSubject, "issue", "record"}; !reflect.DeepEqual(external.calls, want) {
			t.Fatalf("calls = %v, want %v", external.calls, want)
		}
	})

	for name, fixture := range map[string]struct {
		external scriptedExternal
		status   int
		calls    []string
	}{
		// Not admitted: the request falls to the built-in path, where the CA's
		// challenge is not a BrewMDM token.
		"a spent or unknown token":          {scriptedExternal{}, http.StatusForbidden, []string{"admit " + externalTestSubject}},
		"an unavailable token store":        {scriptedExternal{admitErr: errors.New("down")}, http.StatusServiceUnavailable, []string{"admit " + externalTestSubject}},
		"a request outside the allow-list":  {scriptedExternal{admitted: true, issueErr: &ExternalRefusal{Outcome: ExternalOutcomeRequest}}, http.StatusForbidden, []string{"admit " + externalTestSubject, "issue"}},
		"a second attempt too soon":         {scriptedExternal{admitted: true, issueErr: &ExternalRefusal{Outcome: ExternalOutcomeInterval}}, http.StatusTooManyRequests, []string{"admit " + externalTestSubject, "issue"}},
		"a CA that rejects":                 {scriptedExternal{admitted: true, issueErr: &ExternalRefusal{Outcome: "rejected"}}, http.StatusServiceUnavailable, []string{"admit " + externalTestSubject, "issue"}},
		"an outcome outside the vocabulary": {scriptedExternal{admitted: true, issueErr: &ExternalRefusal{Outcome: "anything else"}}, http.StatusServiceUnavailable, []string{"admit " + externalTestSubject, "issue"}},
		"a relay fault":                     {scriptedExternal{admitted: true, issueErr: errors.New("custody unavailable")}, http.StatusServiceUnavailable, []string{"admit " + externalTestSubject, "issue"}},
		"a token consumed meanwhile":        {scriptedExternal{admitted: true}, http.StatusForbidden, []string{"admit " + externalTestSubject, "issue", "record"}},
		"a ledger that cannot record":       {scriptedExternal{admitted: true, recordErr: errors.New("ledger unavailable")}, http.StatusServiceUnavailable, []string{"admit " + externalTestSubject, "issue", "record"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			external := fixture.external
			_, status, body := serve(&external, scep.PKCSReq, externalTestSubject)
			if status != fixture.status {
				t.Fatalf("status = %d, want %d (%s)", status, fixture.status, body)
			}
			if !reflect.DeepEqual(external.calls, fixture.calls) {
				t.Fatalf("calls = %v, want %v", external.calls, fixture.calls)
			}
			if bytes.Contains(body, []byte(externalTestChallenge)) || bytes.Contains(body, []byte("custody")) || bytes.Contains(body, []byte("ledger")) {
				t.Fatalf("the refusal leaks detail: %s", body)
			}
		})
	}

	t.Run("requests the external path never sees", func(t *testing.T) {
		t.Parallel()
		// A built-in subject, and a renewal even when its subject looks like a
		// token: a renewal is authorised by the existing identity, never here.
		for _, request := range []struct {
			messageType scep.MessageType
			commonName  string
		}{{scep.PKCSReq, "7CF2A510-2F81-40A4-AC4D-3456592F165C"}, {scep.RenewalReq, externalTestSubject}} {
			external := &scriptedExternal{admitted: true, recorded: true}
			if _, status, _ := serve(external, request.messageType, request.commonName); status == http.StatusOK || len(external.calls) != 0 {
				t.Fatalf("%s %s: status = %d, external calls = %v", request.messageType, request.commonName, status, external.calls)
			}
		}
		// With no external issuer configured the handler is the built-in one.
		if _, status, _ := serve(nil, scep.PKCSReq, externalTestSubject); status != http.StatusForbidden {
			t.Fatalf("built-in handler status = %d", status)
		}
	})
}
