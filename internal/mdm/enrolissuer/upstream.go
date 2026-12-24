package enrolissuer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/smallstep/pkcs7"
	"github.com/smallstep/scep"
)

// SCEP signed attributes (RFC 8894 section 3.2.1).
var (
	oidSCEPMessageType   = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 2}
	oidSCEPSenderNonce   = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 5}
	oidSCEPTransactionID = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 7}
)

// capabilities is what a CA advertises through GetCACaps.
type capabilities struct {
	aes       bool
	tripleDES bool
	sha256    bool
	sha512    bool
	post      bool
}

// supported: BrewMDM posts every request, encrypts with AES or, failing that,
// triple DES, and signs with SHA-256 or SHA-512. A CA that offers less is not
// used: there is no fallback to single DES, MD5 or SHA-1.
func (c capabilities) supported() bool {
	return c.post && (c.aes || c.tripleDES) && (c.sha256 || c.sha512)
}

// parseCapabilities reads a GetCACaps body: one keyword a line. It reports
// false when the body names no SCEP capability at all, which is what any
// other kind of server returns.
func parseCapabilities(raw []byte) (capabilities, bool) {
	var out capabilities
	recognised := false
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		for _, character := range []byte(line) {
			if character < 0x20 || character > 0x7e {
				return capabilities{}, false
			}
		}
		switch strings.ToLower(line) {
		case "aes":
			out.aes = true
		case "des3":
			out.tripleDES = true
		case "sha-256":
			out.sha256 = true
		case "sha-512":
			out.sha512 = true
		case "postpkioperation":
			out.post = true
		case "scepstandard":
			out.aes, out.sha256, out.post = true, true, true
		case "getnextcacert", "renewal", "sha-1", "update":
		default:
			continue
		}
		recognised = true
	}
	return out, recognised
}

// parseCACertificates reads a GetCACert body: one DER certificate, or a
// certificates-only CMS message when the CA has a chain or a registration
// authority.
func parseCACertificates(raw []byte) (certificates []*x509.Certificate, ok bool) {
	if certificate, err := x509.ParseCertificate(raw); err == nil {
		return []*x509.Certificate{certificate}, true
	}
	// The CMS library can panic on malformed input.
	defer func() {
		if recover() != nil {
			certificates, ok = nil, false
		}
	}()
	parsed, err := scep.CACerts(raw)
	return parsed, err == nil && len(parsed) != 0
}

// selectRecipient picks the certificate a request is encrypted to: the
// registration authority's encryption certificate when the CA has one,
// otherwise the issuing CA's own.
func selectRecipient(certificates []*x509.Certificate) *x509.Certificate {
	var authorities []*x509.Certificate
	for _, certificate := range certificates {
		if _, ok := certificate.PublicKey.(*rsa.PublicKey); !ok {
			continue
		}
		if certificate.IsCA {
			authorities = append(authorities, certificate)
			continue
		}
		if certificate.KeyUsage == 0 || certificate.KeyUsage&x509.KeyUsageKeyEncipherment != 0 {
			return certificate
		}
	}
	for _, certificate := range authorities {
		issuing := true
		for _, other := range authorities {
			if other != certificate && bytes.Equal(other.RawIssuer, certificate.RawSubject) {
				issuing = false
			}
		}
		if issuing {
			return certificate
		}
	}
	return nil
}

// authority is a CA as last read: what it can do, and those of its
// certificates that chain to the uploaded anchor.
type authority struct {
	capabilities capabilities
	certificates []*x509.Certificate
	recipient    *x509.Certificate
}

// upstream is the SCEP client for an operator's CA.
type upstream struct {
	client *http.Client
	limits adminapi.EnrolmentIssuerLimits
	now    func() time.Time

	signerOnce sync.Once
	signerKey  *rsa.PrivateKey
	signerErr  error
}

// exchange makes one SCEP call. A nil body is a GET; anything else is posted.
// The caller gets the response body or a Failure, and nothing else: no
// status, header or error text leaves this function. oversize is the code of
// a response larger than the limit.
func (u *upstream) exchange(ctx context.Context, connection Connection, operation string, body []byte, oversize string) ([]byte, error) {
	target, err := url.Parse(connection.URL)
	if err != nil {
		return nil, fail(CodeConnect)
	}
	query := url.Values{"operation": {operation}}
	method := http.MethodGet
	var payload io.Reader
	if body != nil {
		method, payload = http.MethodPost, bytes.NewReader(body)
	} else if connection.CAIdentifier != "" {
		query.Set("message", connection.CAIdentifier)
	}
	target.RawQuery = query.Encode()
	request, err := http.NewRequestWithContext(ctx, method, target.String(), payload)
	if err != nil {
		return nil, fail(CodeConnect)
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/x-pki-message")
	}
	response, err := u.client.Do(request)
	if err != nil {
		return nil, fail(transportCode(err))
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, fail(CodeHTTPStatus)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, int64(u.limits.UpstreamResponseBytes)+1)) // #nosec G115 -- the limits reader keeps it below MaxInt32.
	if err != nil {
		return nil, fail(transportCode(err))
	}
	if uint64(len(raw)) > u.limits.UpstreamResponseBytes {
		return nil, fail(oversize)
	}
	return raw, nil
}

// discover reads the CA's capabilities and certificates and keeps the
// certificates that chain to the uploaded anchor. It issues nothing, so it is
// also the whole connection test.
func (u *upstream) discover(ctx context.Context, connection Connection, anchor trust) (authority, error) {
	raw, err := u.exchange(ctx, connection, "GetCACaps", nil, CodeNotSCEP)
	if err != nil {
		return authority{}, err
	}
	advertised, recognised := parseCapabilities(raw)
	if !recognised {
		return authority{}, fail(CodeNotSCEP)
	}
	if !advertised.supported() {
		return authority{}, fail(CodeCapabilities)
	}
	raw, err = u.exchange(ctx, connection, "GetCACert", nil, CodeNotSCEP)
	if err != nil {
		return authority{}, err
	}
	returned, ok := parseCACertificates(raw)
	if !ok {
		return authority{}, fail(CodeNotSCEP)
	}
	now := u.now()
	out := authority{capabilities: advertised}
	for _, certificate := range returned {
		if anchor.chains(certificate, returned, now) {
			out.certificates = append(out.certificates, certificate)
		}
	}
	out.recipient = selectRecipient(out.certificates)
	if out.recipient == nil {
		return authority{}, fail(CodeCAUntrusted)
	}
	return out, nil
}

// signer is the key that signs BrewMDM's requests to a CA and decrypts its
// replies. The device holds the identity key, so BrewMDM cannot sign with it;
// this key carries no authority and is never stored.
func (u *upstream) signer() (*rsa.PrivateKey, error) {
	u.signerOnce.Do(func() {
		u.signerKey, u.signerErr = rsa.GenerateKey(rand.Reader, 3072)
	})
	return u.signerKey, u.signerErr
}

// signerValidity is how far either side of now a request's self-signed
// certificate is valid. It is generous so a CA whose clock is off does not
// refuse the request; the certificate carries no authority.
const signerValidity = 24 * time.Hour

// signerCertificate is the self-signed certificate of one request. It takes
// the subject of the device's request, as RFC 8894 section 2.3 asks.
func (u *upstream) signerCertificate(key *rsa.PrivateKey, request *x509.CertificateRequest) (*x509.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	if err != nil {
		return nil, err
	}
	now := u.now()
	template := &x509.Certificate{
		SerialNumber:          serial.Add(serial, big.NewInt(1)),
		RawSubject:            request.RawSubject,
		NotBefore:             now.Add(-signerValidity),
		NotAfter:              now.Add(signerValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// enrol asks the CA to sign the device's request, which is forwarded
// unchanged, and returns the certificates in its reply. The envelope cipher
// is chosen for this request alone.
func (u *upstream) enrol(ctx context.Context, connection Connection, ca authority, request *x509.CertificateRequest) ([]*x509.Certificate, error) {
	if request == nil || len(request.Raw) == 0 || ca.recipient == nil {
		return nil, errors.New("enrolment issuer request is incomplete")
	}
	key, err := u.signer()
	if err != nil {
		return nil, err
	}
	certificate, err := u.signerCertificate(key, request)
	if err != nil {
		return nil, err
	}
	algorithm := enrol.SCEPEnvelopeAES128
	if !ca.capabilities.aes {
		algorithm = enrol.SCEPEnvelopeTripleDES
	}
	envelope, err := enrol.EncryptSCEPEnvelope(request.Raw, ca.recipient, algorithm)
	if err != nil {
		return nil, err
	}
	signed, err := pkcs7.NewSignedData(envelope)
	if err != nil {
		return nil, err
	}
	digest := pkcs7.OIDDigestAlgorithmSHA256
	if !ca.capabilities.sha256 {
		digest = pkcs7.OIDDigestAlgorithmSHA512
	}
	signed.SetDigestAlgorithm(digest)
	material := make([]byte, 32)
	if _, err := rand.Read(material); err != nil {
		return nil, err
	}
	transaction := scep.TransactionID(hex.EncodeToString(material[:16]))
	nonce := material[16:]
	if err := signed.AddSigner(certificate, key, pkcs7.SignerInfoConfig{ExtraSignedAttributes: []pkcs7.Attribute{
		{Type: oidSCEPTransactionID, Value: transaction},
		{Type: oidSCEPMessageType, Value: scep.PKCSReq},
		{Type: oidSCEPSenderNonce, Value: scep.SenderNonce(nonce)},
	}}); err != nil {
		return nil, err
	}
	message, err := signed.Finish()
	if err != nil {
		return nil, err
	}
	raw, err := u.exchange(ctx, connection, "PKIOperation", message, CodeBadReply)
	if err != nil {
		return nil, err
	}
	return readCertRep(raw, ca, transaction, nonce, certificate, key)
}

// readCertRep checks a reply and returns the certificates it carries. The
// reply must be signed by a certificate that chains to the uploaded anchor
// and must answer this transaction and this nonce. A pending reply is a
// refusal: BrewMDM does not poll.
func readCertRep(raw []byte, ca authority, transaction scep.TransactionID, nonce []byte, certificate *x509.Certificate, key *rsa.PrivateKey) (certificates []*x509.Certificate, err error) {
	// The CMS library can panic on malformed input.
	defer func() {
		if recover() != nil {
			certificates, err = nil, fail(CodeBadReply)
		}
	}()
	message, parseErr := scep.ParsePKIMessage(raw, scep.WithCACerts(ca.certificates))
	if parseErr != nil || message.MessageType != scep.CertRep || message.CertRepMessage == nil ||
		message.TransactionID != transaction || !bytes.Equal(message.RecipientNonce, nonce) {
		return nil, fail(CodeBadReply)
	}
	switch message.PKIStatus {
	case scep.SUCCESS:
	case scep.FAILURE:
		return nil, fail(CodeRejected)
	case scep.PENDING:
		return nil, fail(CodePending)
	default:
		return nil, fail(CodeBadReply)
	}
	outer, parseErr := pkcs7.Parse(raw)
	if parseErr != nil {
		return nil, fail(CodeBadReply)
	}
	inner, parseErr := pkcs7.Parse(outer.Content)
	if parseErr != nil {
		return nil, fail(CodeBadReply)
	}
	plain, parseErr := inner.Decrypt(certificate, key)
	if parseErr != nil {
		return nil, fail(CodeBadReply)
	}
	issued, parseErr := scep.CACerts(plain)
	if parseErr != nil || len(issued) == 0 {
		return nil, fail(CodeBadReply)
	}
	return issued, nil
}
