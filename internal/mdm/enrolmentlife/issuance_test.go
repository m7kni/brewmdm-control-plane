package enrolmentlife

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"net/url"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
)

type lifecycleSigner struct {
	key              *rsa.PrivateKey
	certificate      *x509.Certificate
	parents          []*x509.Certificate
	calls            int
	fail             bool
	transform        func([]byte) []byte
	corruptSignature bool
}

func (s *lifecycleSigner) Sign(_ context.Context, payload []byte) ([]byte, error) {
	s.calls++
	if s.fail {
		return nil, errors.New("scripted signer failure")
	}
	if s.transform != nil {
		payload = s.transform(payload)
	}
	data, err := pkcs7.NewSignedData(payload)
	if err != nil {
		return nil, err
	}
	data.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	if err = data.AddSignerChain(s.certificate, s.key, s.parents, pkcs7.SignerInfoConfig{}); err != nil {
		return nil, err
	}
	result, err := data.Finish()
	if err == nil && s.corruptSignature {
		parsed, parseErr := pkcs7.Parse(result)
		if parseErr != nil {
			return nil, parseErr
		}
		position := bytes.Index(result, parsed.Signers[0].EncryptedDigest)
		result[position] ^= 1
	}
	return result, err
}

type lifecycleStaticSigner []byte

func (s lifecycleStaticSigner) Sign(context.Context, []byte) ([]byte, error) {
	return append([]byte(nil), s...), nil
}

func TestIssueRefusesUnverifiedCMSAndRollsBack(t *testing.T) {
	t.Parallel()
	h := lifecycleDatabase(t)
	ctx := context.Background()
	request := lifecycleOwner(t, h)
	service, signer := issuanceService(t, h)
	original := signer.certificate
	otherTemplate := *original
	otherTemplate.SerialNumber = big.NewInt(2)
	der, err := x509.CreateCertificate(rand.Reader, &otherTemplate, &otherTemplate, &signer.key.PublicKey, signer.key)
	if err != nil {
		t.Fatal(err)
	}
	other, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	expiredTemplate := otherTemplate
	expiredTemplate.NotBefore = time.Now().Add(-2 * time.Hour)
	expiredTemplate.NotAfter = time.Now().Add(-time.Hour)
	der, err = x509.CreateCertificate(rand.Reader, &expiredTemplate, &expiredTemplate, &signer.key.PublicKey, signer.key)
	if err != nil {
		t.Fatal(err)
	}
	expired, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []struct {
		name      string
		configure func()
	}{
		{"wrong-content", func() { signer.transform = func([]byte) []byte { return []byte("synthetic wrong signed content") } }},
		{"malformed-CMS", func() { service.config.Signer = lifecycleStaticSigner("synthetic invalid CMS") }},
		{"wrong-signer", func() { signer.certificate = other }},
		{"wrong-chain", func() { service.config.SigningChain = []*x509.Certificate{original, other} }},
		{"bad-signature", func() { signer.corruptSignature = true }},
		{"expired-chain", func() { service.config.SigningChain = []*x509.Certificate{original, expired} }},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			signer.certificate, signer.transform, signer.corruptSignature = original, nil, false
			service.config.Signer, service.config.SigningChain = signer, []*x509.Certificate{original}
			scenario.configure()
			request.IdempotencyDigest, request.RequestFingerprint = Digests(uuid.NewString(), nil)
			result, err := service.Issue(ctx, request)
			defer clear(result.Profile)
			if !errors.Is(err, ErrUnavailable) || result.Profile != nil || result.Receipt.IssuanceID != uuid.Nil {
				t.Errorf("unverified CMS released issuance: error=%v profileBytes=%d", err, len(result.Profile))
			}
			var count int
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_scep_challenges)+(SELECT count(*) FROM mdm_issued_profile_rights)+(SELECT count(*) FROM mdm_profile_issuance_receipts)+(SELECT count(*) FROM audit_events)+(SELECT count(*) FROM outbox_events)`).Scan(&count); err != nil || count != 0 {
				t.Errorf("invalid CMS persisted reservation/receipt/audit/outbox: count=%d err=%v", count, err)
			}
		})
	}
}

func TestIssueVerifiesInstanceIssuerAndRootChain(t *testing.T) {
	t.Parallel()
	h := lifecycleDatabase(t)
	ctx := context.Background()
	request := lifecycleOwner(t, h)
	service, signer := issuanceService(t, h)
	root := signer.certificate
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := *root
	template.SerialNumber = big.NewInt(3)
	template.Subject = pkix.Name{CommonName: "synthetic online issuer"}
	der, err := x509.CreateCertificate(rand.Reader, &template, root, &key.PublicKey, signer.key)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	signer.certificate, signer.key, signer.parents = issuer, key, []*x509.Certificate{root}
	service.config.SigningChain = []*x509.Certificate{issuer, root}
	issued, err := service.Issue(ctx, request)
	defer clear(issued.Profile)
	if err != nil || !issued.Valid() {
		t.Fatalf("valid instance chain refused: %v", err)
	}
	parsed, err := pkcs7.Parse(issued.Profile)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(parsed.Content)
	if !parsed.GetOnlySigner().Equal(issuer) || len(parsed.Certificates) != 2 {
		t.Fatal("wrong delivered instance chain")
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	if err := parsed.VerifyWithChainAtTime(roots, issued.Receipt.IssuedAt); err != nil {
		t.Fatal(err)
	}
}

const lifecyclePushTopic = "com.apple.mgmt.synthetic-lifecycle"

func issuanceService(t *testing.T, h *testdb.Harness) (*Service, *lifecycleSigner) {
	t.Helper()
	ctx := context.Background()
	keyMaterial := sha256.Sum256([]byte("synthetic lifecycle wrapping key"))
	wrapping, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: keyMaterial[:]})
	if err != nil {
		t.Fatal(err)
	}
	var instance string
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(h.ApplicationPool()), wrapping, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = manager.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	custody, err := onboarding.NewPostgresCustody(h.ApplicationPool(), manager)
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	const topic = lifecyclePushTopic
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic lifecycle signer", ExtraNames: []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}, Value: topic}}}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(keyDER)
	if err = custody.ImportExisting(ctx, keyDER, der, topic, "synthetic account"); err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	signer := &lifecycleSigner{key: key, certificate: cert}
	endpoint := func(path string) *url.URL {
		return &url.URL{Scheme: "https", Host: "mdm.synthetic.invalid", Path: path}
	}
	service, err := New(Config{Pool: h.ApplicationPool(), Audit: audit.NewPostgresAppender(), Custody: custody, Signer: signer, SigningChain: []*x509.Certificate{cert}, Topic: topic, CheckInURL: endpoint("/mdm/v1/checkin"), ServerURL: endpoint("/mdm/v1/connect"), SCEPURL: endpoint("/mdm/v1/scep")})
	if err != nil {
		t.Fatal(err)
	}
	return service, signer
}
func TestIssueSignsNewChallengeAndReplaysOnlyReceipt(t *testing.T) {
	t.Parallel()
	h := lifecycleDatabase(t)
	ctx := context.Background()
	request := lifecycleOwner(t, h)
	service, signer := issuanceService(t, h)
	// Read through the issuing transaction, as production composes it.
	service.config.Organization = func(ctx context.Context, tx pgx.Tx) string {
		var name string
		if err := tx.QueryRow(ctx, "SELECT 'Example Ltd'").Scan(&name); err != nil {
			t.Error(err)
		}
		return name
	}
	first, err := service.Issue(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(first.Profile)
	if !first.Valid() {
		t.Fatal("invalid first issuance")
	}
	signed, err := pkcs7.Parse(first.Profile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(signer.certificate)
	if err = signed.VerifyWithChain(roots); err != nil {
		t.Fatal(err)
	}
	var profile map[string]any
	if err = plist.Unmarshal(signed.Content, &profile); err != nil {
		t.Fatal(err)
	}
	if profile["PayloadUUID"] != first.Receipt.ProfileUUID.String() {
		t.Fatal("profile UUID mismatch")
	}
	if profile["PayloadOrganization"] != "Example Ltd" {
		t.Fatalf("PayloadOrganization = %v", profile["PayloadOrganization"])
	}
	var challenge string
	for _, payload := range profile["PayloadContent"].([]any) {
		item := payload.(map[string]any)
		switch item["PayloadType"] {
		case "com.apple.security.scep":
			content := item["PayloadContent"].(map[string]any)
			challenge = content["Challenge"].(string)
			if item["PayloadUUID"] != first.Receipt.SCEPUUID.String() {
				t.Fatal("SCEP UUID mismatch")
			}
		case "com.apple.mdm":
			if item["PayloadUUID"] != first.Receipt.MDMUUID.String() || item["Topic"] != service.config.Topic || item["AccessRights"] != uint64(8191) {
				t.Fatalf("MDM receipt payload mismatch (type %T)", item["AccessRights"])
			}
		}
	}
	if len(challenge) != 43 {
		t.Fatal("invalid challenge length")
	}
	digest := sha256.Sum256([]byte(challenge))
	profileDigest := sha256.Sum256(first.Profile)
	if hex.EncodeToString(profileDigest[:]) != first.Receipt.ProfileSHA256 {
		t.Fatal("CMS hash mismatch")
	}
	var issued, expires time.Time
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT r.issued_at,c.expires_at FROM mdm_issued_profile_rights r JOIN mdm_scep_challenges c ON c.digest=r.challenge_sha256 WHERE r.challenge_sha256=$1`, digest[:]).Scan(&issued, &expires); err != nil {
		t.Fatal(err)
	}
	if !issued.Equal(first.Receipt.IssuedAt) || !expires.Equal(issued.Add(15*time.Minute)) {
		t.Fatal("database challenge expiry mismatch")
	}
	replay, err := service.Issue(ctx, request)
	if err != nil || replay.Profile != nil || replay.Delivery != "not-reissued" || !reflect.DeepEqual(replay.Receipt, first.Receipt) || signer.calls != 1 {
		t.Fatalf("receipt-only replay failed err=%v signatures=%d", err, signer.calls)
	}
	// A new key produces an independently audited issuance. A failed signer
	// cannot commit a usable challenge or a success receipt.
	request.IdempotencyDigest, request.RequestFingerprint = Digests(uuid.NewString(), nil)
	second, err := service.Issue(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(second.Profile)
	if second.Receipt.ProfileUUID == first.Receipt.ProfileUUID || second.Receipt.ProfileSHA256 == first.Receipt.ProfileSHA256 {
		t.Fatal("new request reused profile")
	}
	request.IdempotencyDigest, request.RequestFingerprint = Digests(uuid.NewString(), nil)
	signer.fail = true
	if _, err = service.Issue(ctx, request); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("signer failure=%v", err)
	}
	signer.fail = false
	if _, err = h.MigrationPool().Exec(ctx, `REVOKE INSERT ON outbox_events FROM brewmdm_app`); err != nil {
		t.Fatal(err)
	}
	if _, err = service.Issue(ctx, request); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("outbox failure=%v", err)
	}
	if _, err = h.MigrationPool().Exec(ctx, `GRANT INSERT ON outbox_events TO brewmdm_app`); err != nil {
		t.Fatal(err)
	}
	var challenges, receipts, audits, outbox int
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_scep_challenges),(SELECT count(*) FROM mdm_profile_issuance_receipts),(SELECT count(*) FROM audit_events WHERE event_type='mdm.enrolment-profile.issued'),(SELECT count(*) FROM outbox_events)`).Scan(&challenges, &receipts, &audits, &outbox); err != nil {
		t.Fatal(err)
	}
	if challenges != 2 || receipts != 2 || audits != 2 || outbox != 2 {
		t.Fatalf("non-atomic issue counts %d %d %d %d", challenges, receipts, audits, outbox)
	}
	identity := &x509.Certificate{Raw: []byte("synthetic-issued-identity"), NotAfter: time.Now().Add(time.Hour)}
	store := enrol.NewPostgresIdentityStore(h.ApplicationPool())
	accepted, err := store.ConsumeAndRecord(ctx, challenge, identity)
	if err != nil || !accepted {
		t.Fatalf("challenge consumption=%t err=%v", accepted, err)
	}
	accepted, err = store.ConsumeAndRecord(ctx, challenge, identity)
	if err != nil || accepted {
		t.Fatalf("challenge reused=%t err=%v", accepted, err)
	}
}

// commitResponseLoss drops a real successful COMMIT response before pgx sees it.
// It is restricted to this test's plaintext loopback PostgreSQL connection; no
// credentials or protocol bytes are logged or retained after the assertion.
type commitResponseLoss struct {
	net.Conn
	armed, observed *atomic.Bool
	pending         atomic.Bool
}

func (c *commitResponseLoss) Write(p []byte) (int, error) {
	if bytes.Equal(p, []byte("Q\x00\x00\x00\x0bcommit\x00")) && c.armed.CompareAndSwap(true, false) {
		c.pending.Store(true)
	}
	return c.Conn.Write(p)
}

func (c *commitResponseLoss) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if !c.pending.Load() {
		return n, err
	}
	received := append([]byte(nil), p[:n]...)
	defer func() { clear(received) }()
	for {
		if bytes.Contains(received, []byte("C\x00\x00\x00\x0bCOMMIT\x00")) {
			c.observed.Store(true)
			_ = c.Close()
			clear(p[:n])
			return 0, io.ErrUnexpectedEOF
		}
		if err != nil {
			return 0, err
		}
		if len(received) > 65536 {
			return 0, errors.New("unexpected commit response size")
		}
		n, err = c.Conn.Read(p)
		received = append(received, p[:n]...)
	}
}

func TestLifecycleReplaysAfterCommittedResponseIsLost(t *testing.T) {
	t.Parallel()
	for _, operation := range []string{"issue", "retire"} {
		t.Run(operation, func(t *testing.T) {
			h := lifecycleDatabase(t)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			request := lifecycleOwner(t, h)
			service, signer := issuanceService(t, h)
			var target uuid.UUID
			if operation == "retire" {
				target = seedRetirement(t, h).target
				request.IdempotencyDigest, request.RequestFingerprint = Digests(uuid.NewString(), &target)
			}
			config := h.ApplicationPool().Config()
			if config.ConnConfig.TLSConfig != nil {
				t.Fatal("fault transport must be plaintext hermetic PostgreSQL")
			}
			dial := config.ConnConfig.DialFunc
			var armed, observed atomic.Bool
			config.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
				conn, err := dial(ctx, network, address)
				if err != nil {
					return nil, err
				}
				return &commitResponseLoss{Conn: conn, armed: &armed, observed: &observed}, nil
			}
			pool, err := pgxpool.NewWithConfig(ctx, config)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			service.config.Pool = pool
			armed.Store(true)
			if operation == "issue" {
				result, err := service.Issue(ctx, request)
				defer clear(result.Profile)
				if !errors.Is(err, ErrUnavailable) || result.Profile != nil || result.Receipt.IssuanceID != uuid.Nil {
					t.Fatalf("uncertain issuance was released: %v", err)
				}
			} else {
				result, err := service.Retire(ctx, RetirementRequest{IssueRequest: request, EnrolmentID: target})
				if !errors.Is(err, ErrUnavailable) || result.RetirementID != uuid.Nil {
					t.Fatalf("uncertain retirement was released: %v", err)
				}
			}
			if !observed.Load() {
				t.Fatal("did not intercept successful server COMMIT response")
			}
			service.config.Pool = h.ApplicationPool()
			if operation == "issue" {
				replay, err := service.Issue(ctx, request)
				defer clear(replay.Profile)
				if err != nil || !replay.Valid() || replay.Delivery != "not-reissued" || replay.Profile != nil || signer.calls != 1 {
					t.Fatalf("uncertain issuance replay minted/delivered again: %v calls=%d", err, signer.calls)
				}
			} else {
				replay, err := service.Retire(ctx, RetirementRequest{IssueRequest: request, EnrolmentID: target})
				if err != nil || !replay.Valid() {
					t.Fatalf("uncertain retirement replay: %v", err)
				}
			}
			var receipts, audits, outbox int
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_profile_issuance_receipts)+(SELECT count(*) FROM mdm_enrolment_retirement_receipts),(SELECT count(*) FROM audit_events),(SELECT count(*) FROM outbox_events)`).Scan(&receipts, &audits, &outbox); err != nil || receipts != 1 || audits != 1 || outbox != 1 {
				t.Fatalf("uncertain commit/replay duplicated effects: %d/%d/%d err=%v", receipts, audits, outbox, err)
			}
		})
	}
}
