package onboarding

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"io/fs"
	"math/big"
	"os"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestPostgresCustodyEncryptsAndProvidesPushCertificate(t *testing.T) {
	ctx := context.Background()
	harness := startPushCustodySchema(t)
	manager := pushCustodyEnvelope(ctx, t, harness)
	custody, err := NewPostgresCustody(harness.ApplicationPool(), manager)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	custody.now = func() time.Time { return now }

	id := uuid.New()
	first, err := custody.GenerateAndStore(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	second, err := custody.GenerateAndStore(ctx, id)
	if err != nil || second != first {
		t.Fatalf("idempotent coordinate = %#v, %v", second, err)
	}
	if first != coordinate(id, keyCustodyVersion) {
		t.Fatalf("key coordinate = %#v", first)
	}

	var rowCount int
	var keyCiphertext []byte
	if err := harness.ApplicationPool().QueryRow(ctx, "SELECT count(*), min(key_ciphertext) FROM mdm_push_custody WHERE custody_id=$1", id).Scan(&rowCount, &keyCiphertext); err != nil {
		t.Fatal(err)
	}
	if rowCount != 1 || bytes.Contains(keyCiphertext, []byte("PRIVATE KEY")) {
		t.Fatal("database did not retain one ciphertext only key row")
	}
	if _, err := x509.ParsePKCS8PrivateKey(keyCiphertext); err == nil {
		t.Fatal("database key ciphertext parsed as plaintext private key")
	}

	publicKey, err := custody.PublicKey(ctx, first)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := custody.CreateCSR(ctx, first)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil || csr.CheckSignature() != nil || !publicKeysEqual(csr.PublicKey, publicKey) {
		t.Fatalf("stored key CSR did not verify: %v", err)
	}

	topic := "com.apple.mgmt.test-custody"
	certificateDER, expiresAt := pushCertificateForPublicKey(t, publicKey, topic, now)
	complete, err := custody.StoreCertificate(ctx, id, first, certificateDER)
	if err != nil || complete != coordinate(id, fullCustodyVersion) {
		t.Fatalf("store certificate = %#v, %v", complete, err)
	}
	if repeated, err := custody.StoreCertificate(ctx, id, first, certificateDER); err != nil || repeated != complete {
		t.Fatalf("repeat certificate store = %#v, %v", repeated, err)
	}
	otherCertificate, _ := pushCertificateForPublicKey(t, publicKey, topic, now.Add(time.Minute))
	if _, err := custody.StoreCertificate(ctx, id, first, otherCertificate); !errors.Is(err, ErrConflict) {
		t.Fatalf("different certificate retry = %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_instance_credentials
        (credential_kind,secret_reference,secret_version_locator,push_topic,expires_at,account_hint,updated_at)
        VALUES ('push-certificate',$1,$2,$3,$4,'test account',clock_timestamp())`, complete.Reference, complete.VersionLocator, topic, expiresAt); err != nil {
		t.Fatal(err)
	}
	if got, err := custody.Topic(ctx); err != nil || got != topic {
		t.Fatalf("Topic = %q, %v", got, err)
	}
	credential, err := custody.Load(ctx)
	if err != nil || credential.Certificate == nil || credential.Certificate.PrivateKey == nil || credential.Certificate.Leaf == nil {
		t.Fatalf("Load = %#v, %v", credential, err)
	}
	if got, ok := subjectUID(credential.Certificate.Leaf); !ok || got != topic {
		t.Fatalf("loaded topic = %q, %v", got, ok)
	}

	issuerCertificate, err := x509.ParseCertificate(certificateDER)
	if err != nil {
		t.Fatal(err)
	}
	request := &tls.CertificateRequestInfo{
		Version:          tls.VersionTLS13,
		SignatureSchemes: []tls.SignatureScheme{tls.PSSWithSHA256},
		AcceptableCAs:    [][]byte{issuerCertificate.RawIssuer},
	}
	if err := request.SupportsCertificate(credential.Certificate); err != nil {
		t.Fatalf("loaded push certificate cannot satisfy its issuer's TLS request: %v", err)
	}

	if _, err := harness.MigrationPool().Exec(ctx, "UPDATE mdm_push_custody SET certificate_tag=set_byte(certificate_tag,0,(get_byte(certificate_tag,0)+1)%256) WHERE custody_id=$1", id); err != nil {
		t.Fatal(err)
	}
	if _, err := custody.Load(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("tampered certificate load = %v", err)
	}
}

func startPushCustodySchema(t *testing.T) *testdb.Harness {
	t.Helper()
	files := fstest.MapFS{}
	for _, name := range []string{"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000040_endpoint_device.sql", "000000000180_mdm_enrolments.sql", "000000000182_mdm_credentials.sql", "000000000185_mdm_push_custody.sql"} {
		data, err := fs.ReadFile(os.DirFS("../../../db/schema"), name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: data}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

func pushCustodyEnvelope(ctx context.Context, t *testing.T, harness *testdb.Harness) *brewcrypto.InstanceDEKManager {
	t.Helper()
	key := sha256.Sum256([]byte("throwaway push custody wrapping key"))
	keyCustody, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: key[:]})
	if err != nil {
		t.Fatal(err)
	}
	var instanceID string
	if err := harness.ApplicationPool().QueryRow(ctx, "SELECT instance_id FROM brewmdm_instance_identity WHERE singleton").Scan(&instanceID); err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instanceID, brewcrypto.NewEnvelopeStore(harness.ApplicationPool()), keyCustody, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	return manager
}

func pushCertificateForPublicKey(t *testing.T, publicKey any, topic string, now time.Time) ([]byte, time.Time) {
	t.Helper()
	issuer, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	expiresAt := now.Add(24 * time.Hour)
	uidOID := asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(now.Unix() + 1),
		Subject:      pkix.Name{CommonName: "push custody test", ExtraNames: []pkix.AttributeTypeAndValue{{Type: uidOID, Value: topic}}},
		NotBefore:    now.Add(-time.Minute), NotAfter: expiresAt,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, issuer)
	if err != nil {
		t.Fatal(err)
	}
	return der, expiresAt
}
