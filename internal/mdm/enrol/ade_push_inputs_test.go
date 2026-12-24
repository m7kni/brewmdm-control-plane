package enrol

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
)

func storeIssuerPush(ctx context.Context, t *testing.T, pool *pgxpool.Pool, manager *brewcrypto.InstanceDEKManager, c *Config) *PreparedADEPushInputs {
	t.Helper()
	const topic = "com.apple.mgmt.fixture-topic"
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic public push", ExtraNames: []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}, Value: topic}}}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(keyDER)
	custody, err := onboarding.NewPostgresCustody(pool, manager)
	if err != nil {
		t.Fatal(err)
	}
	if err := custody.ImportExisting(ctx, keyDER, der, topic, "synthetic account"); err != nil {
		t.Fatal(err)
	}
	push, err := PrepareADEPushInputs(ctx, pool, manager, topic)
	if err != nil {
		t.Fatal(err)
	}
	c.PushCertificate = push.PublicCertificate()
	return push
}
