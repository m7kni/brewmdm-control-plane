package enrol

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"reflect"
	"testing"
	"time"

	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/smallstep/pkcs7"
)

type issuerTestSigner struct{ authority SCEPAuthority }

func (s *issuerTestSigner) Sign(ctx context.Context, payload []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	data, err := pkcs7.NewSignedData(payload)
	if err != nil {
		return nil, err
	}
	data.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	if err = data.AddSignerChain(s.authority.Certificate, s.authority.Key, s.authority.chain()[1:], pkcs7.SignerInfoConfig{}); err != nil {
		return nil, err
	}
	return data.Finish()
}
func issuerTestConfig(t *testing.T) (Config, *issuerTestSigner) {
	t.Helper()
	c := fixtureConfig(t)
	c.Variant.Mode = ModeADE
	c.Issuance = ProfileIssuance{}
	a := hierarchyFixture(t, 1)
	a.Now = nil
	c.SigningChain = a.chain()
	return c, &issuerTestSigner{a}
}

func TestADEIssuerConstructorGraph(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	pool := h.ApplicationPool()
	key := sha256.Sum256([]byte("synthetic constructor-only wrapping"))
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: key[:]})
	if err != nil {
		t.Fatal(err)
	}
	var instance string
	if err := pool.QueryRow(ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	factory, err := brewcrypto.NewTxCipherFactory(instance, keys)
	if err != nil {
		t.Fatal(err)
	}
	prep, err := ade.NewCredentialPreparation(pool, factory, instance)
	if err != nil {
		t.Fatal(err)
	}
	v, err := machineinfo.NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	core, err := adebridge.NewBridgeCore(prep, v)
	if err != nil {
		t.Fatal(err)
	}
	config, signer := issuerTestConfig(t)
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(pool), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	push := storeIssuerPush(ctx, t, pool, manager, &config)
	pool.Close() // Constructor must still perform no readiness/material I/O.
	issuer, err := NewADEIssuer(pool, core, prep, v, config, signer, push)
	if err != nil {
		t.Fatalf("pure constructor performed readiness I/O: %v", err)
	}
	copiedPush := *push
	for _, invalidPush := range []*PreparedADEPushInputs{nil, &copiedPush} {
		if got, e := NewADEIssuer(pool, core, prep, v, config, signer, invalidPush); e == nil || got != nil {
			t.Fatal("missing/copied prepared public custody admitted")
		}
	}
	other, err := machineinfo.NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	// Deliberately forge a full structural copy of this fresh, unused core,
	// retaining its ORIGINAL owner pointer. Test-only reflection avoids a
	// copylock assignment; no live mutex is copied, and the forged core must
	// be refused by constructor identity checks before its mutex is reached.
	copied := new(adebridge.BridgeCore)
	reflect.ValueOf(copied).Elem().Set(reflect.ValueOf(core).Elem())
	for _, tc := range []struct {
		core *adebridge.BridgeCore
		prep *ade.CredentialPreparation
		v    *machineinfo.Verifier
	}{{nil, prep, v}, {core, nil, v}, {core, prep, other}, {copied, prep, v}} {
		if got, e := NewADEIssuer(pool, tc.core, tc.prep, tc.v, config, signer, push); e == nil || got != nil {
			t.Fatal("invalid issuer graph/configuration admitted")
		}
	}
	for _, chain := range [][]*x509.Certificate{nil, {nil}, {{Raw: []byte("not a certificate")}}} {
		bad := config
		bad.SigningChain = chain
		if got, e := NewADEIssuer(pool, core, prep, v, bad, signer, push); e == nil || got != nil {
			t.Fatal("missing or malformed signing authority admitted")
		}
	}
	badConfig := config
	opaqueURL := *config.CheckInURL
	opaqueURL.Opaque = "//other.example.invalid/unchecked"
	badConfig.CheckInURL = &opaqueURL
	if got, e := NewADEIssuer(pool, core, prep, v, badConfig, signer, push); e == nil || got != nil {
		t.Fatal("opaque URL bypassed configured check-in endpoint")
	}
	if out, _, e := issuer.Issue(ctx, machineinfo.VerifiedClaims{}); e == nil || len(out.Signed) != 0 || len(out.Payload) != 0 {
		t.Fatal("zero claims gained issuance")
	}
	copyIssuer := *issuer
	if out, _, e := copyIssuer.Issue(ctx, machineinfo.VerifiedClaims{}); e == nil || len(out.Signed) != 0 {
		t.Fatal("copied issuer gained issuance")
	}
}
