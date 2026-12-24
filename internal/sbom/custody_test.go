package sbom

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
)

type testProvider struct {
	source, ref string
	key         []byte
}

func (p testProvider) SourceID(context.Context) (string, error) { return p.source, nil }
func (p testProvider) Active(context.Context) (string, []byte, error) {
	return p.ref, append([]byte(nil), p.key...), nil
}
func (p testProvider) Lookup(_ context.Context, r string) ([]byte, error) {
	if r != p.ref {
		return nil, ErrAttestationUnavailable
	}
	return append([]byte(nil), p.key...), nil
}
func TestCustodyAndP1363RoundTrip(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	p := testProvider{uuid.NewString(), AttestationWrappingKeyNamespace + "test", key}
	instance, authority := uuid.New(), uuid.New()
	sealed, err := GenerateSealedSigningKey(context.Background(), p, instance, authority, 1)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := OpenSealedSigningKey(context.Background(), p, instance, authority, sealed)
	if err != nil {
		t.Fatal(err)
	}
	doc, meta := sha256.Sum256([]byte("document")), sha256.Sum256([]byte("metadata"))
	fields := SignedFields{instance, authority, uuid.New(), "cyclonedx-1.7-json", 1, time.Unix(1, 2).UTC(), time.Unix(2, 3).UTC(), 10000, 1, false, 8, doc[:], meta[:]}
	signed, err := fields.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	signature, err := SignP1363(opened, signed)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyP1363(sealed.PublicKey, signed, signature); err != nil {
		t.Fatal(err)
	}
	signature[63] ^= 1
	if err := VerifyP1363(sealed.PublicKey, signed, signature); err == nil {
		t.Fatal("tampered signature accepted")
	}
}
func TestAttestationAADIsLP32(t *testing.T) {
	i, a := uuid.MustParse("00112233-4455-6677-8899-aabbccddeeff"), uuid.MustParse("11223344-5566-7788-99aa-bbccddeeff00")
	got := AttestationAAD(i, a, 7, "00112233-4455-6677-8899-aabbccddeeff", AttestationWrappingKeyNamespace+"x")
	if len(got) == 0 || got[3] != byte(len("brewmdm.sbom-attestation-root/v1")) {
		t.Fatal("not LP32 framed")
	}
}

func TestStaticAttestationWrappingProviderOwnsMaterial(t *testing.T) {
	material := make([]byte, 32)
	material[0] = 7
	reference := AttestationWrappingKeyNamespace + "static"
	provider, err := NewStaticAttestationWrappingKeyProvider(uuid.NewString(), reference, map[string][]byte{reference: material})
	if err != nil {
		t.Fatal(err)
	}
	material[0] = 9
	first, err := provider.Lookup(context.Background(), reference)
	if err != nil || first[0] != 7 {
		t.Fatalf("lookup=%v err=%v", first, err)
	}
	first[0] = 3
	second, err := provider.Lookup(context.Background(), reference)
	if err != nil || second[0] != 7 {
		t.Fatalf("provider exposed stored key: %v err=%v", second, err)
	}
}

func TestProductionAttestationCustodyIsDistinctFromPolicyCustody(t *testing.T) {
	policyMaterial := sha256.Sum256([]byte("policy custody"))
	policyProvider, err := policy.NewStaticWrappingKeyProvider(1, policyMaterial[:])
	if err != nil {
		t.Fatal(err)
	}
	attestationMaterial := sha256.Sum256([]byte("attestation custody"))
	reference := AttestationWrappingKeyNamespace + "production"
	provider, err := NewProductionAttestationWrappingKeyProvider(uuid.NewString(), reference, attestationMaterial[:])
	if err != nil {
		t.Fatal(err)
	}
	gotReference, gotMaterial, err := provider.Active(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(gotMaterial)
	_, policyKey, err := policyProvider.Active(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(policyKey)
	if gotReference != reference || !validReference(gotReference) {
		t.Fatalf("attestation reference = %q", gotReference)
	}
	if bytes.Equal(gotMaterial, policyKey) {
		t.Fatal("attestation provider borrowed policy custody material")
	}
}
