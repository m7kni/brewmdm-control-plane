package policy

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"testing"

	"github.com/google/uuid"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestSigningRootCustodyBindsInstanceEpochPurposeAndWrappingVersion(t *testing.T) {
	key := make([]byte, sha256.Size)
	for index := range key {
		key[index] = byte(index + 1)
	}
	provider, err := NewStaticWrappingKeyProvider(7, key)
	if err != nil {
		t.Fatal(err)
	}
	instanceID := uuid.MustParse("11111111-1111-4111-8111-111111111111")
	sealed, err := generateSigningRoot(context.Background(), provider, instanceID, 3)
	if err != nil {
		t.Fatalf("generateSigningRoot() error = %v", err)
	}
	if sealed.WrappingKeyVersion != 7 || sealed.Epoch != 3 || len(sealed.PublicKey) == 0 || len(sealed.Fingerprint) != sha256.Size || len(sealed.Nonce) == 0 || len(sealed.Ciphertext) == 0 || len(sealed.Tag) == 0 {
		t.Fatalf("sealed root is incomplete: %#v", sealed.metadata())
	}

	privateKey, err := openSigningRoot(context.Background(), provider, instanceID, sealed)
	if err != nil {
		t.Fatalf("openSigningRoot() error = %v", err)
	}
	got, err := privateKey.PublicKey.Bytes()
	if err != nil {
		t.Fatalf("encode unwrapped public key: %v", err)
	}
	if string(got) != string(sealed.PublicKey) {
		t.Fatal("unwrapped private key does not match persisted public key")
	}

	wrongInstance := uuid.MustParse("22222222-2222-4222-8222-222222222222")
	if _, err := openSigningRoot(context.Background(), provider, wrongInstance, sealed); err == nil {
		t.Fatal("openSigningRoot() accepted a different instance")
	}
	changedEpoch := sealed
	changedEpoch.Epoch++
	if _, err := openSigningRoot(context.Background(), provider, instanceID, changedEpoch); err == nil {
		t.Fatal("openSigningRoot() accepted a different signing epoch")
	}
	changedVersion := sealed
	changedVersion.WrappingKeyVersion++
	if _, err := openSigningRoot(context.Background(), provider, instanceID, changedVersion); err == nil {
		t.Fatal("openSigningRoot() accepted an unknown wrapping-key version")
	}
}

func TestSigningRootProducesProtocolCanonicalLowSSignature(t *testing.T) {
	key := make([]byte, sha256.Size)
	provider, err := NewStaticWrappingKeyProvider(1, key)
	if err != nil {
		t.Fatal(err)
	}
	instanceID := uuid.MustParse("11111111-1111-4111-8111-111111111111")
	sealed, err := generateSigningRoot(context.Background(), provider, instanceID, 1)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := openSigningRoot(context.Background(), provider, instanceID, sealed)
	if err != nil {
		t.Fatal(err)
	}
	envelope := protocol.EffectivePolicySignedEnvelopeV2{
		InstanceID:             instanceID.String(),
		DeviceID:               "33333333-3333-4333-8333-333333333333",
		BaselineRevision:       1,
		EffectiveRevision:      1,
		SigningKeyEpoch:        sealed.Epoch,
		IssuedAt:               1,
		CanonicalPayloadSHA256: base64.RawURLEncoding.EncodeToString(make([]byte, sha256.Size)),
		CanonicalPayloadLength: 0,
	}
	signedBytes, err := protocol.BuildEffectivePolicySignedBytesV2(envelope)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := signPolicyBytes(privateKey, signedBytes)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := base64.RawURLEncoding.EncodeToString(sealed.PublicKey)
	verified, err := protocol.VerifyEffectivePolicySignatureV2(publicKey, signature, envelope)
	if err != nil || !verified {
		t.Fatalf("protocol verification verified=%t error=%v", verified, err)
	}
}
