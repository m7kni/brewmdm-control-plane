package crypto

import (
	"bytes"
	"testing"
)

func TestMDMADETokenCiphertextBindsInstanceRecordAndPurpose(t *testing.T) {
	t.Parallel()
	instance, err := ParseInstanceIdentity("11111111-1111-4111-8111-111111111111")
	if err != nil {
		t.Fatal(err)
	}
	otherInstance, err := ParseInstanceIdentity("33333333-3333-4333-8333-333333333333")
	if err != nil {
		t.Fatal(err)
	}
	record, err := ParseRecordIdentity("22222222-2222-4222-8222-222222222222")
	if err != nil {
		t.Fatal(err)
	}
	otherRecord, err := ParseRecordIdentity("44444444-4444-4444-8444-444444444444")
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{0x41}, KeyBytes)
	plaintext := []byte("constructed ADE token binding")
	random := bytes.NewReader(bytes.Repeat([]byte{0x52}, nonceBytes*2))
	sealed, err := sealMDMADEToken(random, key, instance, record, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := openMDMADEToken(key, instance, record, sealed)
	if err != nil || !bytes.Equal(opened, plaintext) {
		t.Fatal("ADE token round trip failed")
	}
	clear(opened)
	for _, coordinates := range []struct {
		instance InstanceIdentity
		record   RecordIdentity
	}{{otherInstance, record}, {instance, otherRecord}} {
		if opened, err := openMDMADEToken(key, coordinates.instance, coordinates.record, sealed); err == nil || len(opened) != 0 {
			clear(opened)
			t.Fatal("ADE token accepted a different instance or record")
		}
	}
	push, err := sealMDMPushCredential(random, key, instance, record, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if opened, err := openMDMADEToken(key, instance, record, SealedMDMADEToken(push)); err == nil || len(opened) != 0 {
		clear(opened)
		t.Fatal("push-purpose ciphertext accepted as an ADE token")
	}
}
