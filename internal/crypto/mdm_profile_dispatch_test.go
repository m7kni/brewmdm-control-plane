package crypto

import (
	"bytes"
	"testing"

	"github.com/google/uuid"
)

func TestProfileDispatchCiphertextBindsTheExactSend(t *testing.T) {
	t.Parallel()
	instance, err := ParseInstanceIdentity(uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	binding := MDMProfileDispatchBinding{Queue: uuid.New(), Command: uuid.New(), Enrolment: uuid.New(), Attempt: 1}
	aad, err := profileDispatchAAD(instance, binding)
	if err != nil {
		t.Fatal(err)
	}
	dek := bytes.Repeat([]byte{0x41}, KeyBytes)
	payload := []byte("synthetic configuration profile bytes")
	sealed, err := sealSecretUnderAAD(bytes.NewReader(bytes.Repeat([]byte{0x52}, nonceBytes)), dek, aad, payload)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := openSecretUnderAAD(dek, aad, sealed)
	if err != nil || !bytes.Equal(plain, payload) {
		t.Fatal("the exact dispatch binding did not open")
	}
	for name, move := range map[string]func(*MDMProfileDispatchBinding){
		"queue":     func(b *MDMProfileDispatchBinding) { b.Queue = uuid.New() },
		"command":   func(b *MDMProfileDispatchBinding) { b.Command = uuid.New() },
		"enrolment": func(b *MDMProfileDispatchBinding) { b.Enrolment = uuid.New() },
		"attempt":   func(b *MDMProfileDispatchBinding) { b.Attempt++ },
	} {
		t.Run(name, func(t *testing.T) {
			other := binding
			move(&other)
			aad, err := profileDispatchAAD(instance, other)
			if err != nil {
				t.Fatal(err)
			}
			if plain, err := openSecretUnderAAD(dek, aad, sealed); err == nil || len(plain) != 0 {
				t.Fatal("ciphertext opened for a different dispatch")
			}
		})
	}
	queue, err := ParseRecordIdentity(binding.Queue.String())
	if err != nil {
		t.Fatal(err)
	}
	own, err := BuildAAD(instance, queue, InitialDEKGeneration, MDMProfileDispatchCiphertextV1)
	if err != nil {
		t.Fatal(err)
	}
	for purpose := OrganizationDEKEnvelopeV1; purpose < aadPurposeEnd; purpose++ {
		if purpose == MDMProfileDispatchCiphertextV1 {
			continue
		}
		other, err := BuildAAD(instance, queue, InitialDEKGeneration, purpose)
		if err != nil || bytes.Equal(own, other) {
			t.Fatalf("dispatch purpose is not distinct from purpose %d", purpose)
		}
	}
}
