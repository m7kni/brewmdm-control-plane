package crypto

import (
	"bytes"
	"errors"
	"testing"
)

func TestMDMDeliveryURLMACIsKeyedBoundAndItsOwnPurpose(t *testing.T) {
	dek, other := bytes.Repeat([]byte{1}, KeyBytes), bytes.Repeat([]byte{2}, KeyBytes)
	binding := []byte("binding")
	first, err := MDMDeliveryURLMAC(dek, binding)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := MDMDeliveryURLMAC(dek, binding); err != nil || again != first {
		t.Fatalf("the same binding = %x, %v; want %x", again, err, first)
	}
	if changed, err := MDMDeliveryURLMAC(dek, []byte("bindinG")); err != nil || changed == first {
		t.Fatalf("another binding has the same MAC (%v)", err)
	}
	if foreign, err := MDMDeliveryURLMAC(other, binding); err != nil || foreign == first {
		t.Fatalf("another DEK has the same MAC (%v)", err)
	}
	// Another purpose's derivation from the same DEK and bytes must differ.
	if email, err := EmailBlindIndex(dek, binding); err != nil || email == first {
		t.Fatalf("the email index shares the delivery URL key (%v)", err)
	}
	if _, err := MDMDeliveryURLMAC(dek[:KeyBytes-1], binding); err == nil {
		t.Fatal("a short DEK was accepted")
	}
	if _, err := MDMDeliveryURLMAC(dek, nil); err == nil {
		t.Fatal("an empty binding was accepted")
	}
}

func TestInstanceDEKManagerDeliveryURLMACFailsClosedWithoutCustody(t *testing.T) {
	if _, err := (*InstanceDEKManager)(nil).MDMDeliveryURLMACInTx(t.Context(), nil, []byte("binding")); !errors.Is(err, ErrEnvelopeUnavailable) {
		t.Fatalf("a nil manager = %v, want ErrEnvelopeUnavailable", err)
	}
	if _, err := (&InstanceDEKManager{}).MDMDeliveryURLMACInTx(t.Context(), nil, []byte("binding")); !errors.Is(err, ErrEnvelopeUnavailable) {
		t.Fatalf("no transaction = %v, want ErrEnvelopeUnavailable", err)
	}
}
