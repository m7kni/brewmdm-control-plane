package crypto

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestADEOnboardingPurposeIsolation(t *testing.T) {
	instance, _ := ParseInstanceIdentity("01000000-0000-4000-8000-000000000001")
	record, _ := ParseRecordIdentity("02000000-0000-4000-8000-000000000001")
	otherInstance, _ := ParseInstanceIdentity("01000000-0000-4000-8000-000000000002")
	otherRecord, _ := ParseRecordIdentity("02000000-0000-4000-8000-000000000002")
	dek := bytes.Repeat([]byte{23}, KeyBytes)
	purposes := []AADPurpose{MDMADEOnboardingKeyCiphertextV1, MDMADEOnboardingStateCiphertextV1, MDMADEOnboardingCandidateCiphertextV1}
	for _, purpose := range purposes {
		t.Run(string(rune('a'+purpose)), func(t *testing.T) {
			sealed, err := sealADEOnboarding(rand.Reader, dek, instance, record, purpose, []byte("synthetic-only"))
			if err != nil {
				t.Fatal(err)
			}
			plain, err := openADEOnboarding(dek, instance, record, purpose, sealed)
			if err != nil || string(plain) != "synthetic-only" {
				t.Fatal("same-purpose roundtrip failed")
			}
			clear(plain)
			for _, other := range purposes {
				if other == purpose {
					continue
				}
				plain, err = openADEOnboarding(dek, instance, record, other, sealed)
				clear(plain)
				if err == nil {
					t.Fatal("cross-purpose substitution accepted")
				}
			}
			for _, identity := range []struct {
				i InstanceIdentity
				r RecordIdentity
			}{{otherInstance, record}, {instance, otherRecord}} {
				plain, err = openADEOnboarding(dek, identity.i, identity.r, purpose, sealed)
				clear(plain)
				if err == nil {
					t.Fatal("identity substitution accepted")
				}
			}
			plain, err = openMDMADEToken(dek, instance, record, sealed)
			clear(plain)
			if err == nil {
				t.Fatal("onboarding substituted into active token")
			}
		})
	}
}
