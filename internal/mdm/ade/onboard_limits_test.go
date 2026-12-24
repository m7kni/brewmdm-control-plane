package ade

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/google/uuid"
)

func TestADEOnboardingInvalidCMSNeverDispatches(t *testing.T) {
	f := newOnboardFixture(t)
	start := startInitial(t, f)
	cert := publicCert(t, start)
	count := custodyCount(t, f)
	cases := [][]byte{nil, constructedOnboardingCMS(t, cert, nil, cmsFixtureOptions{ciphertext: []byte{1}}), constructedOnboardingCMS(t, cert, []byte(`{"not":"a token"}`), cmsFixtureOptions{}), constructedOnboardingCMS(t, cert, []byte(`{"not":"a token"}`), cmsFixtureOptions{encryptedKey: make([]byte, 256)}), constructedOnboardingCMS(t, cert, nil, cmsFixtureOptions{ciphertext: make([]byte, 16), contentTag: 0xa0})}
	for _, input := range cases {
		_, err := f.service.Validate(t.Context(), f.owner, start.SessionID, input, uuid.NewString())
		clear(input)
		if !errors.Is(err, ErrOnboardingUploadInvalid) {
			t.Fatal("invalid local upload escaped fixed refusal")
		}
	}
	if f.verifications != 0 || f.calls != 0 || custodyCount(t, f) != count {
		t.Fatal("invalid RSA/CBC/plaintext reached provider or custody mutation")
	}
	if _, err := f.service.Validate(t.Context(), f.owner, start.SessionID, nil, uuid.NewString()); !errors.Is(err, ErrOnboardingRateLimited) {
		t.Fatal("invalid attempts bypassed durable rate bound")
	}
}
func TestADEOnboardingLimitsMatchImmutableSQL(t *testing.T) {
	limits, err := OnboardingLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../../db/schema/000000001004_ade_onboarding.sql")
	if err != nil {
		t.Fatal(err)
	}
	clause := []byte(fmt.Sprintf("BETWEEN 1 AND %d", limits.PayloadBytes))
	if bytes.Count(raw, clause) != 3 {
		t.Fatal("immutable SQL custody bounds differ from shared limits source")
	}
	if limits.PayloadBytes != maxTokenBytes {
		t.Fatal("candidate wrapper exceeded existing active token envelope bound")
	}
}
