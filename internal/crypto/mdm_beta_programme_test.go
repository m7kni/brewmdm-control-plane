package crypto

import (
	"bytes"
	"testing"
)

func TestMDMBetaProgrammeAADIsDistinctFromExistingPurposes(t *testing.T) {
	t.Parallel()
	instance, _ := ParseInstanceIdentity("11111111-1111-4111-8111-111111111111")
	record, _ := ParseRecordIdentity("22222222-2222-4222-8222-222222222222")
	beta, err := BuildAAD(instance, record, InitialDEKGeneration, MDMBetaProgrammeCiphertextV1)
	if err != nil {
		t.Fatal(err)
	}
	for purpose := OrganizationDEKEnvelopeV1; purpose < MDMBetaProgrammeCiphertextV1; purpose++ {
		aad, err := BuildAAD(instance, record, InitialDEKGeneration, purpose)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(aad, beta) {
			t.Fatalf("beta programme material shares purpose %d", purpose)
		}
	}
}
