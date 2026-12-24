package crypto_test

import (
	"bytes"
	"testing"

	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

func TestAADIsPurposeAndInstanceSeparated(t *testing.T) {
	t.Parallel()

	instance, err := brewcrypto.ParseInstanceIdentity("123e4567-e89b-42d3-a456-426614174000")
	if err != nil {
		t.Fatalf("ParseInstanceIdentity() error = %v", err)
	}
	record, err := brewcrypto.ParseRecordIdentity("123e4567-e89b-42d3-a456-426614174001")
	if err != nil {
		t.Fatalf("ParseRecordIdentity() error = %v", err)
	}

	envelope, err := brewcrypto.BuildAAD(instance, record, brewcrypto.InitialDEKGeneration, brewcrypto.OrganizationDEKEnvelopeV1)
	if err != nil {
		t.Fatalf("BuildAAD(envelope) error = %v", err)
	}
	emailIndex, err := brewcrypto.BuildAAD(instance, record, brewcrypto.InitialDEKGeneration, brewcrypto.EmailIdentityBlindIndexV1)
	if err != nil {
		t.Fatalf("BuildAAD(email index) error = %v", err)
	}
	if bytes.Equal(envelope, emailIndex) {
		t.Fatal("AAD did not separate exact purposes")
	}

	otherInstance, _ := brewcrypto.ParseInstanceIdentity("123e4567-e89b-42d3-a456-426614174002")
	otherEnvelope, err := brewcrypto.BuildAAD(otherInstance, record, brewcrypto.InitialDEKGeneration, brewcrypto.OrganizationDEKEnvelopeV1)
	if err != nil {
		t.Fatalf("BuildAAD(other instance) error = %v", err)
	}
	if bytes.Equal(envelope, otherEnvelope) {
		t.Fatal("AAD did not bind immutable instance identity")
	}
}

func TestInstanceIdentityRejectsNonCanonicalUUID(t *testing.T) {
	t.Parallel()

	if _, err := brewcrypto.ParseInstanceIdentity("123E4567-E89B-42D3-A456-426614174000"); err == nil {
		t.Fatal("ParseInstanceIdentity() accepted noncanonical UUID")
	}
}

func TestBuildAADRejectsZeroIdentitiesAndUnknownPurpose(t *testing.T) {
	t.Parallel()

	instance, err := brewcrypto.ParseInstanceIdentity("123e4567-e89b-42d3-a456-426614174000")
	if err != nil {
		t.Fatalf("ParseInstanceIdentity() error = %v", err)
	}
	record, err := brewcrypto.ParseRecordIdentity("123e4567-e89b-42d3-a456-426614174001")
	if err != nil {
		t.Fatalf("ParseRecordIdentity() error = %v", err)
	}

	tests := []struct {
		name     string
		instance brewcrypto.InstanceIdentity
		record   brewcrypto.RecordIdentity
		purpose  brewcrypto.AADPurpose
	}{
		{name: "zero instance", record: record, purpose: brewcrypto.OrganizationDEKEnvelopeV1},
		{name: "zero record", instance: instance, purpose: brewcrypto.OrganizationDEKEnvelopeV1},
		{name: "unsupported generation", instance: instance, record: record, purpose: brewcrypto.OrganizationDEKEnvelopeV1},
		{name: "unknown purpose", instance: instance, record: record, purpose: brewcrypto.AADPurpose(255)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			generation := brewcrypto.InitialDEKGeneration
			if tt.name == "unsupported generation" {
				generation++
			}
			if _, err := brewcrypto.BuildAAD(tt.instance, tt.record, generation, tt.purpose); err == nil {
				t.Fatal("BuildAAD() accepted an invalid closed-seam value")
			}
		})
	}
}
