package profiles

import (
	"errors"
	"testing"
)

func TestFileVaultSaveRejectsClientCustodyFields(t *testing.T) {
	for _, key := range []string{"PayloadUUID", "EncryptCertPayloadUUID", "PayloadCertificateUUID", "Certificate", "PayloadContent", "Username", "Password", "UseKeychain", "OutputPath", "ForceEnableInSetupAssistant", "DeviceKey"} {
		t.Run(key, func(t *testing.T) {
			body := []byte(`{"mode":"enforce","location":"IT","` + key + `":"unsafe"}`)
			if got := validateFileVaultInput(body); !errors.Is(got, ErrInvalidProfile) {
				t.Fatalf("%s accepted: %v", key, got)
			}
		})
	}
	if err := validateFileVaultInput([]byte(`{"mode":"enforce","mode":"escrow_only","location":"IT"}`)); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("duplicate mode accepted: %v", err)
	}
	for _, mode := range []string{"enforce", "escrow_only", "exclude"} {
		if err := validateFileVaultInput([]byte(`{"mode":"` + mode + `","location":"IT"}`)); err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
	}
}

func TestFileVaultGeneratedScalarValidationRejectsNullAndWrongTypes(t *testing.T) {
	for _, field := range []string{"location", "deferForceAtUserLoginMaxBypassAttempts", "deferDontAskAtUserLogout", "showRecoveryKey"} {
		t.Run(field, func(t *testing.T) {
			body := `{"mode":"enforce","location":"IT","` + field + `":null}`
			if field == "location" {
				body = `{"mode":"enforce","location":null}`
			}
			if err := validateFileVaultInput([]byte(body)); !errors.Is(err, ErrInvalidProfile) {
				t.Fatalf("null scalar accepted: %v", err)
			}
		})
	}
}

// Several forbidden fields in one request: the refusal names the smallest one,
// the same on every attempt, not whichever the decoder's map yields first.
func TestFileVaultForbiddenFieldRefusalNamesTheSmallestFieldEveryTime(t *testing.T) {
	body := []byte(`{"mode":"enforce","location":"IT","Username":"x","Certificate":"x","PayloadUUID":"x","OutputPath":"x","DeviceKey":"x","Password":"x"}`)
	for attempt := 0; attempt < 50; attempt++ {
		err := validateFileVaultInput(body)
		var field *ErrFileVaultParameter
		if !errors.As(err, &field) {
			t.Fatalf("attempt %d: want a forbidden-field refusal, got %v", attempt, err)
		}
		if field.Key != "Certificate" {
			t.Fatalf("attempt %d: refusal names %q, want the smallest forbidden field Certificate", attempt, field.Key)
		}
	}
}
