package canonicalid_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

const zero = "00000000-0000-0000-0000-000000000000"

func TestAllZeroIsNotAnIdentifier(t *testing.T) {
	t.Parallel()
	refusal := errors.New("refused")
	if id, ok := canonicalid.Parse(zero); ok || id != uuid.Nil {
		t.Errorf("Parse(all zero) = %v, %t; want refused", id, ok)
	}
	if canonicalid.Valid(zero) {
		t.Error("Valid(all zero) = true")
	}
	if _, err := canonicalid.ParseOr(zero, refusal); !errors.Is(err, refusal) {
		t.Errorf("ParseOr(all zero) error = %v, want the caller's refusal", err)
	}
	if _, err := canonicalid.Read(zero); !errors.Is(err, canonicalid.ErrNotID) {
		t.Errorf("Read(all zero) error = %v, want ErrNotID", err)
	}
	if !canonicalid.ValidPayloadUUID(zero) {
		t.Error("ValidPayloadUUID(all zero) = false; a profile may carry it")
	}
}

func TestOnlyTheCanonicalForm(t *testing.T) {
	t.Parallel()
	const value = "6f1c1f0a-8d52-4a4e-9b8e-2b1f3c4d5e6f"
	if id, ok := canonicalid.Parse(value); !ok || id.String() != value {
		t.Fatalf("Parse(%q) = %v, %t", value, id, ok)
	}
	// uuid.Parse alone reads all but the last three of these.
	for _, other := range []string{
		"6F1C1F0A-8D52-4A4E-9B8E-2B1F3C4D5E6F",
		"{" + value + "}",
		"urn:uuid:" + value,
		"6f1c1f0a8d524a4e9b8e2b1f3c4d5e6f",
		" " + value,
		value + "\n",
		"",
	} {
		if canonicalid.Valid(other) || canonicalid.ValidPayloadUUID(other) {
			t.Errorf("%q accepted", other)
		}
	}
}
