package suppliedkey

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/smallstep/pkcs7"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/suppliedkey/suppliedkeytest"
)

func TestCheckStructureBounds(t *testing.T) {
	t.Parallel()
	const elements, depth = 6, 3
	null := []byte{0x05, 0x00}
	sequence := func(items ...[]byte) []byte {
		body := bytes.Join(items, nil)
		return append([]byte{0x30, byte(len(body))}, body...) // #nosec G115 -- every fixture body is under 128 bytes.
	}
	indefinite := func(items ...[]byte) []byte {
		return slices.Concat([]byte{0x30, 0x80}, bytes.Join(items, nil), []byte{0, 0})
	}
	for _, test := range []struct {
		name string
		raw  []byte
		want error
	}{
		{"as many elements as allowed", sequence(null, null, null, null, null), nil},
		{"one element more", sequence(null, null, null, null, null, null), ErrStructure},
		{"as deep as allowed", sequence(sequence(null)), nil},
		{"one level more", sequence(sequence(sequence(null))), ErrStructure},
		{"indefinite, as many elements as allowed", indefinite(null, null, null, null, null), nil},
		{"indefinite, one element more", indefinite(null, null, null, null, null, null), ErrStructure},
		{"indefinite, as deep as allowed", indefinite(indefinite(null)), nil},
		{"indefinite, one level more", indefinite(indefinite(indefinite(null))), ErrStructure},
		{"long form length", append([]byte{0x04, 0x81, 0x80}, make([]byte, 128)...), nil},
		{"high tag number", []byte{0x1f, 0x81, 0x01, 0x00}, nil},
		{"bytes after the message", append(sequence(null), 0xff), nil},
		{"empty", nil, ErrStructure},
		{"identifier only", []byte{0x30}, ErrStructure},
		{"unfinished high tag number", []byte{0x1f, 0x81}, ErrStructure},
		{"length past the end", []byte{0x04, 0x05, 0x00}, ErrStructure},
		{"length octets past the end", []byte{0x04, 0x84, 0x01}, ErrStructure},
		{"element past the end of its parent", []byte{0x30, 0x02, 0x04, 0x01, 0x00}, ErrStructure},
		{"indefinite primitive", []byte{0x04, 0x80, 0x00, 0x00}, ErrStructure},
		{"indefinite without an end", []byte{0x30, 0x80, 0x05, 0x00}, ErrStructure},
	} {
		if err := checkStructure(test.raw, elements, depth); !errors.Is(err, test.want) {
			t.Errorf("%s: checkStructure() = %v, want %v", test.name, err, test.want)
		}
	}
}

// Devices send CMS with indefinite lengths as well as definite ones.
func TestParseReadsBothLengthForms(t *testing.T) {
	t.Parallel()
	definite := suppliedkeytest.Envelope(t, []byte("fixture"))
	// The outermost element has a two-octet length.
	indefinite := slices.Concat([]byte{0x30, 0x80}, definite[4:], []byte{0, 0})
	for name, raw := range map[string][]byte{"definite": definite, "indefinite": indefinite} {
		signed, err := Parse(raw)
		if err != nil || string(signed.Content) != "fixture" || len(signed.Signers) != 1 {
			t.Errorf("%s: Parse() = %v, want the signed message", name, err)
		}
	}
	for name, raw := range suppliedkeytest.Structures(4 * limits.MessageElements) {
		if _, err := Parse(raw); !errors.Is(err, ErrStructure) {
			t.Errorf("%s: Parse() = %v, want %v", name, err, ErrStructure)
		}
	}
}

// Whatever the check accepts must be no larger for the library than the check
// counted, so the two have to agree on where every element ends.
func FuzzCheckStructureAgreesWithLibrary(f *testing.F) {
	f.Add([]byte{0x30, 0x80, 0x05, 0x00, 0x00, 0x00})
	f.Add([]byte{0x30, 0x04, 0x30, 0x80, 0x00, 0x00})
	f.Add([]byte{0x3f, 0x81, 0x01, 0x02, 0x05, 0x00})
	f.Fuzz(func(t *testing.T, raw []byte) {
		if checkStructure(raw, 64, 8) != nil {
			return
		}
		// The library reports a reading failure with this prefix.
		if _, err := pkcs7.Parse(raw); err != nil && bytes.HasPrefix([]byte(err.Error()), []byte("ber2der:")) {
			t.Fatalf("the check accepted %x, which the library cannot read: %v", raw, err)
		}
	})
}
