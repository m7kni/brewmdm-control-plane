package endpointsecret

import "testing"

func TestUnquotedBytesRefusesAnEncodingShorterThanItsQuotes(t *testing.T) {
	for _, encoded := range [][]byte{nil, {}, []byte("x")} {
		if got, err := unquotedBytes(encoded); err == nil {
			t.Fatalf("unquotedBytes(%q) = %d, want a refusal", encoded, got)
		}
	}
	for encoded, want := range map[string]uint64{`""`: 0, `"ab"`: 2} {
		if got, err := unquotedBytes([]byte(encoded)); err != nil || got != want {
			t.Fatalf("unquotedBytes(%s) = %d, %v; want %d", encoded, got, err, want)
		}
	}
}
