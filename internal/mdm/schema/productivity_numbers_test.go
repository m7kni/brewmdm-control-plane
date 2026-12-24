package schema

import (
	"math/big"
	"strings"
	"testing"
)

func TestProductivityDecimalExactIntegersAndBounds(t *testing.T) {
	// Independent rational comparison over bounded fixtures exercises signs,
	// zero, decimal cancellation, carry/borrow and equivalent exponent spellings.
	tokens := []string{"-1e2", "-1", "-0.1", "-1e-20", "-0.000", "0", "0e-20", "1e-20", "0.01", "0.10000000000000001", "1", "1.0000000000000001", "2", "2.0000000000000001", "20000e-4", "0.02000e2", "1e+000001", "999e-1", "9007199254740993", "1e99", "1e100", "1e-100", "1000000000000000000000000000000e-30", "0.00000000000000000001e20"}
	for _, left := range tokens {
		a, ok := parseProductivityDecimal(left)
		if !ok {
			t.Fatalf("valid fixture refused: %s", left)
		}
		exact, ok := new(big.Rat).SetString(left)
		if !ok {
			t.Fatal("fixture")
		}
		if a.integer() != (exact.Denom().Cmp(big.NewInt(1)) == 0) {
			t.Fatalf("integer mismatch for %s", left)
		}
		for _, right := range tokens {
			b, ok := parseProductivityDecimal(right)
			if !ok {
				t.Fatal("fixture")
			}
			other, _ := new(big.Rat).SetString(right)
			if a.compare(b) != exact.Cmp(other) {
				t.Fatalf("exact ordering mismatch: %s vs %s", left, right)
			}
		}
	}
	for _, invalid := range []string{"", `"1"`, "null", "NaN", "+1", "01", "1e", "1.0x", "[1]"} {
		if _, ok := parseProductivityDecimal(invalid); ok {
			t.Fatalf("non-number accepted: %q", invalid)
		}
	}
	// Large exponent VALUES and strings remain symbolic. Zero is still exactly
	// zero; a very small nonzero number is never rounded down to integer zero.
	zero, ok := parseProductivityDecimal("-0e+" + strings.Repeat("9", 20000))
	if !ok || !zero.integer() || zero.sign() != 0 {
		t.Fatal("exact zero")
	}
	tiny, ok := parseProductivityDecimal("1e-" + strings.Repeat("9", 20000))
	if !ok || tiny.integer() {
		t.Fatal("tiny nonzero rounded to integer")
	}
}

func TestProductivityRawNumbersExponentResources(t *testing.T) {
	for _, token := range []string{"1e-1000000", "1e1000000", "1e-" + strings.Repeat("9", 20000)} {
		payload := []byte(`{"MaximumVirtualDisplays":` + token + `}`)
		result := testing.Benchmark(func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if ValidateProductivityRawNumbers("com.apple.configuration.screensharing.host.settings", payload) == nil {
					b.Fatal("invalid exponent admitted")
				}
			}
		})
		// A regression expanding powers of ten blows this resource assertion. The
		// budget is test instrumentation proportional to input bytes, NOT a numeric
		// admission limit; exponent magnitude never determines allocation size.
		budget := int64(64*1024 + 32*len(payload))
		if result.AllocedBytesPerOp() > budget {
			t.Fatalf("exponent expansion: token bytes=%d allocated=%d budget=%d", len(payload), result.AllocedBytesPerOp(), budget)
		}
		t.Logf("input=%d bytes; allocation=%d B/op; time=%d ns/op", len(payload), result.AllocedBytesPerOp(), result.NsPerOp())
	}
}
