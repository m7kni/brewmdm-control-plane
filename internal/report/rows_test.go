package report

import (
	"math"
	"testing"
	"time"
)

func TestValidateRowsRejectsUnsupportedAndNonFiniteValues(t *testing.T) {
	for _, value := range []any{time.Now(), map[string]any{"nested": "map"}, math.NaN(), math.Inf(1)} {
		if err := ValidateRows([]Row{{"kind": "test", "value": value}}); err == nil {
			t.Fatalf("ValidateRows(%T) succeeded", value)
		}
	}
	if err := ValidateRows([]Row{{"kind": "test", "value": []any{"stable", int64(1), true}}}); err != nil {
		t.Fatalf("ValidateRows(valid) = %v", err)
	}
}
