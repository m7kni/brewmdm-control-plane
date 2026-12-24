package statusfacts

import (
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestGenerationCurrentRequiresBothSidesEqual(t *testing.T) {
	first, second := uuid.New(), uuid.New()
	for _, tc := range []struct {
		name           string
		device, report *uuid.UUID
		want           bool
	}{
		{"equal", &first, &first, true},
		{"earlier generation", &second, &first, false},
		{"legacy report", &first, nil, false},
		{"unproven device", nil, &first, false},
		{"neither", nil, nil, false},
	} {
		if got := GenerationCurrent(tc.device, tc.report); got != tc.want {
			t.Errorf("%s: GenerationCurrent = %t, want %t", tc.name, got, tc.want)
		}
	}
}

func TestCurrentGenerationFactPredicateBindsToAliasAndRejectsInjection(t *testing.T) {
	predicate := CurrentGenerationFactPredicate("facts")
	for _, want := range []string{"generation_report.id=facts.report_id", "generation_report.enrolment_id=facts.enrolment_id", "generation_device.authentication_generation IS NOT NULL"} {
		if !strings.Contains(predicate, want) {
			t.Errorf("predicate lacks %q: %s", want, predicate)
		}
	}
	defer func() {
		if recover() == nil {
			t.Fatal("a non-identifier alias must be refused")
		}
	}()
	CurrentGenerationFactPredicate("facts; DROP TABLE x")
}
