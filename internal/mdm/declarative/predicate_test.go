package declarative

import (
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"testing"
)

func TestPredicateUsesActualPlatformVersion(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		os, version string
		wantErr     bool
	}{{"macOS", "12.0", true}, {"macOS", "13.0", false}, {"iOS", "14.0", true}, {"iOS", "15.0", false}} {
		target := schema.Target{OS: tc.os, OSVersion: tc.version, Channel: "device", Enrollment: "device", Scope: "system"}
		err := ValidatePredicate("com.apple.activation.simple", map[string]any{"Predicate": "TRUEPREDICATE"}, target, true)
		if (err != nil) != tc.wantErr {
			t.Fatalf("predicate on %s %s: %v", tc.os, tc.version, err)
		}
	}
}

func TestValidatePredicate(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name                    string
		declarationType         string
		payload                 map[string]any
		customPredicatesEnabled bool
		wantErr                 bool
	}{
		{
			name:            "predicate omitted",
			declarationType: "com.apple.activation.simple",
			payload:         map[string]any{"StandardConfigurations": []any{}},
		},
		{
			name:            "empty predicate is permitted while disabled",
			declarationType: "com.apple.activation.simple",
			payload:         map[string]any{"Predicate": ""},
		},
		{
			name:            "non-empty predicate is refused while disabled",
			declarationType: "com.apple.activation.simple",
			payload:         map[string]any{"Predicate": "TRUEPREDICATE"},
			wantErr:         true,
		},
		{
			name:                    "schema-supported predicate is permitted when enabled",
			declarationType:         "com.apple.activation.simple",
			payload:                 map[string]any{"Predicate": "TRUEPREDICATE"},
			customPredicatesEnabled: true,
		},
		{
			name:                    "predicate is illegal for configuration declaration",
			declarationType:         "com.apple.configuration.management.test",
			payload:                 map[string]any{"Predicate": "TRUEPREDICATE"},
			customPredicatesEnabled: true,
			wantErr:                 true,
		},
		{
			name:            "an administrator's property named Predicate is no predicate",
			declarationType: "com.apple.management.properties",
			payload:         map[string]any{"Predicate": true},
		},
		{
			name:            "its text is the administrator's own while predicates are disabled",
			declarationType: "com.apple.management.properties",
			payload:         map[string]any{"Predicate": "TRUEPREDICATE"},
		},
		{
			name:                    "predicate is illegal for another management declaration",
			declarationType:         "com.apple.management.organization-info",
			payload:                 map[string]any{"Predicate": "TRUEPREDICATE"},
			customPredicatesEnabled: true,
			wantErr:                 true,
		},
		{
			name:                    "predicate is illegal for unknown declaration",
			declarationType:         "com.example.unknown",
			payload:                 map[string]any{"Predicate": "TRUEPREDICATE"},
			customPredicatesEnabled: true,
			wantErr:                 true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := ValidatePredicate(test.declarationType, test.payload, schema.Target{OS: "macOS", OSVersion: "26.0", Channel: "device", Enrollment: "supervised", Scope: "system"}, test.customPredicatesEnabled)
			if (err != nil) != test.wantErr {
				t.Fatalf("ValidatePredicate() error = %v, want error %t", err, test.wantErr)
			}
		})
	}
}
