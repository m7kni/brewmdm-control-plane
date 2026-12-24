package declarative

import "testing"

// Every type the unmasked document read admits beyond the closed productivity
// types is admitted under its own class only and has its payload checked.
func TestDocumentAdmission(t *testing.T) {
	t.Parallel()
	for _, row := range []struct {
		class, kind    string
		admitted, open bool
	}{
		{"configuration", "com.apple.configuration.safari.settings", true, false},
		{"management", "com.apple.configuration.safari.settings", false, false},
		{"configuration", "com.apple.configuration.package", true, true},
		{"management", "com.apple.configuration.package", false, true},
		{"management", "com.apple.management.properties", true, true},
		{"configuration", "com.apple.management.properties", false, true},
		{"management", "com.apple.management.organization-info", true, true},
		{"configuration", "com.apple.management.organization-info", false, true},
		{"management", "com.apple.management.server-capabilities", false, false},
		{"activation", "com.apple.activation.simple", false, false},
		{"configuration", "com.apple.configuration.passcode.settings", false, false},
	} {
		if admitted, open := documentAdmission(row.class, row.kind); admitted != row.admitted || open != row.open {
			t.Errorf("%s %s = %v, %v, want %v, %v", row.class, row.kind, admitted, open, row.admitted, row.open)
		}
	}
}
