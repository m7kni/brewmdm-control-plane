package device

import "testing"

func TestDeviceErasureTargetRequiresRevocationAndExactConfirmation(t *testing.T) {
	for _, tc := range []struct {
		name, storedName, confirmation, status string
		allowed                                bool
	}{
		// Retired endpoints are revoked; a repair or plain revocation leaves
		// one revoked but not retired. Both no longer hold device authority.
		{"confirmed revoked target", "Synthetic Mac", "Synthetic Mac", "revoked", true},
		{"still active", "Synthetic Mac", "Synthetic Mac", "active", false},
		{"another target", "Synthetic Mac", "Other Synthetic Mac", "revoked", false},
		{"different case", "Synthetic Mac", "synthetic Mac", "revoked", false},
		{"extra whitespace", "Synthetic Mac", "Synthetic Mac ", "revoked", false},
		{"missing confirmation", "", "", "revoked", false},
		{"unknown status", "Synthetic Mac", "Synthetic Mac", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := AllowsDeviceErasureTarget(tc.storedName, tc.confirmation, tc.status); got != tc.allowed {
				t.Errorf("target eligible = %t, want %t", got, tc.allowed)
			}
		})
	}
}
