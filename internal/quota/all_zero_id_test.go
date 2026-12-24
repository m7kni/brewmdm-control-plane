package quota

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

func TestAllZeroSessionIDIsRefused(t *testing.T) {
	t.Parallel()
	const zero = "00000000-0000-0000-0000-000000000000"
	const value = "6f1c1f0a-8d52-4a4e-9b8e-2b1f3c4d5e6f"
	if !validQuotaGeneralSession(auth.Session{Scope: auth.GeneralSession, ID: value, UserID: value}) {
		t.Fatal("a general session with canonical IDs was refused")
	}
	for name, session := range map[string]auth.Session{
		"session": {Scope: auth.GeneralSession, ID: zero, UserID: value},
		"user":    {Scope: auth.GeneralSession, ID: value, UserID: zero},
	} {
		if validQuotaGeneralSession(session) {
			t.Errorf("an all-zero %s ID was accepted", name)
		}
	}
}
