package deviceread

import (
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// Agent and bearer callers, and any session that is not a general browser
// session, never get the FileVault reveal locator. The decision is made before
// any read: the nil transaction would fail the first statement.
func TestFileVaultRevealLocatorOmittedForAgentAndNonBrowserSessions(t *testing.T) {
	grant := &auth.AgentGrant{TokenID: uuid.New(), UseID: uuid.New(), Capability: authz.FleetRead}
	for name, session := range map[string]auth.Session{
		"read grant beside a browser session":  {ReadGrant: &auth.ReadGrant{}, ID: uuid.NewString(), UserID: uuid.NewString(), Scope: auth.GeneralSession},
		"agent or bearer grant":                {AgentGrant: grant, UserID: uuid.NewString()},
		"agent grant beside a browser session": {AgentGrant: grant, ID: uuid.NewString(), UserID: uuid.NewString(), Scope: auth.GeneralSession},
		"recovery session":                     {ID: uuid.NewString(), UserID: uuid.NewString(), Scope: authz.SessionScope("recovery")},
		"no scope":                             {ID: uuid.NewString(), UserID: uuid.NewString()},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := enrolmentFileVaultReveal(t.Context(), nil, session, uuid.New(), EnrolmentRuntime{FileVaultReveal: true, FileVaultAgentApproval: true})
			if err != nil || got != nil {
				t.Fatalf("locator %+v, %v; want none before any read", got, err)
			}
		})
	}
}
