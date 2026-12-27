package pkgcatalogue_test

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// agent mints a full-access agent credential of the owner and admits one use of it
// for the route.
func (f deliveryFixture) agent(t *testing.T, route string, capability authz.Capability) auth.Session {
	t.Helper()
	tokens, err := apitoken.NewService(f.h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	minted, err := tokens.Mint(f.ctx, f.owner, apitoken.MintInput{Name: "Fixture agent", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().UTC().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	actor, err := tokens.AdmitAgent(f.ctx, minted.Secret, route)
	if err != nil {
		t.Fatal(err)
	}
	return auth.Session{UserID: actor.MintedByUserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(actor.TokenID), UseID: actor.UseID, Capability: capability}}
}

const (
	revokeAgent  = `UPDATE api_tokens SET revoked_at=clock_timestamp(),revoked_by_user_id=created_by_user_id WHERE id=$1`
	expireAgent  = `UPDATE api_tokens SET created_at=clock_timestamp()-interval '2 hours',expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`
	demoteIssuer = `UPDATE access_assignments SET role='operator' WHERE user_id=(SELECT created_by_user_id FROM api_tokens WHERE id=$1)`
)
