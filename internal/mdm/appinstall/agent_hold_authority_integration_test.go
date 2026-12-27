package appinstall_test

import (
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// A held step is deferred work. A package an agent credential asked for is
// published only while the credential and its issuer still qualify.
func TestHeldAgentPackageNeedsItsCredentialAtRelease(t *testing.T) {
	t.Parallel()
	const bundle = "com.example.held"
	for _, test := range []struct {
		name, lose, outcome string
		delivered           int
	}{
		{"revoked token", `UPDATE api_tokens SET revoked_at=clock_timestamp(), revoked_by_user_id=created_by_user_id WHERE id=$1`, "expired", 0},
		{"demoted issuer", `UPDATE access_assignments SET role='operator' WHERE user_id=(SELECT created_by_user_id FROM api_tokens WHERE id=$1)`, "expired", 0},
		{"valid token", "", "released", 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			f := newAgentFixture(t)
			report := f.packageReporter(t)
			f.recordHomebrewPin(t, fixtureHomebrewPin())
			preparation, err := f.service.CreateAgent(f.ctx, f.session, f.preparationInput())
			if err != nil {
				t.Fatal(err)
			}
			homebrew, err := f.service.CreateAgent(f.ctx, f.session, f.homebrewInput())
			if err != nil {
				t.Fatal(err)
			}
			tokens, err := apitoken.NewService(f.h.ApplicationPool())
			if err != nil {
				t.Fatal(err)
			}
			minted, err := tokens.Mint(f.ctx, f.session, apitoken.MintInput{Name: "held", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			actor, err := tokens.AdmitAgent(f.ctx, minted.Secret, "POST /api/v1/mdm/applications/agent")
			if err != nil {
				t.Fatal(err)
			}
			token := uuid.MustParse(actor.TokenID)
			in := f.input
			in.Package.URL = "https://packages.example.test/held-1.pkg"
			in.Package.SHA256 = sha256.Sum256([]byte("synthetic held bytes"))
			in.BundleIdentifier = bundle
			held, err := f.service.CreateAgent(f.ctx, auth.Session{UserID: actor.MintedByUserID, AgentGrant: &auth.AgentGrant{TokenID: token, UseID: actor.UseID, Capability: authz.SoftwareManage}}, in)
			if err != nil || held.State != "held" {
				t.Fatalf("agent request = %q, %v; want held", held.State, err)
			}
			if test.lose != "" {
				if _, err := f.h.MigrationPool().Exec(f.ctx, test.lose, token); err != nil {
					t.Fatal(err)
				}
			}
			report(installedPackage(preparation, fixturePreparationIdentity, "1.2.3"))
			f.release(t, 1)
			report(installedPackage(preparation, fixturePreparationIdentity, "1.2.3"), installedPackage(homebrew, "sh.brew.homebrew", fixtureHomebrewVersion))
			f.release(t, test.delivered)
			if got := f.declaredDeliveries(t, bundle); got != test.delivered {
				t.Errorf("deliveries = %d, want %d", got, test.delivered)
			}
			var outcome string
			if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT COALESCE(outcome,'waiting') FROM mdm_agent_package_holds WHERE id=$1`, held.ID).Scan(&outcome); err != nil {
				t.Fatal(err)
			}
			if outcome != test.outcome {
				t.Errorf("hold = %s, want %s", outcome, test.outcome)
			}
		})
	}
}
