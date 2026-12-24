package apitoken_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

func TestRotationRefusesReadAndRevokedCallers(t *testing.T) {
	t.Parallel()
	c := startOIDCCustody(t)
	ctx := t.Context()
	service := newAdmissionService(t, c.pool, 100).EnableReadScopes()
	owner := c.minter(authz.Owner, 0)
	mint := func(scope apitoken.Scope) apitoken.Minted {
		t.Helper()
		return mintAdmission(ctx, t, service, owner.session, scope)
	}
	target := mint(apitoken.AgentOperations)
	var expiry time.Time
	if err := c.pool.QueryRow(ctx, `SELECT expires_at FROM api_tokens WHERE id=$1`, target.Token.ID).Scan(&expiry); err != nil {
		t.Fatal(err)
	}
	refuse := func(name string, use context.Context, caller auth.Session) {
		t.Helper()
		before := c.count(`SELECT count(*) FROM api_tokens WHERE created_by_user_id=$1`, owner.user)
		signal := auth.WithStepUpSignal(use)
		rotation, err := service.Rotate(signal, caller, target.Token.ID)
		if !errors.Is(err, apitoken.ErrForbidden) || auth.StepUpRequired(signal) || rotation.Secret != "" {
			t.Fatalf("%s: want forbidden without a prompt or replacement, got %v, prompt=%t, issued=%t", name, err, auth.StepUpRequired(signal), rotation.Secret != "")
		}
		if c.count(`SELECT count(*) FROM api_tokens WHERE created_by_user_id=$1`, owner.user) != before ||
			c.count(`SELECT count(*) FROM api_tokens WHERE id=$1 AND revoked_at IS NULL AND expires_at=$2`, target.Token.ID, expiry) != 1 ||
			c.count(`SELECT count(*) FROM api_token_audit_events WHERE operation='rotate' AND subject_token_id=$1`, target.Token.ID) != 0 {
			t.Fatalf("%s: refusal minted a token, changed the target or recorded a rotation", name)
		}
	}

	reader := mint(apitoken.FleetRead)
	read, err := service.AdmitRead(ctx, reader.Secret, apitoken.FleetRead, "GET /api/v1/devices")
	if err != nil {
		t.Fatal(err)
	}
	refuse("read token", ctx, auth.Session{UserID: read.MintedByUserID, ReadGrant: &auth.ReadGrant{
		TokenID: uuid.MustParse(read.TokenID), UseID: read.UseID, Scope: string(read.Scope), Capability: authz.FleetRead,
	}})

	agent := mint(apitoken.AgentOperations)
	admit := func() (context.Context, auth.Session) {
		t.Helper()
		actor, err := service.AdmitAgent(ctx, agent.Secret, "POST /api/v1/access/api-tokens/{tokenId}/rotate")
		if err != nil {
			t.Fatal(err)
		}
		caller := auth.Session{UserID: actor.MintedByUserID, AgentGrant: &auth.AgentGrant{
			TokenID: uuid.MustParse(actor.TokenID), UseID: actor.UseID, Capability: authz.AccessMutate,
		}}
		return audit.WithAgentUse(auth.WithAdmittedAgent(ctx, caller), actor.UseID), caller
	}
	// Prove the same caller can rotate another token with the same issuer and
	// scope, then revoke it between admission and the next rotation.
	control := mint(apitoken.AgentOperations)
	use, caller := admit()
	if rotation, err := service.Rotate(use, caller, control.Token.ID); err != nil || rotation.Secret == "" {
		t.Fatalf("live agent rotation: %v", err)
	}
	use, caller = admit()
	if err := service.Revoke(ctx, owner.session, agent.Token.ID); err != nil {
		t.Fatal(err)
	}
	refuse("revoked after admission", use, caller)
	if rotation, err := service.Rotate(ctx, owner.session, target.Token.ID); err != nil || rotation.Secret == "" {
		t.Fatalf("Owner rotation after both refusals: %v", err)
	}
}
