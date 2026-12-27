package apitoken_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

func seedPreauthTestGroup(t *testing.T, c *oidcCustody, ownerUserID string) string {
	t.Helper()
	groupID := uuid.New()
	name := "preauth-grant-group-" + groupID.String()
	c.exec(`WITH created AS (
		INSERT INTO device_groups (id, name, description, current_revision, created_by_user_id, created_at, updated_at)
		VALUES ($1, $2, 'fixture group', 1, $3, clock_timestamp(), clock_timestamp())
		RETURNING id, name, description, current_revision, created_by_user_id, created_at
	)
	INSERT INTO device_group_revisions (group_id, revision, name_snapshot, description_snapshot, membership_digest, created_by_user_id, created_at)
	SELECT id, current_revision, name, description, $4, created_by_user_id, created_at FROM created`,
		groupID, name, ownerUserID, bytes.Repeat([]byte{0x23}, sha256.Size))
	return groupID.String()
}

func TestPreauthorizationGrantMintListRotateAndAdmission(t *testing.T) {
	t.Parallel()
	c := startOIDCCustody(t)
	ctx := context.Background()
	service := newAdmissionService(t, c.pool, 1000)
	local := seedAdmissionOwner(ctx, t, c.pool)
	groupID := seedPreauthTestGroup(t, c, local.UserID)
	placement := "lab-bench-4"
	grant := &apitoken.PreauthorizationGrant{
		TargetGroupID:          groupID,
		EndpointUpdateVariant:  "test",
		Placement:              &placement,
		MaximumLifetimeSeconds: 1800,
	}
	scopes := []apitoken.Scope{apitoken.AgentOperations, apitoken.AgentEnrolmentPreauthorizations}
	input := func(g *apitoken.PreauthorizationGrant, s ...apitoken.Scope) apitoken.MintInput {
		return apitoken.MintInput{
			Name:                  "preauth-" + uuid.NewString()[:8],
			Scopes:                s,
			ExpiresAt:             time.Now().UTC().Add(2 * time.Hour),
			PreauthorizationGrant: g,
		}
	}

	// Non-existent target group is refused with ErrNotFound and leaves no token row.
	missingGroup := *grant
	missingGroup.TargetGroupID = uuid.NewString()
	if _, err := service.Mint(ctx, local, input(&missingGroup, scopes...)); !errors.Is(err, apitoken.ErrNotFound) {
		t.Fatalf("missing group mint = %v, want ErrNotFound", err)
	}

	// A fresh Owner mints the bounded grant; plain agent credentials do not get it.
	minted, err := service.Mint(ctx, local, input(grant, scopes...))
	if err != nil {
		t.Fatalf("fresh Owner mint = %v", err)
	}
	if !slices.Contains(minted.Token.Scopes, apitoken.AgentEnrolmentPreauthorizations) {
		t.Fatalf("minted scopes = %v, missing preauthorisation scope", minted.Token.Scopes)
	}
	if minted.Token.PreauthorizationGrant == nil ||
		minted.Token.PreauthorizationGrant.TargetGroupID != groupID ||
		minted.Token.PreauthorizationGrant.EndpointUpdateVariant != "test" ||
		minted.Token.PreauthorizationGrant.Placement == nil ||
		*minted.Token.PreauthorizationGrant.Placement != placement ||
		minted.Token.PreauthorizationGrant.MaximumLifetimeSeconds != 1800 {
		t.Fatalf("minted grant = %+v, want %+v", minted.Token.PreauthorizationGrant, grant)
	}
	plain, err := service.Mint(ctx, local, input(nil, apitoken.AgentOperations))
	if err != nil {
		t.Fatalf("plain agent mint = %v", err)
	}
	if slices.Contains(plain.Token.Scopes, apitoken.AgentEnrolmentPreauthorizations) || plain.Token.PreauthorizationGrant != nil {
		t.Fatalf("plain agent credential gained preauthorisation scope/grant: %+v", plain.Token)
	}

	// List projects the fixed grant bounds on the scoped token and omits them on plain tokens.
	listed, err := service.List(ctx, local)
	if err != nil {
		t.Fatalf("List = %v", err)
	}
	foundGranted, foundPlain := false, false
	for _, token := range listed {
		if token.ID == minted.Token.ID {
			foundGranted = true
			if token.PreauthorizationGrant == nil || token.PreauthorizationGrant.TargetGroupID != groupID || token.PreauthorizationGrant.MaximumLifetimeSeconds != 1800 || token.PreauthorizationGrant.Placement == nil || *token.PreauthorizationGrant.Placement != placement {
				t.Fatalf("listed granted token bounds = %+v", token.PreauthorizationGrant)
			}
		}
		if token.ID == plain.Token.ID {
			foundPlain = true
			if token.PreauthorizationGrant != nil {
				t.Fatalf("listed plain token unexpectedly has bounds: %+v", token.PreauthorizationGrant)
			}
		}
	}
	if !foundGranted || !foundPlain {
		t.Fatalf("List missing tokens: granted=%t plain=%t", foundGranted, foundPlain)
	}

	// Standalone Authorize / AuthorizeInTx refuse the add-on scope; AdmitGrantedAgent admits only the scoped token.
	const route = "POST /api/v1/device-enrollment/preauthorizations"
	if _, err := service.Authorize(ctx, minted.Secret, apitoken.AgentEnrolmentPreauthorizations); !errors.Is(err, apitoken.ErrForbidden) {
		t.Errorf("Authorize(preauth scope) = %v, want ErrForbidden", err)
	}
	if err := storepkg.WithTx(ctx, c.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := service.AuthorizeInTx(ctx, tx, minted.Secret, apitoken.AgentEnrolmentPreauthorizations)
		return err
	}); !errors.Is(err, apitoken.ErrForbidden) {
		t.Errorf("AuthorizeInTx(preauth scope) = %v, want ErrForbidden", err)
	}
	if _, err := service.AdmitGrantedAgent(ctx, plain.Secret, route, apitoken.AgentEnrolmentPreauthorizations); !errors.Is(err, apitoken.ErrForbidden) {
		t.Errorf("plain token AdmitGrantedAgent = %v, want ErrForbidden", err)
	}
	actor, err := service.AdmitGrantedAgent(ctx, minted.Secret, route, apitoken.AgentEnrolmentPreauthorizations)
	if err != nil || actor.MintedByUserID != local.UserID {
		t.Fatalf("scoped token AdmitGrantedAgent = %+v %v", actor, err)
	}
	// A bearer credential (even one carrying the scope) cannot mint another token.
	bearerSession := auth.Session{
		UserID:     actor.MintedByUserID,
		AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(actor.TokenID), UseID: actor.UseID, Capability: authz.ApproveDeviceEnrollment},
	}
	if _, err := service.Mint(ctx, bearerSession, input(grant, scopes...)); !errors.Is(err, apitoken.ErrForbidden) {
		t.Errorf("bearer Mint = %v, want ErrForbidden", err)
	}

	// Rotate preserves the exact grant bounds without widening them.
	rotated, err := service.Rotate(ctx, local, minted.Token.ID)
	if err != nil {
		t.Fatalf("Rotate = %v", err)
	}
	if rotated.Token.PreauthorizationGrant == nil ||
		rotated.Token.PreauthorizationGrant.TargetGroupID != groupID ||
		rotated.Token.PreauthorizationGrant.EndpointUpdateVariant != "test" ||
		rotated.Token.PreauthorizationGrant.Placement == nil ||
		*rotated.Token.PreauthorizationGrant.Placement != placement ||
		rotated.Token.PreauthorizationGrant.MaximumLifetimeSeconds != 1800 {
		t.Fatalf("rotated grant = %+v, want %+v", rotated.Token.PreauthorizationGrant, grant)
	}
	if _, err := service.AdmitGrantedAgent(ctx, rotated.Secret, route, apitoken.AgentEnrolmentPreauthorizations); err != nil {
		t.Fatalf("rotated AdmitGrantedAgent = %v", err)
	}

	// The grant needs a confirmed administrative session.
	beforeCount := c.count(`SELECT count(*) FROM api_tokens`)
	for name, statement := range map[string]string{
		"stale":    `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 hour' WHERE user_id=$1`,
		"operator": `UPDATE access_assignments SET role='operator' WHERE user_id=$1`,
		"recovery": `UPDATE sessions SET scope='recovery',oidc_identity_id=NULL WHERE user_id=$1`,
	} {
		session := seedAdmissionOwner(ctx, t, c.pool)
		c.exec(statement, session.UserID)
		if _, err := service.Mint(ctx, session, input(grant, scopes...)); !errors.Is(err, apitoken.ErrForbidden) {
			t.Errorf("%s mint = %v, want ErrForbidden", name, err)
		}
	}
	if _, err := service.Mint(ctx, c.minter(authz.Admin, time.Hour).session, input(grant, scopes...)); !errors.Is(err, apitoken.ErrForbidden) {
		t.Errorf("aged OIDC Admin mint = %v, want ErrForbidden", err)
	}
	if _, err := service.Mint(ctx, c.minter(authz.Owner, time.Hour).session, input(grant, scopes...)); !errors.Is(err, apitoken.ErrForbidden) {
		t.Errorf("aged OIDC Owner mint = %v, want ErrForbidden", err)
	}
	if after := c.count(`SELECT count(*) FROM api_tokens`); after != beforeCount {
		t.Errorf("refused mints left %d token rows", after-beforeCount)
	}
	for _, role := range []authz.Role{authz.Owner, authz.Admin} {
		issuer := c.minter(role, 0)
		issued, err := service.Mint(ctx, issuer.session, input(grant, scopes...))
		if err != nil || issued.Token.PreauthorizationGrant == nil {
			t.Fatalf("fresh OIDC %s mint = %+v %v", role, issued.Token, err)
		}
		use, err := service.AdmitGrantedAgent(ctx, issued.Secret, route, apitoken.AgentEnrolmentPreauthorizations)
		if err != nil || use.MintedByUserID != issuer.user.String() {
			t.Fatalf("OIDC %s credential admission = %+v, %v", role, use, err)
		}
	}
}
