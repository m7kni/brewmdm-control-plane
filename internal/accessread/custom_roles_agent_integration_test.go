package accessread

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// An Owner's agent credential reads the custom role list (access.read) but is
// never an assigner here: the picker flag is for a browser session, so every
// role is listed with assignableByMe false even though the issuing Owner holds
// every capability (#3336).
func TestListCustomRolesForConsoleNeverMarksARoleAssignableToAnAgentCredential(t *testing.T) {
	t.Parallel()
	harness := startAccessReadSchema(t)
	ctx := context.Background()
	at := time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC)
	owner := seedAccessReadSession(ctx, t, harness, "owner", at)
	role := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO custom_roles (id, name, revision, created_by_user_id, created_at, updated_by_user_id, updated_at) VALUES ($1,'Fleet reader',1,$2,clock_timestamp(),$2,clock_timestamp())`, role, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO custom_role_capabilities (role_id, capability) VALUES ($1,$2)`, role, string(authz.FleetRead)); err != nil {
		t.Fatal(err)
	}
	token, use := uuid.New(), uuid.New()
	digest := sha256.Sum256([]byte(token.String()))
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES($1,'list agent',$2,$3,clock_timestamp(),clock_timestamp()+interval '1 hour')`, []any{token, digest[:], owner.UserID}},
		{`INSERT INTO api_token_scopes(token_id,scope) VALUES($1,'agent:operations')`, []any{token}},
		{`INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,request_operation,occurred_at) VALUES($1,'use','api-token',$2,$3,$3,ARRAY['agent:operations'],'GET /api/v1/access/custom-roles',clock_timestamp())`, []any{use, owner.UserID, token}},
	} {
		if _, err := harness.ApplicationPool().Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	agent := auth.Session{UserID: owner.UserID, AgentGrant: &auth.AgentGrant{TokenID: token, UseID: use, Capability: authz.AccessRead}}
	service := NewService(harness.ApplicationPool(), 10)
	list, err := service.ListCustomRolesForConsole(ctx, agent)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 1 || list.Items[0].ID != role || list.Items[0].AssignableByMe {
		t.Fatalf("agent list = %+v, want the one role with assignableByMe false", list.Items)
	}
	// The same Owner in a browser session may assign it, so the flag turned off
	// by the credential and not by the role.
	browser, err := service.ListCustomRolesForConsole(ctx, owner)
	if err != nil || len(browser.Items) != 1 || !browser.Items[0].AssignableByMe {
		t.Fatalf("browser list = %+v, %v, want assignableByMe true", browser.Items, err)
	}
	// A read-only MCP token cannot list custom roles for access assignment.
	read := auth.Session{UserID: owner.UserID, ReadGrant: &auth.ReadGrant{TokenID: uuid.New(), UseID: uuid.New(), Scope: "fleet:read", Capability: authz.FleetRead}}
	if _, err := service.ListCustomRolesForConsole(ctx, read); !errors.Is(err, ErrForbidden) {
		t.Fatalf("read-grant list = %v, want forbidden", err)
	}
}
