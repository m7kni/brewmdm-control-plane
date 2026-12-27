package apitoken_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

func TestSelectedMintAndAdmission(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	c := startOIDCCustody(t)
	service, err := apitoken.NewServiceWithRateLimit(c.pool, apitoken.RateLimit{Requests: 2, Window: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	service.EnableReadScopes()
	issuer := c.minter(authz.Admin, 0)
	group := seedPreauthTestGroup(t, c, issuer.session.UserID)
	scope := &apitoken.ActionScope{Kind: "groups", DeviceGroupIDs: []string{group}}
	expiry := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	input := apitoken.MintInput{Name: "selected", Actions: []string{"scripts:run", "fleet:read", "scripts:read"}, Scope: scope, ExpiresAt: expiry}
	for _, bad := range [][]string{
		nil, {}, {"fleet:read", "fleet:read"}, {"policy:read"},
		{"scripts:run", "fleet:read"}, {"scripts:read"}, {"packages:install", "fleet:read"}, {"packages:read"},
		{"agent:operations"}, {"agent:device-secrets"}, {"fleet-config:apply"}, {"operations:create"},
	} {
		invalid := input
		invalid.Actions = bad
		if _, err := service.Mint(ctx, issuer.session, invalid); !errors.Is(err, apitoken.ErrInvalidInput) {
			t.Errorf("accepted actions %v: %v", bad, err)
		}
	}
	for _, bad := range []*apitoken.ActionScope{
		nil, {Kind: "fleet", DeviceGroupIDs: []string{}}, {Kind: "groups", DeviceGroupIDs: []string{}},
		{Kind: "groups", DeviceGroupIDs: []string{group, group}}, {Kind: "groups", DeviceGroupIDs: []string{"not a group"}}, {Kind: "unknown"},
	} {
		invalid := input
		invalid.Scope = bad
		if _, err := service.Mint(ctx, issuer.session, invalid); !errors.Is(err, apitoken.ErrInvalidInput) {
			t.Errorf("accepted scope %v: %v", bad, err)
		}
	}
	mixed := input
	mixed.Scopes = []apitoken.Scope{apitoken.FleetRead}
	if _, err := service.Mint(ctx, issuer.session, mixed); !errors.Is(err, apitoken.ErrInvalidInput) {
		t.Fatalf("mixed forms: %v", err)
	}
	missing := input
	missing.Scope = &apitoken.ActionScope{Kind: "groups", DeviceGroupIDs: []string{group, uuid.NewString()}}
	if _, err := service.Mint(ctx, issuer.session, missing); !errors.Is(err, apitoken.ErrNotFound) {
		t.Fatalf("missing group: %v", err)
	}
	for _, caller := range []auth.Session{c.minter(authz.Owner, 30*time.Minute).session, c.minter(authz.Operator, 0).session, c.minter(authz.Auditor, 0).session} {
		if _, err := service.Mint(ctx, caller, input); !errors.Is(err, apitoken.ErrForbidden) {
			t.Fatalf("unqualified mint: %v", err)
		}
	}
	if c.count(`SELECT count(*) FROM api_tokens WHERE name='selected'`) != 0 {
		t.Fatal("failed mint persisted a credential")
	}
	token, err := service.Mint(ctx, issuer.session, input)
	if err != nil {
		t.Fatal(err)
	}
	if c.count(`SELECT count(*) FROM api_token_scopes WHERE token_id=$1`, token.Token.ID) != 0 {
		t.Fatal("selected token acquired legacy authority")
	}
	const devices = "GET /api/v1/devices"
	const run = "POST /api/v1/scripts/{scriptId}/runs"
	for _, tc := range []struct{ action, op string }{{"fleet:read", run}, {"scripts:run", "POST /api/v1/operations"}, {"fleet:read", "GET /api/v1/inventory/homebrew/package-rollups"}, {"packages:install", "POST /api/v1/mdm/package-catalogue/items/{itemId}/install"}} {
		if _, err := service.AdmitSelected(ctx, token.Secret, tc.action, tc.op); !errors.Is(err, apitoken.ErrForbidden) {
			t.Errorf("%s on %s: %v", tc.action, tc.op, err)
		}
	}
	if _, err := service.AdmitAgent(ctx, token.Secret, devices); !errors.Is(err, apitoken.ErrForbidden) {
		t.Fatalf("agent admission: %v", err)
	}
	if _, err := service.AdmitRead(ctx, token.Secret, apitoken.FleetRead, devices); !errors.Is(err, apitoken.ErrForbidden) {
		t.Fatalf("legacy admission: %v", err)
	}
	if live, selected, err := service.LiveReadAccess(ctx, token.Secret); err != nil || !selected || !slices.Equal(live, []apitoken.Scope{apitoken.FleetRead}) {
		t.Fatalf("tool discovery: %v %t %v", live, selected, err)
	}
	session, legacy, err := service.AdmitOperation(ctx, token.Secret, apitoken.AgentOperations, run)
	if err != nil || legacy.Scope != "" || session.SelectedGrant == nil || session.SelectedGrant.Action != "scripts:run" || session.AgentGrant != nil || session.ReadGrant != nil || session.ID != "" || session.UserID != issuer.session.UserID {
		t.Fatalf("wrong script authority: %v", err)
	}
	if _, err := service.Mint(ctx, session, input); !errors.Is(err, apitoken.ErrForbidden) {
		t.Fatalf("delegation: %v", err)
	}
	if _, err := service.Rotate(ctx, session, token.Token.ID); !errors.Is(err, apitoken.ErrForbidden) {
		t.Fatalf("self rotation: %v", err)
	}
	if err := service.Revoke(ctx, session, token.Token.ID); !errors.Is(err, apitoken.ErrForbidden) {
		t.Fatalf("self revoke: %v", err)
	}
	if _, err := service.List(ctx, session); !errors.Is(err, apitoken.ErrForbidden) {
		t.Fatalf("management: %v", err)
	}
	if err := storepkg.WithTx(ctx, c.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		actor, err := auth.ResolveSelectedActor(ctx, tx, session, "scripts:run")
		if err == nil && !slices.Equal(actor.TokenGroups, []uuid.UUID{uuid.MustParse(group)}) {
			return errors.New("selected actor lost its group")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	read, _, err := service.AdmitToolRead(ctx, token.Secret, apitoken.FleetRead, devices)
	if err != nil || read.SelectedGrant == nil || read.SelectedGrant.Action != "fleet:read" {
		t.Fatalf("tool read: %v", err)
	}
	var limited *apitoken.RateLimitedError
	if _, err := service.AdmitSelected(ctx, token.Secret, "fleet:read", devices); !errors.As(err, &limited) {
		t.Fatalf("third use: %v", err)
	}
	if c.count(`SELECT count(*) FROM api_tokens WHERE id=$1 AND last_used_at IS NOT NULL AND rate_window_requests=2`, token.Token.ID) != 1 || c.count(`SELECT count(*) FROM api_token_audit_events WHERE subject_token_id=$1 AND operation='use'`, token.Token.ID) != 2 {
		t.Fatal("rate and uses diverged")
	}
	events, err := service.ListAuditEvents(ctx, issuer.session)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{session.SelectedGrant.UseID.String(): {"scripts:run"}, read.SelectedGrant.UseID.String(): {"fleet:read"}}
	for _, event := range events {
		if event.SubjectTokenID != token.Token.ID {
			continue
		}
		actions := want[event.ID]
		if event.Operation == "mint" {
			actions = []string{"fleet:read", "scripts:read", "scripts:run"}
		}
		if event.ActorUserID == nil || *event.ActorUserID != issuer.session.UserID || !event.ExpiresAt.Equal(expiry) || event.Scope == nil || event.Scope.Kind != "groups" || !slices.Equal(event.Scope.DeviceGroupIDs, scope.DeviceGroupIDs) || !slices.Equal(event.Actions, actions) || len(event.Scopes) != 0 {
			t.Fatalf("wrong event: %+v", event)
		}
		delete(want, event.ID)
	}
	if len(want) != 0 || len(events) != 3 {
		t.Fatal("missing use or mint evidence")
	}
	encoded, err := json.Marshal(events)
	if err != nil || bytes.Contains(encoded, []byte(token.Secret)) {
		t.Fatal("audit projection was not secret-free")
	}
}

func TestSelectedRejectsMixedStorage(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	c := startOIDCCustody(t)
	service := newAdmissionService(t, c.pool, 1000).EnableReadScopes()
	owner := c.minter(authz.Owner, 0)
	token, err := service.Mint(ctx, owner.session, apitoken.MintInput{
		Name: "fleet reports", ExpiresAt: time.Now().UTC().Add(time.Hour), Scope: &apitoken.ActionScope{Kind: "fleet"},
		Actions: []string{"policy:read", "vulnerabilities:read"},
	})
	if err != nil {
		t.Fatal(err)
	}
	const policy = "GET /api/v1/devices/{deviceId}/effective-policy"
	if _, err := service.AdmitSelected(ctx, token.Secret, "policy:read", policy); err != nil {
		t.Fatal(err)
	}
	c.exec(`INSERT INTO api_token_scopes (token_id,scope) VALUES ($1,'agent:operations')`, token.Token.ID)
	if _, err := service.AdmitSelected(ctx, token.Secret, "policy:read", policy); !errors.Is(err, apitoken.ErrForbidden) {
		t.Fatalf("selected mixed storage: %v", err)
	}
	if _, err := service.AdmitAgent(ctx, token.Secret, policy); !errors.Is(err, apitoken.ErrForbidden) {
		t.Fatalf("agent mixed storage: %v", err)
	}
	if _, err := service.Rotate(ctx, owner.session, token.Token.ID); !errors.Is(err, apitoken.ErrNotRotatable) {
		t.Fatalf("rotating mixed storage: %v", err)
	}
}

func TestSelectedRotationAndIssuerLoss(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	c := startOIDCCustody(t)
	service := newAdmissionService(t, c.pool, 1000).EnableReadScopes()
	owner := c.minter(authz.Owner, 0)
	issuer := c.minter(authz.Admin, 0)
	parent := mintAdmission(ctx, t, service, issuer.session, apitoken.AgentOperations)
	pctx, agent, _ := admitAgentSession(ctx, t, service, parent.Secret, "POST /api/v1/access/api-tokens", authz.AccessMutate)
	group := seedPreauthTestGroup(t, c, issuer.session.UserID)
	input := apitoken.MintInput{Name: "child", Actions: []string{"fleet:read", "packages:install", "packages:read"}, Scope: &apitoken.ActionScope{Kind: "groups", DeviceGroupIDs: []string{group}}, ExpiresAt: parent.Token.ExpiresAt.Add(time.Hour)}
	if _, err := service.Mint(pctx, agent, input); !errors.Is(err, apitoken.ErrLifetimeExceeded) {
		t.Fatalf("outlives parent: %v", err)
	}
	input.ExpiresAt = parent.Token.ExpiresAt.Add(-time.Minute)
	child, err := service.Mint(pctx, agent, input)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Rotate(ctx, owner.session, child.Token.ID); !errors.Is(err, apitoken.ErrForbidden) {
		t.Fatalf("cross issuer: %v", err)
	}
	replacement, err := service.Rotate(ctx, issuer.session, child.Token.ID)
	if err != nil || !slices.Equal(replacement.Token.Actions, input.Actions) || replacement.Token.Scope == nil || !slices.Equal(replacement.Token.Scope.DeviceGroupIDs, input.Scope.DeviceGroupIDs) {
		t.Fatalf("rotation changed terms: %v", err)
	}
	if err := service.Revoke(ctx, issuer.session, child.Token.ID); err != nil {
		t.Fatal(err)
	}
	const install = "POST /api/v1/mdm/package-catalogue/items/{itemId}/install"
	if _, err := service.AdmitSelected(ctx, child.Secret, "packages:install", install); !errors.Is(err, apitoken.ErrUnauthorized) {
		t.Fatalf("revoked predecessor: %v", err)
	}
	if _, err := service.AdmitSelected(ctx, replacement.Secret, "packages:install", install); err != nil {
		t.Fatal(err)
	}
	c.exec(`SELECT fleet_config_delete_resource('group',$1)`, group)
	tokens, err := service.List(ctx, issuer.session)
	if err != nil {
		t.Fatal(err)
	}
	idx := slices.IndexFunc(tokens, func(token apitoken.Token) bool { return token.ID == replacement.Token.ID })
	if idx < 0 || !slices.Equal(tokens[idx].Actions, input.Actions) {
		t.Fatal("lost selected token")
	}
	wire, err := json.Marshal(tokens[idx])
	if err != nil || !bytes.Contains(wire, []byte(`"scope":{"kind":"groups","deviceGroupIds":[]}`)) || bytes.Contains(wire, []byte(replacement.Secret)) {
		t.Fatal("empty group scope or secret-free projection lost")
	}
	empty, err := service.Rotate(ctx, issuer.session, replacement.Token.ID)
	if err != nil || empty.Token.Scope == nil || empty.Token.Scope.Kind != "groups" || empty.Token.Scope.DeviceGroupIDs == nil || len(empty.Token.Scope.DeviceGroupIDs) != 0 {
		t.Fatalf("rotation widened empty scope: %v", err)
	}
	fleet := apitoken.MintInput{Name: "read", Actions: []string{"fleet:read"}, Scope: &apitoken.ActionScope{Kind: "fleet"}, ExpiresAt: input.ExpiresAt}
	selected, err := service.Mint(ctx, issuer.session, fleet)
	if err != nil {
		t.Fatal(err)
	}
	legacy := mintAdmission(ctx, t, service, issuer.session, apitoken.FleetRead)
	readers := seedCustomRoleWithCapabilities(t, c, owner.user, "Selected readers", authz.FleetRead)
	if err := c.assign(ctx, owner.session, issuer.user, access.RoleChoice{CustomRoleID: readers.String()}); err != nil {
		t.Fatal(err)
	}
	if _, actor, err := service.AdmitOperation(ctx, legacy.Secret, apitoken.FleetRead, "GET /api/v1/devices"); err != nil || actor.Scope != apitoken.FleetRead {
		t.Fatalf("legacy read lost: %v", err)
	}
	if err := c.assign(ctx, owner.session, issuer.user, access.RoleChoice{Role: authz.Owner}); err != nil {
		t.Fatal(err)
	}
	for _, minted := range []apitoken.Minted{selected, replacement.Minted, empty.Minted} {
		if _, err := service.AdmitSelected(ctx, minted.Secret, "fleet:read", "GET /api/v1/devices"); !errors.Is(err, apitoken.ErrUnauthorized) {
			t.Fatalf("revived selected token: %v", err)
		}
		if c.count(`SELECT count(*) FROM api_token_audit_events WHERE operation='revoke' AND subject_token_id=$1 AND scopes @> ARRAY['fleet:read']`, minted.Token.ID) != 1 {
			t.Fatal("missing issuer loss evidence")
		}
	}
}
