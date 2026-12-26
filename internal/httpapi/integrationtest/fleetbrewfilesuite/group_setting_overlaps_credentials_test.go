package fleetbrewfilesuite

import (
	"errors"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layerread"
)

// The group overlap read discloses group membership, so no bearer credential
// reads it on fleet.read alone: an agent credential needs its issuer's
// device-groups.read too, and a read-scoped token is never enough. A refused
// credential gets one answer whether or not what it names exists.
func TestGroupSettingOverlapsRefuseBearerCredentialsWithoutGroupAuthority(t *testing.T) {
	t.Parallel()
	var service *layerread.Service
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		kit.tokens.EnableReadScopes()
		kit.withGroups(config)
		var err error
		if service, err = layerread.NewService(kit.pool, 100); err != nil {
			t.Fatal(err)
		}
		config.MDMConfiguration = &httpapi.MDMConfigurationRoutesConfig{Sessions: kit.sessions, Service: service, ExpectedOrigin: agentKitOrigin, ResponseBytes: 1 << 20}
	})
	group := kit.group("Overlap credentials")
	source := uuid.NewString()
	if _, err := kit.h.MigrationPool().Exec(kit.ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source) VALUES($1,'com.example.credentials',$2,'x',sha256('x'),ARRAY['com.apple.wifi.managed'],'raw_upload')`, source, uuid.New()); err != nil {
		t.Fatal(err)
	}
	const route = "/api/v1/mdm/group-setting-overlaps"
	named := func(group string) string { return route + "?kind=profile&sourceId=" + source + "&groupId=" + group }
	paths := []string{named(group), named(uuid.NewString()), route + "?layerAssignmentId=" + uuid.NewString()}
	if w := kit.bearer(kit.grant.Secret, http.MethodGet, paths[0], "", ""); w.Code != http.StatusOK {
		t.Fatalf("Owner-issued agent credential: %d %s", w.Code, w.Body)
	}

	requestID := regexp.MustCompile(`"requestId":"[^"]*"`)
	refused := func(name, secret string) {
		t.Helper()
		answer := ""
		for _, path := range paths {
			w := kit.bearer(secret, http.MethodGet, path, "", "")
			body := requestID.ReplaceAllString(w.Body.String(), "")
			if answer == "" {
				answer = body
			}
			if w.Code != http.StatusForbidden || body != answer || strings.Contains(body, group) {
				t.Errorf("%s: %s = %d %s", name, path, w.Code, w.Body)
			}
		}
	}
	read, err := kit.tokens.Mint(kit.ctx, kit.owner, apitoken.MintInput{Name: "overlap read", Scopes: []apitoken.Scope{apitoken.FleetRead}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	refused("read-scoped token", read.Secret)
	for _, lost := range kit.lostOwnerGrants() {
		for _, path := range paths {
			if w := kit.bearer(lost.Secret, http.MethodGet, path, "", ""); w.Code != http.StatusForbidden && w.Code != http.StatusUnauthorized {
				t.Errorf("grant of a lost Owner: %s = %d %s", path, w.Code, w.Body)
			}
		}
	}

	// The service holds the same line for a credential any route admits.
	query := layerread.GroupOverlapQuery{Kind: "profile", SourceID: source, Include: []string{group}}
	ctx, agent := kit.admit("GET "+route, authz.FleetRead)
	if _, err := service.GroupOverlaps(ctx, agent, query); err != nil {
		t.Fatalf("admitted agent: %v", err)
	}
	for _, capability := range []authz.Capability{authz.DeviceGroupsRead, authz.OperationsRead} {
		ctx, other := kit.admit("GET "+route, capability)
		if _, err := service.GroupOverlaps(ctx, other, query); !errors.Is(err, layerread.ErrForbidden) {
			t.Errorf("agent admitted for %s: %v", capability, err)
		}
	}
	actor, err := kit.tokens.AdmitRead(kit.ctx, read.Secret, apitoken.FleetRead, "GET "+route)
	if err != nil {
		t.Fatal(err)
	}
	scoped := auth.Session{UserID: kit.owner.UserID, ReadGrant: &auth.ReadGrant{TokenID: uuid.MustParse(read.Token.ID), UseID: actor.UseID, Scope: string(apitoken.FleetRead), Capability: authz.FleetRead}}
	if _, err := service.GroupOverlaps(kit.ctx, scoped, query); !errors.Is(err, layerread.ErrForbidden) {
		t.Errorf("read-scoped token at the service: %v", err)
	}
	// Issue #89 (07-credential-lifecycle.md): losing both Owner and Admin
	// roles ends the agent grant.
	if _, err := kit.h.MigrationPool().Exec(kit.ctx, `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, kit.owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.GroupOverlaps(ctx, agent, query); !errors.Is(err, layerread.ErrForbidden) {
		t.Errorf("agent whose issuer is no longer an Owner or Admin: %v", err)
	}
}
