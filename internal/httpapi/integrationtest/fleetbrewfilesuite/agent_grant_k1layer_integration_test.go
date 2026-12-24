package fleetbrewfilesuite

import (
	"crypto/rand"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
)

const (
	k1LayerPriorityRoute   = "PUT /api/v1/mdm/device-groups/{groupId}/layer-priority"
	k1LayerComposerRoute   = "PUT /api/v1/mdm/layering/composer"
	k1LayerResolutionRoute = "POST /api/v1/mdm/device-correlations/{deviceChannelId}/resolutions"
	k1LayerAdoptionRoute   = "POST /api/v1/brewfiles/{brewfileId}/publication-adoption"
)

// k1LayerChannel seeds an MDM device channel for a correlation resolution.
func k1LayerChannel(kit *agentKit) string {
	kit.t.Helper()
	channel := "k1-channel-" + uuid.NewString()
	if _, err := kit.h.MigrationPool().Exec(kit.ctx, `INSERT INTO mdm_devices(device_channel_id) VALUES($1)`, channel); err != nil {
		kit.t.Fatal(err)
	}
	return channel
}

// k1LayerUseRow requires the one row of table written by the newest use of
// route to name that use and no browser session, and returns its id column.
func k1LayerUseRow(kit *agentKit, route, table, sessionColumn, idColumn string) string {
	kit.t.Helper()
	var id string
	var withSession bool
	// #nosec G202 -- table and column names are fixed by the calling test.
	query := `SELECT ` + idColumn + `::text, ` + sessionColumn + ` IS NOT NULL FROM ` + table + ` WHERE agent_use_id=$1`
	if err := kit.pool.QueryRow(kit.ctx, query, kit.lastUse(route)).Scan(&id, &withSession); err != nil || withSession {
		kit.t.Fatalf("%s: %s row of its use = %q, session recorded %v (%v)", route, table, id, withSession, err)
	}
	return id
}

// TestK1LayerAgentGrantSetsPriorityComposerAndCorrelation covers the layer
// priority, composer pause and device correlation resolution writes #1603
// delegates: the agent gets the browser Owner's result, each effect names its
// exact use instead of a session, and a revoked grant or one whose issuer lost
// the Owner role changes nothing.
func TestK1LayerAgentGrantSetsPriorityComposerAndCorrelation(t *testing.T) {
	t.Parallel()
	var authoring *layercompose.Authoring
	var control *layercompose.Composer
	var correlation *deviceread.Service
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		kit.withGroups(config)
		authoring = layercompose.NewAuthoring(kit.pool, nil, nil)
		control = layercompose.NewControlWriter(kit.pool)
		var err error
		correlation, err = deviceread.NewService(kit.pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
		if err != nil {
			t.Fatal(err)
		}
		config.MDMLayer = &httpapi.MDMLayerRoutesConfig{Sessions: kit.sessions, Authoring: authoring, Correlation: correlation, Control: control, ExpectedOrigin: agentKitOrigin, UploadBytes: 1 << 16, PageItems: 100}
	})
	key := func() string { return "k1-layer-" + uuid.NewString() }

	// Group layer priority.
	browserGroup, agentGroup := kit.group("k1 browser priority"), kit.group("k1 agent priority")
	kit.same("set layer priority", "PUT", "/api/v1/mdm/device-groups/"+browserGroup+"/layer-priority", "/api/v1/mdm/device-groups/"+agentGroup+"/layer-priority", `{"priority":7}`, `{"priority":8}`, key(), 200)
	if group := k1LayerUseRow(kit, k1LayerPriorityRoute, "mdm_layer_group_priority_revisions", "actor_session_id", "group_id"); group != agentGroup {
		t.Fatalf("priority revision of the agent's use names group %s, want %s", group, agentGroup)
	}
	kit.attributed(k1LayerPriorityRoute, agentGroup)

	// Composer pause: the browser pauses, the agent resumes.
	kit.same("set composer control", "PUT", "/api/v1/mdm/layering/composer", "/api/v1/mdm/layering/composer", `{"paused":true,"reason":"k1 maintenance"}`, `{"paused":false}`, key(), 200)
	var paused bool
	if err := kit.pool.QueryRow(kit.ctx, `SELECT composer_paused FROM mdm_layer_control WHERE singleton`).Scan(&paused); err != nil || paused {
		t.Fatalf("composer after the agent's resume: paused=%v (%v)", paused, err)
	}
	k1LayerUseRow(kit, k1LayerComposerRoute, "mdm_layer_control_receipts", "actor_session_id", "encode(idempotency_digest,'hex')")
	kit.domainEvent(k1LayerComposerRoute, "", "")

	// Device correlation resolution (an explicit unbind).
	browserChannel, agentChannel := k1LayerChannel(kit), k1LayerChannel(kit)
	kit.same("resolve correlation", "POST", "/api/v1/mdm/device-correlations/"+browserChannel+"/resolutions", "/api/v1/mdm/device-correlations/"+agentChannel+"/resolutions", `{"agentDeviceId":null}`, `{"agentDeviceId":null}`, key(), 200)
	resolution := k1LayerUseRow(kit, k1LayerResolutionRoute, "mdm_correlation_resolutions", "actor_session_id", "id")
	kit.attributed(k1LayerResolutionRoute, resolution)
	kit.domainEvent(k1LayerResolutionRoute, "", resolution)

	// Each service rechecks the grant in its own transaction: the same
	// admitted use succeeds before revocation and is refused after it.
	priorityCtx, prioritySession := kit.admit(k1LayerPriorityRoute, authz.OperationsCreate)
	controlCtx, controlSession := kit.admit(k1LayerComposerRoute, authz.OperationsCreate)
	resolutionCtx, resolutionSession := kit.admit(k1LayerResolutionRoute, authz.DeviceGroupsManage)
	if _, err := authoring.SetGroupPriority(priorityCtx, prioritySession, uuid.MustParse(agentGroup), 9, key()); err != nil {
		t.Fatalf("priority before revocation: %v", err)
	}
	late, lateChannel := kit.group("k1 late priority"), k1LayerChannel(kit)
	kit.revoke()
	tables := []string{"mdm_layer_group_priorities", "mdm_layer_group_priority_revisions", "mdm_layer_control", "mdm_layer_control_receipts", "mdm_correlation_resolutions", "mdm_agent_device_correlations", "mdm_layer_triggers", "audit_events", "api_agent_resource_effects", "api_agent_domain_events"}
	before := kit.snapshot(tables...)
	if _, err := authoring.SetGroupPriority(priorityCtx, prioritySession, uuid.MustParse(late), 3, key()); !errors.Is(err, layercompose.ErrForbidden) {
		t.Errorf("priority with a revoked grant's admitted use: %v", err)
	}
	if _, err := control.SetPaused(controlCtx, controlSession, true, "k1 revoked", key()); !errors.Is(err, layercompose.ErrForbidden) {
		t.Errorf("composer control with a revoked grant's admitted use: %v", err)
	}
	if _, err := correlation.ResolveCorrelation(resolutionCtx, resolutionSession, lateChannel, nil, key()); !errors.Is(err, deviceread.ErrForbidden) {
		t.Errorf("correlation resolution with a revoked grant's admitted use: %v", err)
	}
	kit.unchanged(before)
	refusals := []struct{ method, path, body string }{
		{"PUT", "/api/v1/mdm/device-groups/" + late + "/layer-priority", `{"priority":4}`},
		{"PUT", "/api/v1/mdm/layering/composer", `{"paused":true,"reason":"k1 refused"}`},
		{"POST", "/api/v1/mdm/device-correlations/" + lateChannel + "/resolutions", `{"agentDeviceId":null}`},
	}
	for _, call := range refusals {
		if w := kit.bearer(kit.grant.Secret, call.method, call.path, call.body, key()); w.Code != 401 {
			t.Errorf("%s %s with a revoked grant: %d %s, want 401", call.method, call.path, w.Code, w.Body)
		}
	}
	kit.unchanged(before)
	for _, lost := range kit.lostOwnerGrants() {
		for _, call := range refusals {
			if w := kit.bearer(lost.Secret, call.method, call.path, call.body, key()); w.Code != 403 {
				t.Errorf("%s %s by a grant whose issuer lost the Owner role: %d %s, want 403", call.method, call.path, w.Code, w.Body)
			}
		}
	}
	kit.unchanged(before)
}

// k1LayerBrewKit is the agent kit over the fleet fixture, whose policy
// service can activate the Brewfiles a legacy publication needs.
func k1LayerBrewKit(t *testing.T) (*agentKit, *fleetApplyFixture, *brewfile.Service) {
	t.Helper()
	f := newFleetApplyFixture(t)
	pool := f.h.ApplicationPool()
	kit := &agentKit{t: t, ctx: f.ctx, h: f.h, pool: pool, owner: f.owner, sessions: auth.NewStore(pool)}
	tokens, err := apitoken.NewServiceWithRateLimit(pool, apitoken.RateLimit{Requests: 1000, Window: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	kit.tokens = tokens
	brews := brewfile.NewService(pool, f.policy, audit.NewPostgresAppender())
	router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "agent-test", Ready: fleetHTTPReady{}, BrowserOrigin: agentKitOrigin, BrowserSessions: kit.sessions,
		APITokens: &httpapi.APITokenRoutesConfig{Sessions: kit.sessions, Service: tokens, ExpectedOrigin: agentKitOrigin},
		Brewfiles: &httpapi.BrewfileRoutesConfig{Sessions: kit.sessions, Service: brews, ExpectedOrigin: agentKitOrigin},
	})
	if err != nil {
		t.Fatal(err)
	}
	kit.router = router
	credentials, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tokenDigest := profileRemovalHTTPDigest("brewmdm.session-token/v1", credentials.SessionToken)
	csrfDigest := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", credentials.CSRFToken)
	if _, err := pool.Exec(kit.ctx, "UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1", kit.owner.ID, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatal(err)
	}
	kit.session, kit.csrf = credentials.SessionToken, credentials.CSRFToken
	kit.grant = kit.mint(kit.owner)
	return kit, f, brews
}

// TestK1LayerAgentGrantAdoptsLegacyPublication covers legacy publication
// adoption: the agent adopts the current fleet publication as the browser
// Owner does, the adoption names the agent's use instead of a session, and a
// revoked grant or one whose issuer lost the Owner role adopts nothing.
func TestK1LayerAgentGrantAdoptsLegacyPublication(t *testing.T) {
	t.Parallel()
	kit, f, brews := k1LayerBrewKit(t)
	// legacy creates and activates a Brewfile, then removes its contribution
	// receipt, leaving the current fleet head as its only witness. It returns
	// the Brewfile and the adoption body its reviewed source binds.
	legacy := func(name string) (string, brewfile.AdoptLegacyPublicationInput, string) {
		t.Helper()
		created, err := brews.Create(kit.ctx, kit.owner, brewfile.CreateInput{Name: name, Source: "brew \"jq\"\n", Authoritative: true})
		if err != nil {
			t.Fatal(err)
		}
		var head int64
		if err := kit.pool.QueryRow(kit.ctx, `SELECT current_baseline_revision FROM policy_state WHERE singleton`).Scan(&head); err != nil {
			t.Fatal(err)
		}
		if w := kit.console("POST", "/api/v1/brewfiles/"+created.ID+"/activate", fmt.Sprintf(`{"expectedRevision":%d}`, head), uuid.NewString()); w.Code != 200 {
			t.Fatalf("activate %s: %d %s", name, w.Code, w.Body)
		}
		if _, err := f.h.MigrationPool().Exec(kit.ctx, `DELETE FROM brewfile_policy_contributions WHERE brewfile_id=$1`, created.ID); err != nil {
			t.Fatal(err)
		}
		review := kit.console("GET", "/api/v1/brewfiles/"+created.ID+"/publication-adoption", "", "")
		var snapshot brewfile.LegacyPublicationReview
		if review.Code != 200 {
			t.Fatalf("review %s: %d %s", name, review.Code, review.Body)
		}
		kit.decode(review, &snapshot)
		input := brewfile.AdoptLegacyPublicationInput{ID: created.ID, ExpectedConfigurationRevision: snapshot.ConfigurationRevision, ObservedLegacyPolicyRevision: snapshot.ObservedLegacyPolicyRevision, SourceDigest: snapshot.SourceDigest, Reviewed: true}
		body := fmt.Sprintf(`{"expectedConfigurationRevision":%d,"sourceDigest":%q,"observedLegacyPolicyRevision":%d,"reviewed":true}`, input.ExpectedConfigurationRevision, input.SourceDigest, input.ObservedLegacyPolicyRevision)
		return created.ID, input, body
	}
	adopt := func(secret, id, body string) int {
		path := "/api/v1/brewfiles/" + id + "/publication-adoption"
		if secret == "" {
			return kit.console("POST", path, body, "").Code
		}
		return kit.bearer(secret, "POST", path, body, "").Code
	}

	// Each adoption needs the current fleet head, so the twins run in turn.
	browserID, _, browserBody := legacy("K1 browser legacy")
	if code := adopt("", browserID, browserBody); code != 201 {
		t.Fatalf("browser Owner adoption: %d", code)
	}
	agentID, _, agentBody := legacy("K1 agent legacy")
	if code := adopt(kit.grant.Secret, agentID, agentBody); code != 201 {
		t.Fatalf("agent adoption: %d, browser Owner got 201", code)
	}
	if adopted := k1LayerUseRow(kit, k1LayerAdoptionRoute, "brewfile_legacy_publication_adoptions", "reviewed_session_id", "brewfile_id"); adopted != agentID {
		t.Fatalf("adoption of the agent's use names %s, want %s", adopted, agentID)
	}
	kit.attributed(k1LayerAdoptionRoute, agentID)

	// The service rechecks the grant in its own transaction.
	lateID, lateInput, lateBody := legacy("K1 late legacy")
	ctx, session := kit.admit(k1LayerAdoptionRoute, authz.BrewfilesManage)
	kit.revoke()
	tables := []string{"brewfile_legacy_publication_adoptions", "brewfiles", "policy_state", "api_agent_resource_effects", "api_agent_domain_events"}
	before := kit.snapshot(tables...)
	if _, err := brews.AdoptLegacyPublication(ctx, session, lateInput); !errors.Is(err, brewfile.ErrForbidden) {
		t.Errorf("adoption with a revoked grant's admitted use: %v", err)
	}
	if code := adopt(kit.grant.Secret, lateID, lateBody); code != 401 {
		t.Errorf("adoption with a revoked grant: %d, want 401", code)
	}
	for _, lost := range kit.lostOwnerGrants() {
		if code := adopt(lost.Secret, lateID, lateBody); code != 403 {
			t.Errorf("adoption by a grant whose issuer lost the Owner role: %d, want 403", code)
		}
	}
	kit.unchanged(before)
}
