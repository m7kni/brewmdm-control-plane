package fleetbrewfilesuite

import (
	"context"
	"crypto/sha256"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cohort"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
)

// k1CohortDevices is the cohort device reader: one Mac per cohort and group
// key, each on a major below the group's.
type k1CohortDevices struct {
	devices map[string][]softwareupdate.LatestDevice
}

func (f k1CohortDevices) LatestDevices(context.Context, pgx.Tx) (map[string][]softwareupdate.LatestDevice, bool, error) {
	return f.devices, true, nil
}

// TestK1CohortAgentGrantDelegatesPreviewRoleAndUpdateLatestRoutes covers the
// cohort preview, profile-role annotation, update-latest group publication and
// major-withdrawal routes open to an agent credential. The issuing Owner's
// browser and the agent get the same status, the agent's effect names its
// exact use, and a revoked, demoted or disabled grant changes nothing.
func TestK1CohortAgentGrantDelegatesPreviewRoleAndUpdateLatestRoutes(t *testing.T) {
	t.Parallel()
	devices := k1CohortDevices{devices: map[string][]softwareupdate.LatestDevice{}}
	var cohorts *cohort.Service
	var latest *softwareupdate.LatestOwner
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		var err error
		if cohorts, err = cohort.NewService(kit.pool); err != nil {
			t.Fatal(err)
		}
		if latest, err = softwareupdate.NewLatestOwner(kit.pool, devices); err != nil {
			t.Fatal(err)
		}
		config.MDMCohorts = &httpapi.MDMCohortRoutesConfig{Sessions: kit.sessions, Service: cohorts, ExpectedOrigin: agentKitOrigin}
		config.MDMUpdateLatest = &httpapi.MDMUpdateLatestRoutesConfig{Sessions: kit.sessions, Service: latest, Publications: cohorts, ExpectedOrigin: agentKitOrigin}
	})
	ctx := kit.ctx
	admin := kit.h.MigrationPool()

	// Fixtures: a declaration to preview, issued profiles to annotate, one
	// exclude-mode cohort per role and one stored group record per device.
	declaration, revision := uuid.NewString(), uuid.NewString()
	for _, sql := range []struct {
		q    string
		args []any
	}{
		{"INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier)VALUES($1,'activation','com.apple.activation.simple',$2)", []any{declaration, "com.example.k1cohort." + declaration}},
		{"INSERT INTO mdm_declaration_revisions(id,declaration_id,payload)VALUES($1,$2,'{\"StandardConfigurations\":[]}')", []any{revision, declaration}},
		{"UPDATE mdm_declarations SET current_revision_id=$2 WHERE id=$1", []any{declaration, revision}},
	} {
		if _, err := admin.Exec(ctx, sql.q, sql.args...); err != nil {
			t.Fatal(err)
		}
	}
	issuance := func() string {
		t.Helper()
		id := uuid.New()
		digest := sha256.Sum256([]byte(id.String()))
		if _, err := admin.Exec(ctx, "INSERT INTO mdm_scep_challenges(digest,expires_at)VALUES($1,clock_timestamp()+interval '1 hour')", digest[:]); err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec(ctx, "INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask)VALUES($1,8191)", digest[:]); err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec(ctx, "INSERT INTO mdm_profile_issuance_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,challenge_sha256,profile_uuid,mdm_uuid,scep_uuid,profile_sha256,access_rights,issued_at,expires_at)VALUES($1,$2,$3,$2,$2,$4,$5,$6,$2,8191,$7::timestamptz,$7::timestamptz+interval '15 minutes')",
			id, digest[:], kit.owner.UserID, uuid.New(), uuid.New(), uuid.New(), time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		return id.String()
	}
	for _, role := range softwareupdate.LatestRoles {
		if _, err := admin.Exec(ctx, "INSERT INTO mdm_update_latest_intents(role,delay_days,deadline_local_time,major_upgrades,intent_revision,set_at)VALUES($1,1,'17:00:00','exclude',1,clock_timestamp())", role); err != nil {
			t.Fatal(err)
		}
	}
	record := func(role, key string) string {
		t.Helper()
		device := uuid.NewString()
		devices.devices[role] = append(devices.devices[role], softwareupdate.LatestDevice{ID: device, Hardware: "J700AP", OSVersion: "27.0"})
		if _, err := admin.Exec(ctx, "INSERT INTO mdm_update_latest_group_resolutions(role,group_key,hardware,device_ids,resolved_os_version,resolved_builds,resolved_posting_date,resolved_anchor_date,resolved_delay_days,resolved_release_age_days,resolved_local_deadline,resolved_at)VALUES($1,$2,ARRAY['J700AP'],ARRAY[$3],$2,ARRAY['27A100'],'2026-10-01','2026-10-01',1,1,'2030-01-02T17:00:00',clock_timestamp())", role, key, device); err != nil {
			t.Fatal(err)
		}
		return device
	}
	laptopDevice, serverDevice := record("laptop", "28.0.1"), record("server", "28.0.1")
	previewBody := func(workload string) string {
		return `{"workloads":[{"id":"` + workload + `","kind":"declaration","revision":"","roles":["server"],"includeGroups":[],"excludeGroups":[],"exceptions":{},"sourceId":"` + declaration + `"}]}`
	}
	withdrawBody := func(device string, revision int) string {
		return `{"deviceIds":["` + device + `"],"expectedResolutionRevision":` + strconv.Itoa(revision) + `}`
	}
	const (
		previewRoute    = "POST /api/v1/mdm/cohorts/previews"
		publishRoute    = "POST /api/v1/mdm/cohorts/previews/{previewId}/publish"
		roleRoute       = "PUT /api/v1/mdm/cohorts/profile-roles/{issuanceId}"
		publicationPath = "POST /api/v1/mdm/update-latest/{role}/groups/{groupKey}/publications"
		withdrawalPath  = "POST /api/v1/mdm/update-latest/{role}/groups/{groupKey}/major-withdrawals"
	)
	agentUse := func(table, id string) uuid.UUID {
		t.Helper()
		var use uuid.UUID
		// #nosec G202 -- table is fixed by this test.
		if err := kit.pool.QueryRow(ctx, "SELECT agent_use_id FROM "+table+" WHERE "+map[string]string{"mdm_cohort_previews": "id", "mdm_cohort_profile_roles": "issuance_id"}[table]+"=$1", id).Scan(&use); err != nil {
			t.Fatalf("%s %s: %v", table, id, err)
		}
		return use
	}

	// Cohort preview: the agent's receipt names its use, not a session.
	browserPreview := kit.console("POST", "/api/v1/mdm/cohorts/previews", previewBody(uuid.NewString()), "browser-preview-key-0001")
	if browserPreview.Code != 200 {
		t.Fatalf("browser preview: %d %s", browserPreview.Code, browserPreview.Body)
	}
	agentPreview := kit.bearer(kit.grant.Secret, "POST", "/api/v1/mdm/cohorts/previews", previewBody(uuid.NewString()), "agent-preview-key-00001")
	if agentPreview.Code != 200 {
		t.Fatalf("agent preview: %d %s", agentPreview.Code, agentPreview.Body)
	}
	var preview cohort.Preview
	kit.decode(agentPreview, &preview)
	kit.attributed(previewRoute, preview.ID)
	if use := agentUse("mdm_cohort_previews", preview.ID); use != kit.lastUse(previewRoute) {
		t.Fatalf("preview agent_use_id = %s, want %s", use, kit.lastUse(previewRoute))
	}
	var sessions int
	if err := kit.pool.QueryRow(ctx, "SELECT count(*) FROM mdm_cohort_previews WHERE id=$1 AND session_id IS NULL AND actor_user_id=$2", preview.ID, kit.owner.UserID).Scan(&sessions); err != nil || sessions != 1 {
		t.Fatalf("agent preview row has a session or another actor (%d, %v)", sessions, err)
	}

	// Publish the agent's own current preview. The immutable publication and
	// the effect link identify this use, never an invented session or proof.
	publishPath := "/api/v1/mdm/cohorts/previews/" + preview.ID + "/publish"
	publish := kit.bearer(kit.grant.Secret, "POST", publishPath, `{"overrideReason":""}`, "agent-publish-key-0001")
	if publish.Code != 200 {
		t.Fatalf("agent publish: %d %s", publish.Code, publish.Body)
	}
	var publication cohort.Publication
	kit.decode(publish, &publication)
	kit.attributed(publishRoute, publication.ID)
	var proven bool
	if err := kit.pool.QueryRow(ctx, `SELECT agent_use_id=$2 AND actor_user_id=$3 AND num_nonnulls(session_id,credential_id,oidc_identity_id)=0 FROM mdm_cohort_publications WHERE id=$1 AND preview_id=$4`, publication.ID, kit.lastUse(publishRoute), kit.owner.UserID, preview.ID).Scan(&proven); err != nil || !proven {
		t.Fatalf("publication writer provenance: %t (%v)", proven, err)
	}
	replay := kit.bearer(kit.grant.Secret, "POST", publishPath, `{"overrideReason":""}`, "agent-publish-key-0001")
	var replayed cohort.Publication
	if replay.Code != 200 {
		t.Fatalf("agent publish replay: %d %s", replay.Code, replay.Body)
	}
	kit.decode(replay, &replayed)
	if replayed.ID != publication.ID {
		t.Fatalf("agent publish replay id = %s, want %s", replayed.ID, publication.ID)
	}

	// Profile role annotation, and its replay.
	browserIssuance, agentIssuance := issuance(), issuance()
	kit.same("annotate profile role", "PUT", "/api/v1/mdm/cohorts/profile-roles/"+browserIssuance, "/api/v1/mdm/cohorts/profile-roles/"+agentIssuance, `{"role":"server"}`, `{"role":"server"}`, "role-annotate-key-0001", 200)
	kit.attributed(roleRoute, agentIssuance)
	if use := agentUse("mdm_cohort_profile_roles", agentIssuance); use != kit.lastUse(roleRoute) {
		t.Fatalf("role agent_use_id = %s, want %s", use, kit.lastUse(roleRoute))
	}
	if w := kit.bearer(kit.grant.Secret, "PUT", "/api/v1/mdm/cohorts/profile-roles/"+agentIssuance, `{"role":"laptop"}`, "role-conflict-key-0001"); w.Code != 409 {
		t.Fatalf("a different role for an annotated issuance: %d %s, want 409", w.Code, w.Body)
	}

	// Group publication: prepares the declaration, link and preview.
	published := kit.same("prepare group publication", "POST", "/api/v1/mdm/update-latest/laptop/groups/28.0.1/publications", "/api/v1/mdm/update-latest/server/groups/28.0.1/publications", "{}", "{}", "", 200)
	var prepared cohort.LatestPublication
	kit.decode(published, &prepared)
	kit.attributed(publicationPath, prepared.Preview.ID)
	if use := agentUse("mdm_cohort_previews", prepared.Preview.ID); use != kit.lastUse(publicationPath) {
		t.Fatalf("publication preview agent_use_id = %s, want %s", use, kit.lastUse(publicationPath))
	}

	// Major withdrawal: the audit event names the Owner and links the use.
	withdrawn := kit.same("withdraw major", "POST", "/api/v1/mdm/update-latest/laptop/groups/28.0.1/major-withdrawals", "/api/v1/mdm/update-latest/server/groups/28.0.1/major-withdrawals", withdrawBody(laptopDevice, 0), withdrawBody(serverDevice, 0), "", 200)
	_ = withdrawn
	kit.domainEvent(withdrawalPath, "mdm.update-latest.major-withdrawn", "")
	var event uuid.UUID
	if err := kit.pool.QueryRow(ctx, "SELECT event_id FROM api_agent_domain_events WHERE use_event_id=$1", kit.lastUse(withdrawalPath)).Scan(&event); err != nil {
		t.Fatal(err)
	}
	kit.attributed(withdrawalPath, event.String())
	var kept int
	if err := kit.pool.QueryRow(ctx, "SELECT cardinality(device_ids) FROM mdm_update_latest_group_resolutions WHERE role='server' AND group_key='28.0.1'").Scan(&kept); err != nil || kept != 0 {
		t.Fatalf("withdrawn device is still in the server record (%d, %v)", kept, err)
	}

	// The service rechecks the grant in its own transaction: each admitted use
	// succeeds once, then the same use is refused after revocation.
	lateIssuance := issuance()
	laterIssuance := issuance()
	liveDevice := record("server", "29.0.1")
	record("laptop", "29.0.1")
	type recheck struct {
		name string
		call func(late bool) error
	}
	var rechecks []recheck
	add := func(name, route string, call func(context.Context, auth.Session, bool) error) {
		useCtx, useSession := kit.admit(route, authz.OperationsCreate)
		rechecks = append(rechecks, recheck{name: name, call: func(late bool) error { return call(useCtx, useSession, late) }})
	}
	add("preview", previewRoute, func(c context.Context, s auth.Session, _ bool) error {
		_, err := cohorts.Preview(c, s, cohort.Request{Workloads: []cohort.Proposal{{Workload: cohort.Workload{ID: uuid.NewString(), Kind: cohort.DeclarationWorkload, Roles: []string{"server"}}, SourceID: declaration}}})
		if err != nil && !errors.Is(err, cohort.ErrForbidden) {
			t.Fatalf("preview: %v", err)
		}
		return mapK1Forbidden(err)
	})
	add("annotate role", roleRoute, func(c context.Context, s auth.Session, late bool) error {
		return mapK1Forbidden(cohorts.AnnotateRole(c, s, map[bool]string{false: lateIssuance, true: laterIssuance}[late], "laptop"))
	})
	add("prepare publication", publicationPath, func(c context.Context, s auth.Session, _ bool) error {
		_, err := cohorts.PrepareLatestPublication(c, s, "server", "29.0.1")
		return mapK1Forbidden(err)
	})
	withdrawal := softwareupdate.LatestMajorWithdrawalRequest{Role: "server", GroupKey: "29.0.1", DeviceIDs: []string{liveDevice}, ExpectedResolutionRevision: 1}
	add("withdraw major", withdrawalPath, func(c context.Context, s auth.Session, _ bool) error {
		result, err := latest.WithdrawMajor(c, s, withdrawal)
		if err == nil && (!result.Vacated || result.ResolutionRevision != withdrawal.ExpectedResolutionRevision+1 || len(result.DeviceIDs) != 1 || result.DeviceIDs[0] != liveDevice) {
			t.Errorf("withdrawal by permitted issuer returned the wrong result: %+v", result)
		}
		return mapK1Forbidden(err)
	})
	tables := []string{"mdm_cohort_previews", "mdm_cohort_profile_roles", "mdm_update_latest_group_links", "mdm_update_latest_group_resolutions", "mdm_update_latest_intents", "mdm_declarations", "audit_events", "api_agent_resource_effects", "api_agent_domain_events"}

	// The router previously admitted this use. The service must still refuse
	// it after the issuer changes role. The live Owner control below withdraws
	// from the same group at the same revision.
	issuer := seedAPITokenBrowserSession(ctx, t, kit.h, authz.Owner)
	grant := kit.mint(issuer)
	admitted, err := kit.tokens.AdmitAgent(ctx, grant.Secret, withdrawalPath)
	if err != nil {
		t.Fatalf("admit withdrawal while issuer is Owner: %v", err)
	}
	actor := auth.Session{UserID: issuer.UserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(grant.Token.ID), UseID: admitted.UseID, Capability: authz.OperationsCreate}}
	if tag, err := admin.Exec(ctx, `UPDATE access_assignments a SET role='operator' FROM users u WHERE a.user_id=u.id AND u.id=$1 AND a.role='owner' AND u.state='active'`, issuer.UserID); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("demote withdrawal issuer: %v (%d rows)", err, tag.RowsAffected())
	}
	beforeDemoted := kit.snapshot(tables...)
	useCtx := audit.WithAgentUse(auth.WithAdmittedAgent(ctx, actor), admitted.UseID)
	if _, err := latest.WithdrawMajor(useCtx, actor, withdrawal); !errors.Is(err, softwareupdate.ErrLatestForbidden) {
		t.Errorf("withdraw with an admitted use after issuer demotion: %v, want forbidden", err)
	}
	kit.unchanged(beforeDemoted)

	for _, check := range rechecks {
		if err := check.call(false); err != nil {
			t.Fatalf("%s before revocation: %v", check.name, err)
		}
	}
	kit.revoke()
	revoked := kit.snapshot(tables...)
	for _, check := range rechecks {
		if err := check.call(true); !errors.Is(err, errK1Forbidden) {
			t.Errorf("%s after revocation with the same admitted use: %v, want forbidden", check.name, err)
		}
	}
	kit.unchanged(revoked)
	routes := []struct{ method, path, body, key string }{
		{"POST", "/api/v1/mdm/cohorts/previews", previewBody(uuid.NewString()), "late-preview-key-000001"},
		{"PUT", "/api/v1/mdm/cohorts/profile-roles/" + laterIssuance, `{"role":"laptop"}`, "late-role-key-00000001"},
		{"POST", "/api/v1/mdm/update-latest/laptop/groups/29.0.1/publications", "{}", ""},
		{"POST", "/api/v1/mdm/update-latest/laptop/groups/29.0.1/major-withdrawals", withdrawBody(devices.devices["laptop"][1].ID, 1), ""},
	}
	for _, route := range routes {
		if w := kit.bearer(kit.grant.Secret, route.method, route.path, route.body, route.key); w.Code != 401 {
			t.Errorf("revoked grant %s %s: %d, want 401", route.method, route.path, w.Code)
		}
	}
	kit.unchanged(revoked)

	// An issuer that was disabled or demoted ends the grant.
	for i, lost := range kit.lostOwnerGrants() {
		before := kit.snapshot(tables...)
		for _, route := range routes {
			w := kit.bearer(lost.Secret, route.method, route.path, route.body, route.key)
			if w.Code != 403 {
				t.Errorf("lost grant %d: %s %s got %d %s, want 403", i, route.method, route.path, w.Code, w.Body)
			}
		}
		kit.unchanged(before)
	}
}

var errK1Forbidden = errors.New("k1cohort: forbidden")

// mapK1Forbidden folds each service's own refusal into one marker.
func mapK1Forbidden(err error) error {
	if errors.Is(err, cohort.ErrForbidden) || errors.Is(err, softwareupdate.ErrLatestForbidden) {
		return errK1Forbidden
	}
	return err
}
