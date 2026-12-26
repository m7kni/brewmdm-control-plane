package fleetbrewfilesuite

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/advisory"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cohort"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
	"github.com/m7kni/brewmdm-control-plane/internal/versionceiling"
)

func mountProjectionReads(kit *agentKit, config *httpapi.RouterConfig) {
	kit.withGroups(config)
	config.PolicyTerms = &httpapi.PolicyTermRoutesConfig{Sessions: kit.sessions, AgentAuthority: opsAgentAuthority{}, Evidence: opsEvidence{}, Activation: opsActivation{}, Conformance: opsConformance{}, Remediation: brewTermsRemediator{}, Ceilings: versionceiling.NewService(kit.pool, 10), CeilingAuthoring: opsVersionCeilings{}, ExpectedOrigin: agentKitOrigin, ResponseBytes: 1 << 20}
	config.Advisories = &httpapi.AdvisoryRoutesConfig{Sessions: kit.sessions, Reads: advisory.NewReadService(kit.pool, 10), ExpectedOrigin: agentKitOrigin, ResponseBytes: 1 << 20}
	devices, err := deviceread.NewService(kit.pool, deviceread.ProfileIdentity{Identifier: "test.enrolment", UUID: uuid.NewString()}, 100)
	if err != nil {
		kit.t.Fatal(err)
	}
	config.MDMDevices = &httpapi.MDMDeviceRoutesConfig{Sessions: kit.sessions, Service: devices, ExpectedOrigin: agentKitOrigin, ResponseBytes: 1 << 20}
	cohorts, err := cohort.NewService(kit.pool)
	if err != nil {
		kit.t.Fatal(err)
	}
	config.MDMCohorts = &httpapi.MDMCohortRoutesConfig{Sessions: kit.sessions, Service: cohorts, ExpectedOrigin: agentKitOrigin}
	limits, err := adminapi.PostureLimitsV1()
	if err != nil {
		kit.t.Fatal(err)
	}
	checks, err := posture.NewService(kit.pool, limits)
	if err != nil {
		kit.t.Fatal(err)
	}
	config.Posture = &httpapi.PostureRoutesConfig{Sessions: kit.sessions, Service: checks, ExpectedOrigin: agentKitOrigin, Limits: limits}
}

func TestAgentOptionalReadProjections(t *testing.T) {
	t.Parallel()
	kit := newAgentKit(t, mountProjectionReads)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := kit.h.MigrationPool().Exec(kit.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	seedAgentCataloguePolicy(kit.ctx, t, kit.h, kit.owner.UserID)
	endpoint := kit.device()
	memberGroup := func(name string) string {
		t.Helper()
		body := `{"name":"` + name + `","endpointIds":["` + endpoint + `"]}`
		w := expectCheckedHTTP(t, kit.console(http.MethodPost, "/api/v1/device-groups", body, uuid.NewString()), http.StatusCreated, endpoint)
		var group groups.CurrentDetail
		kit.decode(w, &group)
		return group.Result.Group.ID
	}
	group := memberGroup("Ceiling members")
	exec(`INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest) VALUES($1,2,$2,now(),1,'p',$3)`, uuid.New(), kit.owner.UserID, make([]byte, 32))
	exec(`INSERT INTO policy_scoped_activations(baseline_revision,selector_kind,group_id,group_revision,group_priority,activated_at) VALUES(2,'group',$1,1,1,now())`, group)
	exec(`INSERT INTO policy_version_ceilings(baseline_revision,package_kind,package_identity,maximum_version) VALUES(2,'formula','homebrew/core/example','8.4')`)
	dynamic := memberGroup("Directory members")
	exec(`INSERT INTO device_group_rules(group_id,rule,created_by_user_id,created_at,updated_at) VALUES($1,'{"any":[{"predicate":{"fact":"assigned_directory_department","op":"equals","value":"Engineering"}},{"predicate":{"fact":"platform","op":"equals","value":"macos"}}]}',$2,now(),now())`, dynamic, kit.owner.UserID)

	enrolment, command, queue, refresh := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,authentication_generation) VALUES('fixture-mac','macos','Mac',gen_random_uuid())`)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,'fixture-mac','fixture-mac','device','fixture','fixture','a0',true,1)`, enrolment)
	exec(`INSERT INTO mdm_enrolment_operator_details(enrolment_id,asset_tag,asset_tag_edited_by_user_id,asset_tag_edited_at) VALUES($1,'fixture-asset',$2,now())`, enrolment, kit.owner.UserID)
	exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'InstalledApplicationList','fixture',now()+interval '1 hour')`, command, command.String())
	exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,1,'acknowledged')`, queue, enrolment, command)
	exec(`INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload) VALUES($1,$2,$3,'Acknowledged','fixture')`, queue, enrolment, command)
	exec(`INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at) VALUES
 ($1,$2,'InstalledApplicationList','InstalledApplicationList/InstalledApplicationList/0/Identifier','"org.example.fixture"',now()),
 ($1,$2,'InstalledApplicationList','InstalledApplicationList/InstalledApplicationList/0/ShortVersion','"3.0"',now())`, enrolment, command)
	exec(`INSERT INTO advisory_refreshes(id,provider,provider_state,inventory_as_of,provider_as_of,completed_at) VALUES($1,'osv','available',now(),now(),now())`, refresh)
	exec(`INSERT INTO advisory_package_assessments(refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,assessment_state) VALUES($1,$2,$3,'mdm-app','','org.example.fixture','3.0','unmapped')`, refresh, enrolment, command)

	const policies = "/api/v1/posture/check-policies"
	create := `{"name":"Fixture checks","platform":"macos","ruleIds":["firewall"],"groupIds":["` + group + `"]}`
	created := expectCheckedHTTP(t, kit.bearer(kit.grant.Secret, http.MethodPost, policies, create, ""), http.StatusOK, group)
	if !strings.Contains(created.Body.String(), `"memberCount":1`) {
		t.Errorf("check policy creation missing member count: %s", created.Body)
	}
	var result struct{ Policy posture.CheckPolicy }
	kit.decode(created, &result)
	kit.attributed("POST "+policies, result.Policy.ID)

	// Each browser control must contain the seeded result. An admitted 200 alone
	// cannot distinguish the regression from an intentionally withheld projection.
	for _, tc := range []struct {
		path, route string
		markers     []string
	}{
		{"/api/v1/policy/version-ceilings", "", []string{group, `"maximumVersion":"8.4"`, `"covered":1`}},
		{"/api/v1/vulnerabilities", "", []string{`"appAssessments":`, enrolment.String(), `"identity":"org.example.fixture"`}},
		{"/api/v1/mdm/enrolments", "", []string{`"assetTag":"fixture-asset"`}},
		{"/api/v1/device-groups/" + dynamic, "/api/v1/device-groups/{groupId}", []string{`"name":"fixture ` + endpoint + `"`, `"directoryMembers":`, `"expected":"Engineering"`}},
		{"/api/v1/mdm/cohorts/sources", "", []string{group, `"memberCount":1`}},
		{policies, "", []string{group, `"memberCount":1`}},
		{policies + "/" + result.Policy.ID, policies + "/{policyId}", []string{group, `"memberCount":1`}},
	} {
		browser := expectCheckedHTTP(t, kit.console(http.MethodGet, tc.path, "", ""), http.StatusOK, "")
		agent := expectCheckedHTTP(t, kit.bearer(kit.grant.Secret, http.MethodGet, tc.path, "", ""), http.StatusOK, "")
		route := tc.route
		if route == "" {
			route = tc.path
		}
		kit.lastUse("GET " + route)
		for _, marker := range tc.markers {
			if !strings.Contains(browser.Body.String(), marker) {
				t.Fatalf("%s browser missing %s: %s", tc.path, marker, browser.Body)
			}
			if !strings.Contains(agent.Body.String(), marker) {
				t.Errorf("%s admitted agent missing %s: %s", tc.path, marker, agent.Body)
			}
		}
	}
	// A valid primary grant without its matching request admission still reads
	// the overview, but cannot project app data. The same holds for a person
	// with only the primary capability.
	ctx, _ := kit.admit("GET /api/v1/vulnerabilities", authz.VulnerabilitiesRead)
	_, other := kit.admit("GET /api/v1/vulnerabilities", authz.VulnerabilitiesRead)
	person := seedAPITokenBrowserSession(kit.ctx, t, kit.h, authz.Operator)
	role := uuid.New()
	exec(`INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at) VALUES($1,'Overview only',1,$2,now(),$2,now())`, role, kit.owner.UserID)
	exec(`INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,$2)`, role, authz.VulnerabilitiesRead)
	exec(`UPDATE access_assignments SET role='custom',custom_role_id=$2 WHERE user_id=$1`, person.UserID, role)
	for _, tc := range []struct {
		name    string
		ctx     context.Context
		session auth.Session
	}{{"different use", ctx, other}, {"limited person", kit.ctx, person}} {
		overview, err := advisory.NewReadService(kit.pool, 10).Overview(tc.ctx, tc.session)
		if err != nil || overview.Refresh == nil || overview.AppAssessments != nil {
			t.Errorf("%s: expected refresh without app data: %+v, %v", tc.name, overview, err)
		}
	}
}

func TestAgentSecondaryReadRequiresCurrentAdmission(t *testing.T) {
	t.Parallel()
	kit := newAgentKit(t, func(kit *agentKit, _ *httpapi.RouterConfig) { kit.tokens.EnableReadScopes() })
	const operation = "GET /api/v1/vulnerabilities"
	ctx, actor := kit.admit(operation, authz.VulnerabilitiesRead)
	_, other := kit.admit(operation, authz.VulnerabilitiesRead)
	// Call the secondary check itself, not a handler whose primary check could
	// reject first. Each check starts a fresh snapshot after any authority change.
	check := func(name string, request context.Context, session auth.Session, primary authz.Capability, want error) {
		t.Helper()
		err := pgx.BeginTxFunc(request, kit.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
			return auth.RequireActorSecondaryRead(request, tx, session, time.Now(), primary, authz.FleetRead, false)
		})
		if !errors.Is(err, want) {
			t.Errorf("%s: secondary check got %v, want %v", name, err, want)
		}
	}
	check("original", ctx, actor, authz.VulnerabilitiesRead, nil)
	check("different use", ctx, other, authz.VulnerabilitiesRead, auth.ErrSessionUnavailable)
	check("missing admission", kit.ctx, actor, authz.VulnerabilitiesRead, auth.ErrSessionUnavailable)
	check("wrong primary", ctx, actor, authz.FleetRead, auth.ErrSessionUnavailable)
	scoped, err := kit.tokens.Mint(kit.ctx, kit.owner, apitoken.MintInput{Name: "Package findings", Scopes: []apitoken.Scope{apitoken.VulnerabilitiesRead}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	use, err := kit.tokens.AdmitRead(kit.ctx, scoped.Secret, apitoken.VulnerabilitiesRead, "GET /api/v1/vulnerabilities/packages")
	if err != nil {
		t.Fatal(err)
	}
	reader := auth.Session{UserID: kit.owner.UserID, ReadGrant: &auth.ReadGrant{TokenID: uuid.MustParse(use.TokenID), UseID: use.UseID, Scope: string(use.Scope), Capability: authz.VulnerabilitiesRead}}
	if _, err := advisory.NewReadService(kit.pool, 10).PackageFindings(kit.ctx, reader); err != nil {
		t.Fatalf("limited grant primary read: %v", err)
	}
	check("limited grant", kit.ctx, reader, authz.VulnerabilitiesRead, auth.ErrSessionUnavailable)
	kit.revoke()
	check("revoked after admission", ctx, actor, authz.VulnerabilitiesRead, auth.ErrSessionUnavailable)
}
