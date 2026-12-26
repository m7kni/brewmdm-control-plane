package appinstall_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	"github.com/micromdm/plist"
)

type agentFixture struct {
	h           *testdb.Harness
	ctx         context.Context
	service     *appinstall.Service
	session     auth.Session
	input       appinstall.Input
	token, csrf []byte
}

func currentAgentSchema(t *testing.T) appschema.Source {
	t.Helper()
	files := fstest.MapFS{}
	names, err := fs.Glob(os.DirFS("../../../db/schema"), "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		data, err := os.ReadFile("../../../db/schema/" + name) // #nosec G304 -- names come from globbing the repository schema directory.
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: data}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	return source
}

func newAgentFixture(t *testing.T) agentFixture {
	t.Helper()
	h := testdb.StartWithSchema(t, currentAgentSchema(t))
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	e, channel := uuid.New(), "agent-package-"+uuid.NewString()
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'macos','Mac','macOS','26.0',gen_random_uuid())`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised,ddm_client_capabilities) VALUES($1,$2,$2,'device',true,1,'topic','magic','aa',true,'{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.package"]}}}')`, e, channel); err != nil {
		t.Fatal(err)
	}
	// Stored capabilities alone are no longer an admission witness. Seed the
	// fixture's accepted capability report in this exact authentication generation.
	if _, err := h.MigrationPool().Exec(ctx, `WITH report AS (
 INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation)
 SELECT gen_random_uuid(),e.id,jsonb_build_object('StatusItems',jsonb_build_object('management.client-capabilities',e.ddm_client_capabilities),'Errors','[]'::jsonb),sha256(e.id::text::bytea),d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$1 RETURNING id,enrolment_id
 ) INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,report_id,observed_at) SELECT e.id,'management.client-capabilities','management.client-capabilities',e.ddm_client_capabilities,r.id,clock_timestamp() FROM report r JOIN mdm_enrolments e ON e.id=r.enrolment_id`, e); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191);`, e); err != nil {
		t.Fatal(err)
	}
	// Match the existing check-in issuance fixture's complete challenge ->
	// rights -> certificate identity -> association chain, so Authenticate can
	// archive the issued mask without inventing missing provenance.
	certificate := []byte("constructed agent package fixture certificate")
	certificateDigest := sha256.Sum256(certificate)
	challengeDigest := sha256.Sum256(append([]byte("issued profile:"), certificate...))
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_scep_challenges(digest,expires_at,consumed_at) VALUES($1,clock_timestamp()+interval '1 hour',clock_timestamp())`, []any{challengeDigest[:]}},
		{`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) VALUES($1,8191)`, []any{challengeDigest[:]}},
		{`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at) VALUES($1,$2,clock_timestamp()+interval '1 hour')`, []any{certificateDigest[:], certificate}},
		{`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, []any{certificateDigest[:], challengeDigest[:]}},
		{`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, []any{channel, certificateDigest[:]}},
	} {
		if _, err := h.MigrationPool().Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	user, sid := uuid.NewString(), uuid.NewString()
	rawToken := bytes.Repeat([]byte{0x35}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	rawCSRF := bytes.Repeat([]byte{0x46}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	token := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), rawToken...))
	csrf := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), rawCSRF...))
	if _, err := h.MigrationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, user); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),'infinity','infinity')`, sid, user, token[:], csrf[:]); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, h.MigrationPool(), sid)
	service, err := appinstall.NewService(h.ApplicationPool(), "https://console.example.test")
	if err != nil {
		t.Fatal(err)
	}
	service.WithAgentPackageDeclarations(declarative.NewPostgresEngine(h.ApplicationPool(), false))
	f := agentFixture{h: h, ctx: ctx, service: service, token: rawToken, csrf: rawCSRF, session: auth.Session{ID: sid, UserID: user, Scope: authz.GeneralSession}, input: appinstall.Input{EnrolmentID: e.String(), Package: appinstall.Package{URL: "https://packages.example.test/operator-chosen.pkg", SHA256: sha256.Sum256([]byte("operator asserted bytes")), Size: 17}, BundleIdentifier: "com.example.operator-selected-verification", ExpectedVersion: "2.0"}}
	// Cross the real query enqueue/result boundary. Authenticate removes its
	// queue custody, so retained inventory alone cannot survive as route authority.
	f.observeSupervision(t, true)
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'fixture explicit enable')`, e); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f agentFixture) observeSupervision(t *testing.T, supervised bool) {
	t.Helper()
	delivery, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.session, f.input.EnrolmentID, "DeviceInformation")
	if err != nil {
		t.Fatal(err)
	}
	queue := command.NewPostgresQueue(f.h.ApplicationPool())
	e := uuid.MustParse(f.input.EnrolmentID)
	if _, err := queue.ReportAndNext(f.ctx, e, command.Result{Status: "Idle"}); err != nil {
		t.Fatal(err)
	}
	var channel string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, e).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	raw, err := plist.Marshal(map[string]any{"CommandUUID": delivery.CommandUUID, "Status": "Acknowledged", "UDID": channel, "QueryResponses": map[string]any{"ProductName": "MacBookPro18,1", "OSVersion": "26.0", "IsSupervised": supervised}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := queue.ReportAndNext(f.ctx, e, command.Result{Status: "Acknowledged", CommandUUID: delivery.CommandUUID, Raw: raw}); err != nil {
		t.Fatal(err)
	}
}

func TestManifestSurvivesDeviceOriginChange(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	native, err := f.service.CreateAgent(f.ctx, f.session, f.input)
	if err != nil {
		t.Fatal(err)
	}
	generic, err := f.service.Create(f.ctx, f.session, f.input)
	if err != nil {
		t.Fatal(err)
	}
	switched, err := appinstall.NewService(f.h.ApplicationPool(), "https://devices.example.test")
	if err != nil {
		t.Fatal(err)
	}
	want, err := f.input.Package.Manifest(f.input.BundleIdentifier, f.input.ExpectedVersion)
	if err != nil {
		t.Fatal(err)
	}
	for _, deliveryURL := range []string{native.ManifestURL, generic.ManifestURL} {
		id := strings.TrimSuffix(strings.TrimPrefix(deliveryURL, "https://console.example.test/mdm/v1/applications/"), "/manifest")
		got, err := switched.Manifest(f.ctx, id)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("pre-switch manifest unavailable: %v", err)
		}
		for _, malformed := range []string{strings.ToUpper(id), id[:31], strings.Repeat("g", 32), "../" + id} {
			if _, err := switched.Manifest(f.ctx, malformed); !errors.Is(err, appinstall.ErrNotFound) {
				t.Errorf("malformed id accepted: %v", err)
			}
		}
	}
}

func TestAgentPackageNativeAndGenericBoundary(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	native, err := f.service.CreateAgent(f.ctx, f.session, f.input)
	if err != nil {
		t.Fatal(err)
	}
	if native.Route != "declaration" || native.CommandUUID != nil || native.DeclarationID == nil || native.State != "declared" {
		t.Fatalf("native route = %+v; want declaration without command, never installed", native)
	}
	var payload []byte
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT revision.payload::text FROM mdm_declarations declaration JOIN mdm_declaration_revisions revision ON revision.id=declaration.current_revision_id WHERE declaration.id=$1 AND declaration.declaration_type='com.apple.configuration.package' AND declaration.origin='agent_package'`, *native.DeclarationID).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if err := json.Unmarshal(payload, &wire); err != nil {
		t.Fatal(err)
	}
	// An automatic install (Apple defaults an omitted key to Optional, an offer),
	// with no removal policy stated.
	if behaviour, _ := wire["InstallBehavior"].(map[string]any); len(wire) != 2 || wire["ManifestURL"] != native.ManifestURL || len(behaviour) != 1 || behaviour["Install"] != "Required" {
		t.Fatalf("unexpected package payload %s", payload)
	}
	manifestID := native.ManifestURL[len("https://console.example.test/mdm/v1/applications/"):]
	manifestID = manifestID[:len(manifestID)-len("/manifest")]
	got, err := f.service.Manifest(f.ctx, manifestID)
	want, manifestErr := f.input.Package.Manifest(f.input.BundleIdentifier, f.input.ExpectedVersion)
	if err != nil || manifestErr != nil || !bytes.Equal(got, want) {
		t.Fatalf("immutable manifest differs: %v %v", err, manifestErr)
	}
	generic, err := f.service.Create(f.ctx, f.session, f.input)
	if err != nil || generic.CommandUUID == "" || generic.State != "pending" {
		t.Fatalf("generic changed: %+v %v", generic, err)
	}
	var commands int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_commands WHERE request_type='InstallEnterpriseApplication'`).Scan(&commands); err != nil || commands != 1 {
		t.Fatalf("imperative commands=%d %v; native must not enqueue", commands, err)
	}
}

// A full-access agent credential sends the agent package with its issuing
// Owner's authority: no person has to send that package first. A credential whose
// issuer lost the authority to add software sends nothing.
func TestDelegatedAgentDeliveryNeedsOnlyItsOwnersAuthority(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	f.observeSupervision(t, false)
	tokens, err := apitoken.NewService(f.h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	minted, err := tokens.Mint(f.ctx, f.session, apitoken.MintInput{Name: "package fixture", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	actor, err := tokens.AdmitAgent(f.ctx, minted.Secret, "POST /api/v1/mdm/applications/agent")
	if err != nil {
		t.Fatal(err)
	}
	session := auth.Session{UserID: actor.MintedByUserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(actor.TokenID), UseID: actor.UseID, Capability: authz.SoftwareManage}}
	for _, supervised := range []bool{false, true} {
		f.observeSupervision(t, supervised)
		result, err := f.service.CreateAgent(f.ctx, session, f.input)
		if err != nil {
			t.Fatal(err)
		}
		var use uuid.UUID
		err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT agent_use_id FROM mdm_agent_package_deliveries WHERE id=$1`, result.ID).Scan(&use)
		if err != nil || use != actor.UseID {
			t.Fatalf("package audit link: %v", err)
		}
	}
	refuseDemotedIssuer(t, f, func() error {
		_, err := f.service.CreateAgent(f.ctx, session, f.input)
		return err
	})
}

// refuseDemotedIssuer proves that a grant does not outlive its issuer's authority:
// the send is refused and no delivery or command is written.
func refuseDemotedIssuer(t *testing.T, f agentFixture, send func() error) {
	t.Helper()
	const written = `SELECT (SELECT count(*) FROM mdm_agent_package_deliveries)+(SELECT count(*) FROM mdm_enterprise_application_deliveries)+(SELECT count(*) FROM mdm_commands)`
	var before, after int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, written).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, f.session.UserID); err != nil {
		t.Fatal(err)
	}
	if err := send(); !errors.Is(err, appinstall.ErrForbidden) {
		t.Fatalf("a grant whose issuer may not add software = %v, want ErrForbidden", err)
	}
	if err := f.h.ApplicationPool().QueryRow(f.ctx, written).Scan(&after); err != nil || after != before {
		t.Fatalf("deliveries and commands = %d (%v), want the %d from before", after, err, before)
	}
}

func TestDelegatedFirstApplicationDelivery(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	f.observeSupervision(t, false)
	tokens, err := apitoken.NewService(f.h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	minted, err := tokens.Mint(f.ctx, f.session, apitoken.MintInput{Name: "package fixture", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	actor, err := tokens.AdmitAgent(f.ctx, minted.Secret, "POST /api/v1/mdm/applications")
	if err != nil {
		t.Fatal(err)
	}
	session := auth.Session{UserID: actor.MintedByUserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(actor.TokenID), UseID: actor.UseID, Capability: authz.SoftwareManage}}
	ctx := auth.WithAdmittedAgent(f.ctx, session)
	in := f.input
	got, err := f.service.Create(ctx, session, in)
	if err != nil {
		t.Fatal(err)
	}
	var matches int
	err = f.h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_commands c JOIN api_agent_resource_effects e ON e.use_event_id=c.agent_use_id WHERE c.command_uuid=$1 AND c.agent_use_id=$2 AND e.resource_id=$3`, got.CommandUUID, actor.UseID, got.ID).Scan(&matches)
	if err != nil || matches != 1 {
		t.Fatalf("attribution rows=%d err=%v", matches, err)
	}
	refuseDemotedIssuer(t, f, func() error {
		_, err := f.service.Create(ctx, session, in)
		return err
	})
}
