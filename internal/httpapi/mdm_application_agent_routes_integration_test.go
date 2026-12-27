package httpapi

import (
	"bytes"
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

const (
	agentRouteEnrolment = "55555555-5555-4555-8555-555555555555"
	agentRoutePath      = "/api/v1/mdm/applications/agent"
)

type agentRouteFixture struct {
	ctx         context.Context
	h           *testdb.Harness
	router      http.Handler
	session     auth.Session
	token, csrf []byte
}

// newAgentRouteFixture builds a real PostgreSQL macOS 26 supervised device-channel
// enrolment that is DDM-enabled and advertises com.apple.configuration.package,
// then crosses the real DeviceInformation query boundary so supervision is a
// current-generation witness.
func newAgentRouteFixture(t *testing.T, role string) agentRouteFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	t.Cleanup(cancel)
	h := startMDMDeclarationSyncHarness(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	f := agentRouteFixture{ctx: ctx, h: h, token: bytes.Repeat([]byte{0x61}, 32), csrf: bytes.Repeat([]byte{0x62}, 32)}
	user, sid := uuid.NewString(), uuid.NewString()
	tokenDigest := profileRemovalHTTPDigest("brewmdm.session-token/v1", f.token)
	csrfDigest := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", f.csrf)
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, user)
	exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, sid, user, tokenDigest[:], csrfDigest[:])
	testdb.SignIn(ctx, t, h.MigrationPool(), sid)
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES('agent-route-device','macos','Mac','macOS','26.0',gen_random_uuid())`)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised,ddm_client_capabilities) VALUES($1,'agent-route-device','agent-route-device','device',true,1,'topic','magic','aa',true,'{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.package"]}}}')`, agentRouteEnrolment)
	exec(`WITH report AS (
 INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation)
 SELECT gen_random_uuid(),e.id,jsonb_build_object('StatusItems',jsonb_build_object('management.client-capabilities',e.ddm_client_capabilities),'Errors','[]'::jsonb),sha256(e.id::text::bytea),d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$1 RETURNING id,enrolment_id
 ) INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,report_id,observed_at) SELECT e.id,'management.client-capabilities','management.client-capabilities',e.ddm_client_capabilities,r.id,clock_timestamp() FROM report r JOIN mdm_enrolments e ON e.id=r.enrolment_id`, agentRouteEnrolment)
	exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, agentRouteEnrolment)
	exec(`INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'fixture explicit enable')`, agentRouteEnrolment)
	f.session = auth.Session{ID: sid, UserID: user, Scope: authz.GeneralSession}
	// The supervision witness is produced by an Owner query; the role under test applies afterwards.
	f.observeSupervision(t, true)
	exec(`UPDATE access_assignments SET role=$2 WHERE user_id=$1`, user, role)

	service, err := appinstall.NewService(h.ApplicationPool(), ownerEnrollmentTestOrigin)
	if err != nil {
		t.Fatal(err)
	}
	service.WithAgentPackageDeclarations(declarative.NewPostgresEngine(h.ApplicationPool(), false))
	router := chi.NewRouter()
	if err := MountMDMApplicationRoutes(router, MDMApplicationRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool()), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, ManifestBytes: 1 << 20}); err != nil {
		t.Fatal(err)
	}
	f.router = router
	return f
}

func (f agentRouteFixture) observeSupervision(t *testing.T, supervised bool) {
	t.Helper()
	delivery, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.session, agentRouteEnrolment, "DeviceInformation")
	if err != nil {
		t.Fatal(err)
	}
	queue := command.NewPostgresQueue(f.h.ApplicationPool())
	e := uuid.MustParse(agentRouteEnrolment)
	if _, err := queue.ReportAndNext(f.ctx, e, command.Result{Status: "Idle"}); err != nil {
		t.Fatal(err)
	}
	raw, err := plist.Marshal(map[string]any{"CommandUUID": delivery.CommandUUID, "Status": "Acknowledged", "UDID": "agent-route-device", "QueryResponses": map[string]any{"ProductName": "MacBookPro18,1", "OSVersion": "26.0", "IsSupervised": supervised}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := queue.ReportAndNext(f.ctx, e, command.Result{Status: "Acknowledged", CommandUUID: delivery.CommandUUID, Raw: raw}); err != nil {
		t.Fatal(err)
	}
}
