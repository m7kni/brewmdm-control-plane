package mdmcommandsuite

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/settings"
)

func TestMDMSettingsCommandsEndpointRenameServingAuthority(t *testing.T) {
	t.Parallel()
	_, token, csrf, h := settingsCommandsRouter(t)
	pool := h.ApplicationPool()
	var owner string
	if err := pool.QueryRow(t.Context(), `SELECT user_id FROM sessions`).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	oidcSessions(t, h, owner, 0)
	tokens, err := apitoken.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(pool)
	router := oidcRouter(t, httpapi.RouterConfig{
		APITokens:           &httpapi.APITokenRoutesConfig{Sessions: sessions, Service: tokens.EnableReadScopes(), ExpectedOrigin: ownerEnrollmentTestOrigin},
		MDMSettingsCommands: &httpapi.MDMSettingsCommandsRoutesConfig{Sessions: sessions, Service: settings.NewService(pool, audit.NewPostgresAppender()), ExpectedOrigin: ownerEnrollmentTestOrigin},
	})
	grant := mintOperationFixture(t, router, token, csrf, string(apitoken.AgentOperations))
	oidcAge(t, h, owner, 30*time.Minute)

	mac, endpoint := uuid.NewString(), uuid.NewString()
	oidcExec(t, h, `INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family)
VALUES('rename-mac','macOS','26.0','macos','Mac')`)
	oidcExec(t, h, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally)
VALUES($1,'rename-mac','rename-mac','device','com.apple.mgmt.test','magic','bb',true,1)`, mac)
	oidcExec(t, h, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, mac)

	browserPost := func(enrolment, body string) *httptest.ResponseRecorder {
		request := settingsCommandRequest(token, csrf, body, uuid.NewString())
		request.URL.Path = "/api/v1/mdm/enrolments/" + enrolment + "/settings-commands"
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	queued := func(label string, response *httptest.ResponseRecorder, enrolment, item string) settings.Receipt {
		t.Helper()
		if response.Code != http.StatusAccepted {
			t.Fatalf("%s: HTTP %d, want 202", label, response.Code)
		}
		var receipt settings.Receipt
		if err := json.Unmarshal(response.Body.Bytes(), &receipt); err != nil || receipt.EnrolmentID.String() != enrolment ||
			receipt.Command != "Settings" || receipt.Item == nil || *receipt.Item != item || receipt.State != "queued" {
			t.Fatalf("%s: unexpected receipt %+v, decode error %v", label, receipt, err)
		}
		var matches int
		if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM mdm_enrolment_queue q
JOIN mdm_commands c ON c.id=q.command_id
WHERE q.enrolment_id=$1 AND q.state='queued' AND c.command_uuid=$2 AND c.request_type='Settings'`, enrolment, receipt.CommandUUID.String()).Scan(&matches); err != nil || matches != 1 {
			t.Fatalf("%s: queue rows for receipt = %d, want 1 (err=%v)", label, matches, err)
		}
		return receipt
	}

	const native = `{"command":"Settings","item":"DeviceName","deviceName":"Fixture Mac"}`
	queued("native Owner rename without a correlation", browserPost(mac, native), mac, settings.ItemDeviceName)

	oidcExec(t, h, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix)
VALUES($1,'Fixture Mac','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, endpoint, owner)
	oidcExec(t, h, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
VALUES(gen_random_uuid(),'rename-mac',$1,'verified','verified','{}',sha256('fixture'),clock_timestamp())`, endpoint)
	bound := fmt.Sprintf(`{"command":"Settings","item":"DeviceName","deviceName":"Fixture Mac","expectedDeviceId":%q}`, endpoint)
	path := "/api/v1/mdm/enrolments/" + mac + "/settings-commands"
	receipt := queued("bound Owner agent rename", postOperationFixture(router, grant.Secret, path, bound, uuid.NewString()), mac, settings.ItemDeviceName)
	var attributed int
	if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM audit_events a
JOIN api_agent_domain_events l ON l.event_id=a.id
JOIN api_token_audit_events u ON u.id=l.use_event_id
WHERE a.event_type='mdm.settings-command.requested' AND a.subject_id=$1 AND a.data->>'commandUuid'=$2
  AND a.actor_user_id=$3 AND u.actor_user_id=$3 AND u.actor_token_id=$4 AND u.operation='use'`, mac, receipt.CommandUUID.String(), owner, grant.Token.ID).Scan(&attributed); err != nil || attributed != 1 {
		t.Fatalf("bound rename audit rows attributed to the exact Owner grant = %d, want 1 (err=%v)", attributed, err)
	}
	queued("bound OIDC Owner rename", browserPost(mac, bound), mac, settings.ItemDeviceName)

	// Use the same browser and unchanged targets. Admin can rename a Mac,
	// while ordinary mobile Settings authority alone remains insufficient.
	oidcExec(t, h, `UPDATE access_assignments SET role='admin' WHERE user_id=$1`, owner)
	queued("Admin mobile Settings", browserPost(settingsTestEnrolment, settingsTestBody), settingsTestEnrolment, settings.ItemDataRoaming)
	queued("Admin Mac rename", browserPost(mac, bound), mac, settings.ItemDeviceName)
	assertSettingsEffects(t, h, 5)
	oidcExec(t, h, `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, owner)
	for _, tc := range []struct{ label, body string }{{"bound", bound}, {"native", native}} {
		if code, cause := refusal(browserPost(mac, tc.body)); code != http.StatusForbidden || cause == stepUpRequired {
			t.Fatalf("%s Operator rename: HTTP %d, want 403 without step-up (step-up=%t)", tc.label, code, cause == stepUpRequired)
		}
		assertSettingsEffects(t, h, 5)
	}
}
