package mdmreadsuite

import (
	"encoding/json"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"net/http"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/micromdm/plist"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemeta"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/setupprogress"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const lifecyclePath = "/api/v1/mdm/enrolments/" + agentRouteEnrolment

func lifecycleRoutes(t *testing.T) agentRouteFixture {
	t.Helper()
	f := newAgentRouteFixture(t, "owner")
	pool := f.h.ApplicationPool()
	sessions := auth.NewStore(pool)
	router := f.router.(chi.Router)
	catalogue, err := pkgcatalogue.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	progress, err := setupprogress.NewService(pool, catalogue)
	if err != nil {
		t.Fatal(err)
	}
	devices, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	devices.WithEnrolmentRuntime(true, true)
	limits := devicemeta.Limits{PageItems: 10, CursorUTF8Bytes: 1024, ResponseBytes: 1 << 16, CustodianLabelUTF8Bytes: 128, NoteBodyUTF8Bytes: 1024}
	metadata, err := devicemeta.NewService(pool, limits)
	if err != nil {
		t.Fatal(err)
	}
	for _, err := range []error{
		httpapi.MountMDMDeviceRoutes(router, httpapi.MDMDeviceRoutesConfig{Sessions: sessions, Service: devices, ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: 1 << 20}),
		httpapi.MountMDMSetupProgressRoutes(router, httpapi.MDMSetupProgressRoutesConfig{Sessions: sessions, Service: progress, ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: 1 << 20}),
		httpapi.MountMDMCommandCancelRoutes(router, httpapi.MDMCommandCancelRoutesConfig{Sessions: sessions, Service: command.NewCancellation(pool, audit.NewPostgresAppender()), ExpectedOrigin: ownerEnrollmentTestOrigin}),
		httpapi.MountDeviceMetadataRoutes(router, httpapi.DeviceMetadataRoutesConfig{Sessions: sessions, Service: metadata, ExpectedOrigin: ownerEnrollmentTestOrigin, Limits: limits}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f agentRouteFixture) readLifecycle(t *testing.T, path string, body any) {
	t.Helper()
	r := f.get(lifecyclePath+path, nil)
	if r.Code != http.StatusOK || json.Unmarshal(r.Body.Bytes(), body) != nil {
		t.Fatalf("read %s: HTTP %d", path, r.Code)
	}
}

func (f agentRouteFixture) setupTask(t *testing.T, task string, want string) setupprogress.Task {
	t.Helper()
	var p setupprogress.Progress
	f.readLifecycle(t, "/setup-progress", &p)
	for _, item := range p.Tasks {
		if item.Task == task {
			if item.State != want {
				t.Fatalf("setup %s = %s (%s), want %s", task, item.State, item.Reason, want)
			}
			return item
		}
	}
	t.Fatalf("missing setup task %s", task)
	return setupprogress.Task{}
}

func (f agentRouteFixture) checkCommand(t *testing.T, id, state string) {
	t.Helper()
	var page deviceread.CommandHistoryPage
	f.readLifecycle(t, "/commands?commandUuid="+id, &page)
	if len(page.Commands) != 1 || page.Commands[0].CommandUUID != id || page.Commands[0].State != state {
		t.Fatalf("command history should retain one %s command", state)
	}
}

func (f agentRouteFixture) cancelPending(t *testing.T, id string) {
	t.Helper()
	if r := f.post(lifecyclePath+"/commands/"+id+"/cancel", "{}", nil); r.Code != http.StatusOK {
		t.Fatalf("cancel HTTP %d", r.Code)
	}
	f.checkCommand(t, id, "cancelled")
	reply, err := command.NewPostgresQueue(f.h.ApplicationPool()).ReportAndNext(f.ctx, uuid.MustParse(agentRouteEnrolment), command.Result{Status: "Idle"})
	if err != nil || reply.Command != nil {
		t.Fatalf("expected an empty queue after cancellation: %v", err)
	}
}

func (f agentRouteFixture) enqueueSetupProfile(t *testing.T) string {
	t.Helper()
	id := uuid.NewString()
	raw, err := plist.Marshal(map[string]any{"CommandUUID": id, "Command": map[string]any{"RequestType": "InstallProfile", "Payload": []byte("fixture")}})
	if err != nil {
		t.Fatal(err)
	}
	if err := command.NewPostgresQueue(f.h.ApplicationPool()).Enqueue(f.ctx, commandorigin.Automatic("fixture"), command.QueueCommand{EnrolmentID: uuid.MustParse(agentRouteEnrolment), UUID: id, RequestType: "InstallProfile", Raw: raw, ExpiresAt: time.Now().Add(24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestMDMSetupDropsCancelledPackage(t *testing.T) {
	t.Parallel()
	f := lifecycleRoutes(t)
	var receipt appinstall.Delivery
	r := f.post(genericDeliveryPath, agentRouteBody(), nil)
	if r.Code != http.StatusAccepted || json.Unmarshal(r.Body.Bytes(), &receipt) != nil {
		t.Fatalf("queue application HTTP %d", r.Code)
	}
	f.setupTask(t, setupprogress.TaskSoftware, setupprogress.StateWaiting)
	f.cancelPending(t, receipt.CommandUUID)
	f.setupTask(t, setupprogress.TaskSoftware, setupprogress.StateNotRequired)
}

// A cancelled retry withdraws the request. The older expired attempt it replaced must not come back.
func TestMDMSetupCancelledRetryKeepsOlderPackageHidden(t *testing.T) {
	t.Parallel()
	f := lifecycleRoutes(t)
	queue := func() appinstall.Delivery {
		var receipt appinstall.Delivery
		r := f.post(genericDeliveryPath, agentRouteBody(), withKey(uuid.NewString()))
		if r.Code != http.StatusAccepted || json.Unmarshal(r.Body.Bytes(), &receipt) != nil {
			t.Fatalf("queue application HTTP %d", r.Code)
		}
		return receipt
	}
	first := queue()
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_commands SET expires_at=clock_timestamp()-interval '1 minute' WHERE command_uuid=$1`, first.CommandUUID); err != nil {
		t.Fatal(err)
	}
	f.setupTask(t, setupprogress.TaskSoftware, setupprogress.StateExpired)
	retry := queue()
	f.setupTask(t, setupprogress.TaskSoftware, setupprogress.StateWaiting)
	f.cancelPending(t, retry.CommandUUID)
	f.setupTask(t, setupprogress.TaskSoftware, setupprogress.StateNotRequired)
}

func TestMDMSetupDropsCancelledProfile(t *testing.T) {
	t.Parallel()
	f := lifecycleRoutes(t)
	id := f.enqueueSetupProfile(t)
	f.setupTask(t, setupprogress.TaskPolicy, setupprogress.StateWaiting)
	f.cancelPending(t, id)
	f.setupTask(t, setupprogress.TaskPolicy, setupprogress.StateNotRequired)
}

func TestMDMProfileExpiryKeepsItsPlaceOnRetry(t *testing.T) {
	t.Parallel()
	f := lifecycleRoutes(t)
	first := f.enqueueSetupProfile(t)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_commands SET expires_at=clock_timestamp()-interval '30 days' WHERE command_uuid=$1`, first); err != nil {
		t.Fatal(err)
	}
	f.setupTask(t, setupprogress.TaskPolicy, setupprogress.StateExpired)
	retry := f.enqueueSetupProfile(t)
	f.setupTask(t, setupprogress.TaskPolicy, setupprogress.StateWaiting)
	queue := command.NewPostgresQueue(f.h.ApplicationPool())
	if _, err := queue.ParkExpired(f.ctx); err != nil {
		t.Fatal(err)
	}
	f.checkCommand(t, first, "expired")
	f.checkCommand(t, retry, "queued")
	f.setupTask(t, setupprogress.TaskPolicy, setupprogress.StateWaiting)
}

func TestMDMNamingFollowsEnrolmentMetadata(t *testing.T) {
	t.Parallel()
	f := lifecycleRoutes(t)
	pool := f.h.ApplicationPool()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE mdm_enrolments SET ade=true WHERE id=$1`, agentRouteEnrolment)
	exec(`INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) VALUES('mdm.ade.deviceNameTemplate',to_jsonb($1::text),1,$2,$3,clock_timestamp())`, "{{ASSET_TAG}}-{{ASSIGNED_USER}}", f.session.UserID, f.session.ID)
	edit := func(path, body string) {
		t.Helper()
		r := f.post(lifecyclePath+"/operator-metadata/"+path, body, withKey(uuid.NewString()))
		if r.Code != http.StatusOK {
			t.Fatalf("operator %s HTTP %d", path, r.Code)
		}
	}
	edit("details", `{"assetTag":"Lab7"}`)
	for _, name := range []string{"first", "second"} {
		user := uuid.NewString()
		exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'operator',false FROM person`, user)
		identity := testdb.EnsureIdentity(f.ctx, t, pool, user)
		exec(`INSERT INTO scim_identities(id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at)
 SELECT gen_random_uuid(),$1,$1,user_id,id,issuer,subject,true,clock_timestamp(),clock_timestamp() FROM oidc_identities WHERE id=$2`, name, identity)
		edit("directory", `{"action":"assign","userName":"`+name+`"}`)
	}
	var meta devicemeta.NativeMetadata
	f.readLifecycle(t, "/operator-metadata", &meta)
	if meta.Directory.Current == nil || meta.Directory.Current.UserName == nil || *meta.Directory.Current.UserName != "second" || len(meta.Directory.History) != 1 || meta.Details.AssetTag.Value == nil || *meta.Details.AssetTag.Value != "Lab7" {
		t.Fatal("missing current metadata or former holder")
	}
	var detail deviceread.EnrolmentDetail
	f.readLifecycle(t, "", &detail)
	const want = "Lab7-second"
	if detail.IntendedDeviceName == nil || *detail.IntendedDeviceName != want {
		t.Errorf("enrolment did not resolve the ADE name for the current holder")
	}
	q := command.NewPostgresQueue(pool)
	id := uuid.MustParse(agentRouteEnrolment)
	d, err := inventory.NewService(pool).Enqueue(f.ctx, f.session, agentRouteEnrolment, "DeviceInformation")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := q.ReportAndNext(f.ctx, id, command.Result{Status: "Idle"}); err != nil {
		t.Fatal(err)
	}
	raw, err := plist.Marshal(map[string]any{"CommandUUID": d.CommandUUID, "Status": "Acknowledged", "UDID": "agent-route-device", "QueryResponses": map[string]any{"DeviceName": "Old name", "ProductName": "MacBookPro18,1", "OSVersion": "26.0", "IsSupervised": true}})
	if err != nil {
		t.Fatal(err)
	}
	reply, err := q.ReportAndNext(f.ctx, id, command.Result{Status: "Acknowledged", CommandUUID: d.CommandUUID, Raw: raw})
	if err != nil || reply.Command == nil || reply.Command.RequestType != "Settings" {
		t.Errorf("Mac received no rename for current holder: %v", err)
	} else {
		var payload struct {
			Command struct {
				Settings []struct{ Item, DeviceName string }
			}
		}
		if err := plist.Unmarshal(reply.Command.Raw, &payload); err != nil || len(payload.Command.Settings) == 0 || payload.Command.Settings[0].DeviceName != want {
			t.Fatal("rename differs from the current holder and asset tag")
		}
	}
	// A verified endpoint still has the first holder. Neither sharing nor
	// clearing the enrolment should restore the old holder's name.
	endpoint := uuid.NewString()
	exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,last_seen_at,platform,homebrew_prefix)
 VALUES($1,'setup endpoint','test','active',$2,statement_timestamp(),statement_timestamp(),'macos','/opt/homebrew')`, endpoint, f.session.UserID)
	exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
 SELECT gen_random_uuid(),device_channel_id,$2,'verified','verified','{}',sha256('{}'::bytea),clock_timestamp() FROM mdm_enrolments WHERE id=$1`, agentRouteEnrolment, endpoint)
	if r := f.post("/api/v1/devices/"+endpoint+"/directory", `{"action":"assign","userName":"first"}`, withKey(uuid.NewString())); r.Code != http.StatusOK {
		t.Fatalf("endpoint directory HTTP %d", r.Code)
	}
	edit("directory", `{"action":"shared"}`)
	detail = deviceread.EnrolmentDetail{}
	f.readLifecycle(t, "", &detail)
	if detail.IntendedDeviceName != nil {
		t.Fatal("shared enrolment inherited an endpoint holder")
	}
	edit("directory", `{"action":"clear"}`)
	detail = deviceread.EnrolmentDetail{}
	f.readLifecycle(t, "", &detail)
	if detail.IntendedDeviceName != nil {
		t.Fatal("clear retained a previous holder in the template")
	}
}
