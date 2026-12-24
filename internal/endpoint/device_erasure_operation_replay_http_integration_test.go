package endpoint_test

import (
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/campaign"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/schedule"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

const savedOperationName = "Synthetic operation target"

func sharedOperationHTTP(t *testing.T) (*preauthorizedEnrollmentFixture, string, string, func(string, string, string, string) *http.Request, func(*http.Request, int) *httptest.ResponseRecorder) {
	t.Helper()
	ctx := t.Context()
	fixture := newPreauthorizedEnrollmentFixture(t)
	pool := fixture.harness.ApplicationPool()
	owner, _ := seedFirstOIDCHTTPActor(t, fixture, "owner")
	if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		generation, now, err := auth.LockLiveIdentityProviderSessionTx(ctx, tx, owner.userID, owner.sessionID, owner.identityID)
		if err != nil {
			return err
		}
		return auth.RecordIdentityProviderStepUpTx(ctx, tx, owner.userID, owner.sessionID, owner.identityID, generation, now)
	}); err != nil {
		t.Fatalf("record synthetic OIDC step-up: %v", err)
	}

	erasedID, survivorID := uuid.NewString(), uuid.NewString()
	if erasedID < survivorID {
		erasedID, survivorID = survivorID, erasedID
	}
	seedTapReplayTargets(t, fixture, owner.userID, erasedID, survivorID, savedOperationName)
	sessions := auth.NewStore(pool)
	appender := audit.NewPostgresAppender()
	commands := command.NewStore(pool, appender)
	limits := schedule.Limits{PageItems: 4, CursorUTF8Bytes: 128, ResponseBytes: 8192, MaximumTargets: 4, MaximumLeadSeconds: 86400, MaximumWindowSeconds: 86400}
	groupService := groups.NewService(pool, groups.Limits{MaximumTargets: 4})
	schedules, err := schedule.NewService(pool, commands, groupService, limits, appender)
	if err != nil {
		t.Fatal(err)
	}
	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion: "test", Ready: erasureHTTPReady{}, OIDCSessionAuthority: true, BrowserSessions: sessions,
		OIDC: &oidc.HTTPRoutesConfig{
			Sessions: sessions, ExpectedOrigin: erasureHTTPTestOrigin,
			Configuration:  oidc.NewPostgresHTTPConfiguration(pool),
			Authentication: new(oidc.StartupBoundAuthenticationFactory),
		},
		OwnerRetirement: &httpapi.OwnerRetirementRoutesConfig{
			Sessions: sessions, Service: device.NewOwnerRetirementService(pool, appender, commands, 4),
			ExpectedOrigin: erasureHTTPTestOrigin, MaximumDevices: 4,
		},
		DeviceErasure: &httpapi.DeviceErasureRoutesConfig{
			Sessions: sessions, Service: device.NewErasureService(pool, appender), ExpectedOrigin: erasureHTTPTestOrigin,
		},
		OperationSchedules: &httpapi.OperationScheduleRoutesConfig{Sessions: sessions, Service: schedules, ExpectedOrigin: erasureHTTPTestOrigin, IngressBytes: 4096, Limits: limits},
		OwnerCampaigns:     &httpapi.OwnerCampaignRoutesConfig{Sessions: sessions, Service: httpapi.NewOwnerCampaignService(campaign.NewStore(pool, commands), groupService), ExpectedOrigin: erasureHTTPTestOrigin, IngressBytes: 4096, PackageIdentityUTF8Bytes: 256, MaximumTargets: 4, MaximumStages: 4, ResponseBytes: 8192},
		OwnerOperations: &httpapi.OwnerOperationRoutesConfig{
			Sessions: sessions, Service: httpapi.NewOwnerOperationService(commands, 4), ExpectedOrigin: erasureHTTPTestOrigin,
			IngressBytes: 4096, CursorUTF8Bytes: 128, PackageIdentityUTF8Bytes: 256, MaximumTargets: 4, ResponseBytes: 8192,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body, key string) *http.Request {
		r := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader(body))
		if method == http.MethodPost {
			r.Header.Set("Content-Type", "application/json")
		}
		r.Header.Set("Origin", erasureHTTPTestOrigin)
		r.Header.Set("Sec-Fetch-Mode", "cors")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		csrf := base64.RawURLEncoding.EncodeToString(owner.csrf)
		r.Header.Set("X-CSRF-Token", csrf)
		r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(owner.token), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		return r
	}
	serve := func(r *http.Request, status int) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s: HTTP %d, want %d: %s", r.Method, r.URL, w.Code, status, w.Body.String())
		}
		return w
	}
	return fixture, erasedID, survivorID, request, serve
}

func TestTerminalSavedTargetsAfterErasure(t *testing.T) {
	t.Parallel()
	fixture, second, first, request, serve := sharedOperationHTTP(t)
	const schedules = "/api/v1/operation-schedules"
	const campaigns = "/api/v1/operation-campaigns"
	now := time.Now().UTC().Truncate(time.Second)
	common := `{"schemaVersion":1,"operation":{"kind":"homebrew-uninstall","target":{"kind":"formula","identity":"homebrew/core/fixture"}},"targetEndpointIds":["` + first + `","` + second + `"],`
	scheduleBody := common + `"notBefore":"` + now.Add(time.Hour).Format(time.RFC3339) + `","notAfter":"` + now.Add(2*time.Hour).Format(time.RFC3339) + `"}`
	campaignBody := common + fmt.Sprintf(`"cumulativeStageBasisPoints":[%d,%d]}`, protocol.OperationCampaignV1StagedRatioBasisPointsDenominator/2, protocol.OperationCampaignV1StagedRatioBasisPointsDenominator)
	type saved struct {
		Schedule schedule.Schedule           `json:"schedule"`
		Campaign httpapi.OwnerCampaignDetail `json:"campaign"`
	}
	read := func(path, body, key string, status int) saved {
		t.Helper()
		method := http.MethodPost
		if body == "" {
			method = http.MethodGet
		}
		w := serve(request(method, path, body, key), status)
		var result saved
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	createSchedule := func() schedule.Schedule {
		return read(schedules, scheduleBody, "synthetic-schedule-create", http.StatusCreated).Schedule
	}
	createCampaign := func() httpapi.OwnerCampaignDetail {
		return read(campaigns, campaignBody, "synthetic-campaign-create", http.StatusCreated).Campaign
	}
	s, c := createSchedule(), createCampaign()
	if len(s.EndpointIDs) != 2 || len(c.Targets) != 2 || c.Targets[1].EndpointID != second {
		t.Fatal("missing original saved membership")
	}
	sp, cp := schedules+"/"+s.ID, campaigns+"/"+c.CampaignID
	cancelSchedule := func() schedule.Schedule {
		return read(sp+"/cancel", `{}`, "synthetic-schedule-cancel", http.StatusOK).Schedule
	}
	cancelCampaign := func() httpapi.OwnerCampaignDetail {
		return read(cp+"/cancel", `{}`, "synthetic-campaign-cancel", http.StatusOK).Campaign
	}
	retire := func(id string) {
		serve(request(http.MethodPost, "/api/v1/device-retirements", `{"deviceIds":["`+id+`"]}`, "synthetic-retire-"+id), http.StatusOK)
	}
	erase := func(id, name string, status int) {
		serve(request(http.MethodPost, "/api/v1/devices/"+id+"/erase", `{"confirmDeviceName":"`+name+`"}`, ""), status)
	}
	retire(second)
	erase(second, savedOperationName, http.StatusConflict)
	cancelSchedule()
	erase(second, savedOperationName, http.StatusConflict) // Still in an unpromoted stage.
	cancelCampaign()
	check := func(removed string, want []string) {
		t.Helper()
		var clean bool
		if err := fixture.harness.ApplicationPool().QueryRow(t.Context(), `SELECT NOT EXISTS(SELECT FROM operation_schedule_targets WHERE schedule_id=$1 AND endpoint_id=$3)
 AND NOT EXISTS(SELECT FROM operation_campaign_targets WHERE campaign_id=$2 AND endpoint_id=$3)
 AND position($3::uuid::text in convert_from(target_snapshot_json,'UTF8'))=0 FROM operation_campaigns WHERE id=$2`, s.ID, c.CampaignID, removed).Scan(&clean); err != nil {
			t.Fatal(err)
		}
		if !clean {
			t.Fatal("terminal saved targets retained the erased device")
		}
		for _, v := range []schedule.Schedule{read(sp, "", "", 200).Schedule, createSchedule(), cancelSchedule()} {
			if v.ID != s.ID || v.State != "cancelled" || !reflect.DeepEqual(v.EndpointIDs, want) {
				t.Fatalf("schedule survivors: %+v", v)
			}
		}
		for _, v := range []httpapi.OwnerCampaignDetail{read(cp, "", "", 200).Campaign, createCampaign(), cancelCampaign()} {
			if v.CampaignID != c.CampaignID || v.State != "cancelled" || !reflect.DeepEqual(v.Targets, c.Targets[:len(want)]) || !reflect.DeepEqual(v.Stages, c.Stages) {
				t.Fatalf("campaign survivors: %+v", v)
			}
		}
		var page schedule.Page
		if err := json.Unmarshal(serve(request(http.MethodGet, schedules, "", ""), 200).Body.Bytes(), &page); err != nil || len(page.Items) != 1 || page.Items[0].TargetCount != uint64(len(want)) {
			t.Fatalf("schedule list: %+v %v", page, err)
		}
	}
	erase(second, savedOperationName, http.StatusOK)
	check(second, []string{first})
	retire(first)
	erase(first, "Synthetic tap survivor", http.StatusOK)
	check(first, []string{})
}

func TestSharedOperationReplayOmitsErasedDevice(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	fixture, erasedID, survivorID, request, serve := sharedOperationHTTP(t)
	pool := fixture.harness.ApplicationPool()
	const name = savedOperationName
	decode := func(w *httptest.ResponseRecorder) httpapi.OwnerOperationDetail {
		t.Helper()
		var result struct {
			Operation httpapi.OwnerOperationDetail `json:"operation"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result.Operation
	}
	const path = "/api/v1/operations"
	const key = "synthetic-shared-operation-erasure"
	body := `{"schemaVersion":1,"operation":{"kind":"homebrew-uninstall","target":{"kind":"formula","identity":"homebrew/core/fixture"}},"targetEndpointIds":["` + erasedID + `","` + survivorID + `"]}`
	replay := func() *httptest.ResponseRecorder {
		t.Helper()
		return serve(request(http.MethodPost, path, body, key), http.StatusCreated)
	}
	created := decode(replay())
	if created.OperationID == "" || len(created.Targets) != 2 {
		t.Fatal("shared operation was not created for both devices")
	}
	serve(request(http.MethodPost, "/api/v1/device-retirements", `{"deviceIds":["`+erasedID+`"]}`, "synthetic-operation-retirement"), http.StatusOK)
	readPath := path + "/" + created.OperationID
	retired := decode(serve(request(http.MethodGet, readPath, "", ""), http.StatusOK))
	if len(retired.Targets) != 2 || !reflect.DeepEqual(decode(replay()), created) {
		t.Fatal("retirement alone changed the replay or removed the historical target")
	}
	var survivorBefore httpapi.OwnerOperationTarget
	for _, target := range retired.Targets {
		if target.EndpointID == survivorID {
			survivorBefore = target
		}
	}
	readEvidence := func() [4]string {
		t.Helper()
		var values [4]string
		if err := pool.QueryRow(ctx, `SELECT to_jsonb(o)::text,to_jsonb(t)::text,to_jsonb(r)::text,to_jsonb(a)::text
			FROM operations o JOIN operation_targets t ON t.operation_id=o.id
			JOIN operation_create_receipts r ON r.operation_id=o.id
			JOIN audit_events a ON a.subject_id=o.id AND a.event_type='operation.created'
			WHERE o.id=$1 AND t.endpoint_id=$2`, created.OperationID, survivorID).Scan(&values[0], &values[1], &values[2], &values[3]); err != nil {
			t.Fatal(err)
		}
		return values
	}
	before := readEvidence()
	serve(request(http.MethodPost, "/api/v1/devices/"+erasedID+"/erase", `{"confirmDeviceName":"`+name+`"}`, ""), http.StatusOK)
	var purged bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM audit_events WHERE event_type='device.erased' AND subject_id=$1)
		AND NOT EXISTS (SELECT 1 FROM operation_targets WHERE operation_id=$2 AND endpoint_id=$1)`, erasedID, created.OperationID).Scan(&purged); err != nil || !purged {
		t.Fatalf("erasure did not remove the target row and record the audit fact: %v", err)
	}
	read := decode(serve(request(http.MethodGet, readPath, "", ""), http.StatusOK))
	if len(read.Targets) != 1 || !reflect.DeepEqual(read.Targets[0], survivorBefore) {
		t.Fatal("the ordinary read did not preserve exactly the surviving target history")
	}
	export := request(http.MethodGet, path, "", "")
	export.Header.Set("Accept", "text/csv")
	export.Header.Set("BrewMDM-Export-Columns", "operationId,targetCounts.queued,targetCounts.targetAuthorityRevoked")
	rows, err := csv.NewReader(serve(export, http.StatusOK).Body).ReadAll()
	if err != nil || !reflect.DeepEqual(rows, [][]string{{"operationId", "targetCounts.queued", "targetCounts.targetAuthorityRevoked"}, {created.OperationID, "1", "0"}}) {
		t.Fatalf("operation export did not preserve just the surviving target count: %v, %v", rows, err)
	}

	w := replay()
	if strings.Contains(w.Body.String(), erasedID) {
		t.Fatal("shared operation replay disclosed the erased target")
	}
	replayed := decode(w)
	if replayed.OperationID != created.OperationID || replayed.TargetSnapshotDigest != created.TargetSnapshotDigest || len(replayed.Targets) != 1 || replayed.Targets[0].EndpointID != survivorID || replayed.TargetCounts.Queued != 1 {
		t.Fatal("shared operation replay did not preserve the original request and exactly the surviving target")
	}
	if readEvidence() != before {
		t.Fatal("erasure or replay changed the request, surviving target, create receipt or original audit event")
	}
}
