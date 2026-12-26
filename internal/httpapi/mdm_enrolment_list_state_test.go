package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The MDM enrolment list is the console's only entry to an enrolment detail.
// It used to list active rows only, so a disabled, checked-out or retired
// enrolment had no list entry. This drives the production handler and service
// over a real database for every state value.
func TestMDMEnrolmentListStateFilterHTTP(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	h := startMDMDeclarationSyncHarness(t)
	user, sid := uuid.New(), uuid.New()
	token := profileRemovalHTTPDigest("brewmdm.session-token/v1", bytes.Repeat([]byte{0x41}, 32))
	csrf := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", bytes.Repeat([]byte{0x42}, 32))
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.ApplicationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, user)
	exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, sid, user, token[:], csrf[:])
	testdb.SignIn(ctx, t, h.MigrationPool(), sid)

	// One row per state the list can report, plus the rows that must stay out
	// of every state: a verified device and a user channel. The last
	// two states check precedence: a retired row stays retired even when it is
	// also checked out, and a checked-out row stays checked-out even when
	// it is still enabled.
	const (
		active          = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1"
		disabled        = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2"
		checkedOut      = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3"
		checkedOutLive  = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa4"
		retired         = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa5"
		retiredOut      = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa6"
		correlatedOut   = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa7"
		userChannelOut  = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa8"
		correlatedAgent = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1"
	)
	type seed struct {
		id                     string
		enabled, checkedOut    bool
		wantState, channelUser string
	}
	seeds := []seed{
		{id: active, enabled: true, wantState: "active"},
		{id: disabled, wantState: "disabled"},
		{id: checkedOut, checkedOut: true, wantState: "checked-out"},
		{id: checkedOutLive, enabled: true, checkedOut: true, wantState: "checked-out"},
		{id: retired, wantState: "retired"},
		{id: retiredOut, checkedOut: true, wantState: "retired"},
		{id: correlatedOut, checkedOut: true},
		{id: userChannelOut, checkedOut: true, channelUser: "state-user"},
	}
	wantStates := map[string]string{}
	for index, item := range seeds {
		channel := fmt.Sprintf("state-channel-%d", index)
		exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,serial_number) VALUES($1,'ios','iPhone','iOS','26.1','private-serial')`, channel)
		normalised, enrolmentType := channel, "device"
		if item.channelUser != "" {
			exec(`INSERT INTO mdm_users(user_channel_id,device_channel_id) VALUES($1,$2)`, item.channelUser, channel)
			normalised, enrolmentType = channel+":"+item.channelUser, "user"
		}
		var userChannel any
		if item.channelUser != "" {
			userChannel = item.channelUser
		}
		topic, tally := any(nil), 0
		if item.enabled {
			topic, tally = "private-topic", 1
		}
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,user_channel_id,enrolment_type,enabled,checked_out,supervised,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$3,$4,$5,$6,$7,false,$8,$9,$10,$11)`,
			item.id, normalised, channel, userChannel, enrolmentType, item.enabled, item.checkedOut, topic, nullIf(item.enabled, "private-magic"), nullIf(item.enabled, "aa"), tally)
		if item.wantState != "" {
			wantStates[item.id] = item.wantState
		}
	}
	for index, id := range []string{retired, retiredOut} {
		receipt := uuid.New()
		digest := bytes.Repeat([]byte{byte(index + 1)}, 32)
		exec(`INSERT INTO mdm_enrolment_retirement_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,target_enrolment_id,device_channel_id,retired_at,enrolment_count,identity_count,lineage_count,parked_command_count) VALUES($1,$2,$3,$2,$4,(SELECT device_channel_id FROM mdm_enrolments WHERE id=$4),clock_timestamp(),1,1,1,0)`, receipt, digest, user, id)
		exec(`INSERT INTO mdm_retirement_enrolments(retirement_id,enrolment_id) VALUES($1,$2)`, receipt, id)
	}
	evidence := []byte(`{"basis":"complete-current-tuple","tuple":"complete"}`)
	evidenceDigest := sha256.Sum256(evidence)
	exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'state test agent','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, correlatedAgent, user)
	exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,'state-channel-6',$2,'verified','verified',$3,$4,clock_timestamp())`, uuid.New(), correlatedAgent, evidence, evidenceDigest[:])

	service, err := deviceread.NewService(h.ApplicationPool(), deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	service.WithEnrolmentRuntime(true, true)
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := MountMDMDeviceRoutes(router, MDMDeviceRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool()), Service: service, ExpectedOrigin: "https://console.example.test", ResponseBytes: limits.ResponseBytes, Limits: limits}); err != nil {
		t.Fatal(err)
	}
	list := func(target string) (int, deviceread.EnrolmentPage) {
		t.Helper()
		response := httptest.NewRecorder()
		router.ServeHTTP(response, mdmDeviceRouteRequest(http.MethodGet, target))
		var page deviceread.EnrolmentPage
		if response.Code == http.StatusOK {
			if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil {
				t.Fatalf("%s: %v %s", target, err, response.Body)
			}
		}
		return response.Code, page
	}
	ids := func(page deviceread.EnrolmentPage) []string {
		out := []string{}
		for _, item := range page.Enrolments {
			out = append(out, item.EnrolmentID)
		}
		sort.Strings(out)
		return out
	}
	for _, test := range []struct {
		name, target string
		want         []string
	}{
		{"absent parameter is the unchanged active list", "/api/v1/mdm/enrolments", []string{active}},
		{"explicit active", "/api/v1/mdm/enrolments?state=active", []string{active}},
		{"disabled", "/api/v1/mdm/enrolments?state=disabled", []string{disabled}},
		{"checked-out includes an enabled checked-out row", "/api/v1/mdm/enrolments?state=checked-out", []string{checkedOut, checkedOutLive}},
		{"retired includes a retired checked-out row", "/api/v1/mdm/enrolments?state=retired", []string{retired, retiredOut}},
		{"all is every uncorrelated device-channel enrolment", "/api/v1/mdm/enrolments?state=all", []string{active, disabled, checkedOut, checkedOutLive, retired, retiredOut}},
	} {
		code, page := list(test.target)
		if code != http.StatusOK || !reflect.DeepEqual(ids(page), test.want) || page.NextCursor != nil {
			t.Errorf("%s: %s status=%d ids=%v want %v next=%v", test.name, test.target, code, ids(page), test.want, page.NextCursor)
		}
		// A row is listed under exactly the state it reports.
		for _, item := range page.Enrolments {
			if want := wantStates[item.EnrolmentID]; item.State != want {
				t.Errorf("%s: %s reports %q, want %q", test.target, item.EnrolmentID, item.State, want)
			}
		}
	}

	for _, test := range []struct {
		query string
		want  []string
	}{
		{"state=all&search=AAA8", []string{}}, // user-channel identifier
		{"state=all&search=aaa7", []string{}}, // correlated out of this list
		{"state=all&search=aaa6", []string{retiredOut}},
		{"state=active&search=iPHONE", []string{active}},
		{"state=active&search=private-magic", []string{}},
		{"state=active&search=private-serial", []string{active}},
		{"state=active&search=%25", []string{}},
	} {
		code, page := list("/api/v1/mdm/enrolments?" + test.query)
		if code != http.StatusOK || !reflect.DeepEqual(ids(page), test.want) || page.NextCursor != nil {
			t.Errorf("search %s: status=%d ids=%v want %v next=%v", test.query, code, ids(page), test.want, page.NextCursor)
		}
	}

	// Pages keep the filter: the cursor is the last id and state repeats.
	pageLimits := limits
	pageLimits.PageItems = 2
	paged := chi.NewRouter()
	if err := MountMDMDeviceRoutes(paged, MDMDeviceRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool()), Service: service, ExpectedOrigin: "https://console.example.test", ResponseBytes: pageLimits.ResponseBytes, Limits: pageLimits}); err != nil {
		t.Fatal(err)
	}
	var walked []string
	cursor := ""
	for pages := 0; pages < 4; pages++ {
		target := "/api/v1/mdm/enrolments?state=all"
		if cursor != "" {
			target += "&cursor=" + cursor
		}
		response := httptest.NewRecorder()
		paged.ServeHTTP(response, mdmDeviceRouteRequest(http.MethodGet, target))
		var page deviceread.EnrolmentPage
		if err := json.Unmarshal(response.Body.Bytes(), &page); response.Code != http.StatusOK || err != nil {
			t.Fatalf("%s status=%d %s %v", target, response.Code, response.Body, err)
		}
		walked = append(walked, ids(page)...)
		if page.NextCursor == nil {
			break
		}
		cursor = *page.NextCursor
	}
	if want := []string{active, disabled, checkedOut, checkedOutLive, retired, retiredOut}; !reflect.DeepEqual(walked, want) {
		t.Errorf("paged all walked %v, want %v", walked, want)
	}

	// The set is closed: anything else is a 400, and so is a repeated or
	// foreign parameter, exactly as the list already refuses them.
	for _, target := range []string{
		"/api/v1/mdm/enrolments?state=",
		"/api/v1/mdm/enrolments?state=held",
		"/api/v1/mdm/enrolments?state=ACTIVE",
		"/api/v1/mdm/enrolments?state=active%20",
		"/api/v1/mdm/enrolments?state=all,active",
		"/api/v1/mdm/enrolments?state=active&state=all",
		"/api/v1/mdm/enrolments?state=all&other=1",
		"/api/v1/mdm/enrolments?state=all&cursor=",
		"/api/v1/mdm/enrolments?state=all&cursor=not-a-uuid",
		"/api/v1/mdm/enrolments?search=one&search=two",
		"/api/v1/mdm/enrolments?search=%00",
	} {
		if code, _ := list(target); code != http.StatusBadRequest {
			t.Errorf("%s status=%d, want 400", target, code)
		}
	}

	// Same browser header contracts as before, on a filtered request.
	for _, state := range []string{"active", "disabled", "checked-out", "all"} {
		target := "/api/v1/mdm/enrolments?state=" + state
		request := mdmDeviceRouteRequest(http.MethodGet, target)
		request.Header.Del("X-CSRF-Token")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Errorf("%s without CSRF status=%d, want 401", target, response.Code)
		}
		request = mdmDeviceRouteRequest(http.MethodGet, target)
		request.Header.Set("Sec-Fetch-Site", "cross-site")
		response = httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Errorf("%s cross-site status=%d, want 400", target, response.Code)
		}
		request = mdmDeviceRouteRequest(http.MethodGet, target)
		request.Header.Set("Content-Type", "application/json")
		response = httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Errorf("%s with a body header status=%d, want 400", target, response.Code)
		}
	}

	// A principal who no longer holds FleetRead is refused on every state,
	// including the states that expose rows the default list never showed.
	exec(`UPDATE users SET state='disabled' WHERE id=$1`, user)
	for _, state := range []string{"active", "disabled", "checked-out", "retired", "all"} {
		if code, _ := list("/api/v1/mdm/enrolments?state=" + state); code != http.StatusUnauthorized {
			t.Errorf("demoted principal state=%s status=%d, want 401", state, code)
		}
	}
	if _, err := service.Enrolments(ctx, auth.Session{ID: sid.String(), UserID: user.String(), Scope: "general"}, "", deviceread.EnrolmentListAll, limits); err == nil {
		t.Error("service listed every state for a disabled principal")
	}
	if _, err := service.Enrolments(ctx, auth.Session{ID: sid.String(), UserID: user.String(), Scope: "general"}, "", deviceread.EnrolmentListState("held"), limits); err == nil {
		t.Error("service accepted a state outside the closed set")
	}
}

func nullIf(set bool, value string) any {
	if !set {
		return nil
	}
	return value
}
