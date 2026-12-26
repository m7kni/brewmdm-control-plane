package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

func TestMDMCommandHistoryHTTP(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	pool := startMDMDeclarationSyncHarness(t).ApplicationPool()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	user, session := uuid.New(), uuid.New()
	token := profileRemovalHTTPDigest("brewmdm.session-token/v1", bytes.Repeat([]byte{0x41}, 32))
	csrf := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", bytes.Repeat([]byte{0x42}, 32))
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'auditor',false FROM person`, user)
	exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,now(),now(),now()+interval '1 hour',now()+interval '1 hour')`, session, user, token[:], csrf[:])
	testdb.SignIn(ctx, t, pool, session)
	seedEnrolment := func(channel string) uuid.UUID {
		t.Helper()
		id := uuid.New()
		exec(`INSERT INTO mdm_devices(device_channel_id) VALUES($1)`, channel)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,'synthetic-topic','synthetic-magic','aa',1)`, id, channel)
		return id
	}
	id, neighbour := seedEnrolment("synthetic-history-channel"), seedEnrolment("synthetic-neighbour-channel")
	queued := time.Date(2025, 2, 3, 14, 0, 0, 0, time.UTC)
	type fixture struct {
		queueState, parkReason, status, want string
		expired                              bool
	}
	fixtures := []fixture{
		{queueState: "queued", want: "queued"},
		{queueState: "in_flight", status: "NotNow", want: "sent"},
		{queueState: "acknowledged", status: "Acknowledged", want: "acknowledged", expired: true},
		{queueState: "queued", status: "NotNow", want: "deferred"},
		{queueState: "cancelled", status: "NotNow", expired: true, want: "cancelled"},
		{queueState: "parked", parkReason: "secret-unavailable", want: "parked"},
		{queueState: "parked", parkReason: "expired", expired: true, want: "expired"},
		{queueState: "queued", expired: true, want: "expired"},
		{queueState: "failed", status: "Error", expired: true, want: "failed"},
	}
	seedCommand := func(enrolment uuid.UUID, position int, item fixture) string {
		t.Helper()
		command, queue, wire := uuid.New(), uuid.New(), uuid.NewString()
		expires := time.Now().Add(time.Hour)
		if item.expired {
			expires = time.Now().Add(-time.Hour)
		}
		body, err := plist.Marshal(map[string]any{
			"CommandUUID": wire,
			"Command":     map[string]any{"RequestType": "DeviceLock", "Message": "synthetic-private-command-body"},
		})
		if err != nil {
			t.Fatal(err)
		}
		exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'DeviceLock',$3,$4)`, command, wire, body, expires)
		exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state,created_at,parked_at,park_reason) VALUES($1,$2,$3,$4,$5,$6,CASE WHEN $5='parked' THEN now() END,NULLIF($7,''))`, queue, enrolment, command, position, item.queueState, queued.Add(time.Duration(position)*time.Minute), item.parkReason)
		if item.status != "" {
			raw, err := plist.Marshal(map[string]any{"Status": item.status, "ErrorChain": []map[string]any{{"ErrorCode": 12078, "ErrorDomain": "MCMDMErrorDomain", "LocalizedDescription": "synthetic-private-error-echo", "PIN": "synthetic-private-pin"}}})
			if err != nil {
				t.Fatal(err)
			}
			exec(`INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload) VALUES($1,$2,$3,$4,$5)`, queue, enrolment, command, item.status, raw)
		}
		return wire
	}
	var ids []string
	for i, item := range fixtures {
		ids = append(ids, seedCommand(id, i+1, item))
	}
	// The queue allows only one in-flight row per enrolment, even if it has expired.
	expiredInFlight := fixture{queueState: "in_flight", expired: true, want: "expired"}
	other := seedCommand(neighbour, 1, expiredInFlight)
	service, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	limits.PageItems = 3
	router := chi.NewRouter()
	if err := MountMDMDeviceRoutes(router, MDMDeviceRoutesConfig{Sessions: auth.NewStore(pool), Service: service, ExpectedOrigin: "https://console.example.test", ResponseBytes: limits.ResponseBytes, Limits: limits}); err != nil {
		t.Fatal(err)
	}
	path := func(enrolment uuid.UUID) string { return "/api/v1/mdm/enrolments/" + enrolment.String() + "/commands" }
	get := func(url string, presentCSRF bool) *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		request := mdmDeviceRouteRequest(http.MethodGet, url)
		if !presentCSRF {
			request.Header.Del("X-CSRF-Token")
		}
		router.ServeHTTP(response, request)
		return response
	}
	type row struct {
		CommandUUID string `json:"commandUuid"`
		RequestType string
		QueuedAt    time.Time
		State       string
		Failure     *struct {
			Code   *string
			Reason string
		}
	}
	read := func(enrolment uuid.UUID, query string) ([]row, *string) {
		t.Helper()
		res := get(path(enrolment)+query, true)
		if res.Code != http.StatusOK || res.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("command history = %d, want 200 no-store", res.Code)
		}
		body := res.Body.String()
		if strings.Contains(body, "synthetic-private") || (enrolment != neighbour && strings.Contains(body, other)) {
			t.Fatal("command history disclosed private or neighbouring evidence")
		}
		var page struct {
			Commands   []row
			NextCursor *string
		}
		if err := json.Unmarshal(res.Body.Bytes(), &page); err != nil || page.Commands == nil {
			t.Fatalf("invalid command history envelope: %v", err)
		}
		return page.Commands, page.NextCursor
	}
	first, afterFirst := read(id, "")
	if len(first) != 3 || afterFirst == nil {
		t.Fatal("history did not respect page size")
	}
	second, afterSecond := read(id, "?cursor="+*afterFirst)
	if len(second) != 3 || afterSecond == nil {
		t.Fatal("history did not continue")
	}
	third, afterThird := read(id, "?cursor="+*afterSecond)
	all := slices.Concat(first, second, third)
	if len(all) != len(ids) || afterThird != nil {
		t.Fatal("history lost or duplicated commands")
	}
	for i, item := range all {
		j := len(ids) - 1 - i
		if item.CommandUUID != ids[j] || item.RequestType != "DeviceLock" || item.State != fixtures[j].want || !item.QueuedAt.Equal(queued.Add(time.Duration(j+1)*time.Minute)) {
			t.Fatalf("history row %d did not preserve command identity, state or queue time: %+v", i, item)
		}
	}
	if failure := first[0].Failure; failure == nil || failure.Code == nil || *failure.Code != "12078" || !strings.Contains(failure.Reason, "Lost Mode") {
		t.Fatal("device failure lost its code or safe reason")
	}
	one, cursor := read(id, "?commandUuid="+ids[0])
	if len(one) != 1 || one[0].CommandUUID != ids[0] || cursor != nil {
		t.Fatal("receipt lookup did not resolve its exact row outside the first page")
	}
	if rows, _ := read(id, "?commandUuid="+other); len(rows) != 0 {
		t.Fatal("lookup escaped enrolment scope")
	}
	rows, cursor := read(neighbour, "")
	if len(rows) != 1 || cursor != nil {
		t.Fatalf("neighbour history = %d commands, cursor %v; want one command and no cursor", len(rows), cursor)
	}
	if item := rows[0]; item.CommandUUID != other || item.RequestType != "DeviceLock" || item.State != expiredInFlight.want || !item.QueuedAt.Equal(queued.Add(time.Minute)) {
		t.Fatalf("neighbour history did not preserve expired in-flight command identity, state or queue time: %+v", item)
	}
	for _, probe := range []struct {
		url  string
		csrf bool
		want int
	}{
		{path(id), false, http.StatusUnauthorized},
		{path(uuid.New()), true, http.StatusNotFound},
		{path(id) + "?cursor=bad", true, http.StatusBadRequest},
		{path(id) + "?commandUuid=" + ids[0] + "&cursor=" + *afterFirst, true, http.StatusBadRequest},
	} {
		if got := get(probe.url, probe.csrf).Code; got != probe.want {
			t.Fatalf("command history refusal = %d, want %d", got, probe.want)
		}
	}
	exec(`UPDATE users SET state='disabled' WHERE id=$1`, user)
	if got := get(path(id), true).Code; got != http.StatusUnauthorized && got != http.StatusForbidden {
		t.Fatalf("disabled reader got HTTP %d", got)
	}
}
