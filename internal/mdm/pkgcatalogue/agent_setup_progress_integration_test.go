package pkgcatalogue_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/setupprogress"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

type setupProgressReady struct{}

func (setupProgressReady) Ready(context.Context) error { return nil }

func TestAgentSetupProgressReadsOnlyTheCurrentEnrolledMac(t *testing.T) {
	t.Parallel()
	f := newSetupFixture(t)
	first, second := f.mac(t, 8191), f.mac(t, 8191)
	_, firstDevice := f.silentMac(t, first)
	_, secondDevice := f.silentMac(t, second)
	assign(t, f.deliveryFixture, "enrolment", first, pkgcatalogue.PolicyFixed, f.first.ID)
	f.reconcile(t)
	f.answerInventory(t, first, apps(tool("1.2.3")))

	base, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion: "test", Ready: setupProgressReady{},
		MDMSetupProgress: &httpapi.MDMSetupProgressRoutesConfig{
			Sessions: auth.NewStore(f.h.ApplicationPool()), Service: f.setup, AgentService: f.setup,
			ExpectedOrigin: "https://console.example.test", ResponseBytes: 65536,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://device.example.test"
	router, err := httpapi.ComposeDeviceHostGate(base, origin, origin)
	if err != nil {
		t.Fatal(err)
	}
	read := func(device uuid.UUID, suffix string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, origin+"/agent/v1/setup-progress"+suffix, nil)
		if device != uuid.Nil {
			secret := selfServiceFixtureSecret(device)
			request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(secret[:]))
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	readTasks := func(device uuid.UUID) []map[string]json.RawMessage {
		t.Helper()
		response := read(device, "")
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("device read = %d, cache %q, body %s", response.Code, response.Header().Get("Cache-Control"), response.Body)
		}
		var body map[string]json.RawMessage
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(slices.Sorted(maps.Keys(body)), []string{"readAt", "tasks"}) {
			t.Fatalf("unexpected setup progress fields: %s", response.Body)
		}
		var readAt time.Time
		if err := json.Unmarshal(body["readAt"], &readAt); err != nil || readAt.IsZero() {
			t.Fatalf("invalid readAt: %s", body["readAt"])
		}
		var rows []map[string]json.RawMessage
		if err := json.Unmarshal(body["tasks"], &rows); err != nil || len(rows) != len(setupprogress.TaskNames()) {
			t.Fatalf("invalid rows: %s", body["tasks"])
		}
		for i, name := range setupprogress.TaskNames() {
			row := rows[i]
			if !slices.Equal(slices.Sorted(maps.Keys(row)), []string{"evidencedAt", "nextStep", "software", "state", "task"}) || string(row["task"]) != `"`+name+`"` {
				t.Fatalf("unexpected %s row: %v", name, row)
			}
		}
		return rows
	}

	// Compare the device response with the existing console read for this Mac.
	rows := readTasks(firstDevice)
	console, tasks := f.read(t, first)
	for i, task := range console.Tasks {
		var at *time.Time
		row := rows[i]
		if err := json.Unmarshal(row["evidencedAt"], &at); err != nil || !reflect.DeepEqual(at, task.EvidencedAt) ||
			string(row["state"]) != `"`+task.State+`"` || string(row["nextStep"]) != `"`+task.NextStep+`"` {
			t.Fatalf("device row %s differs from its console state, step or evidence: %v", task.Task, row)
		}
	}
	software := rows[3]
	var item map[string]json.RawMessage
	if err := json.Unmarshal(software["software"], &item); err != nil || !slices.Equal(slices.Sorted(maps.Keys(item)), []string{"expectedVersion", "name", "observedVersion"}) ||
		string(software["state"]) != `"done"` || tasks[setupprogress.TaskSoftware].EvidencedAt == nil ||
		string(item["name"]) != `"`+toolItem.DisplayName+`"` || string(item["expectedVersion"]) != `"1.2.3"` || string(item["observedVersion"]) != `"1.2.3"` {
		t.Fatalf("wrong device software projection: %s", software["software"])
	}
	if other := readTasks(secondDevice)[3]; string(other["state"]) != `"not-required"` || string(other["software"]) != "null" {
		t.Fatalf("unassigned Mac read different software: %v", other)
	}

	refused := func(response *httptest.ResponseRecorder, status int) {
		t.Helper()
		if response.Code != status || response.Header().Get("Cache-Control") != "no-store" || strings.Contains(response.Body.String(), `"tasks"`) {
			t.Fatalf("refusal = %d (%s), want %d without setup tasks", response.Code, response.Body, status)
		}
	}
	refused(read(uuid.Nil, ""), http.StatusUnauthorized)
	refused(read(uuid.New(), ""), http.StatusUnauthorized)
	refused(read(secondDevice, "?deviceId="+firstDevice.String()), http.StatusBadRequest)

	// The same credential cannot choose between two matches or read without one.
	f.exec(t, `UPDATE mdm_agent_device_correlations SET agent_device_id=$1 WHERE agent_device_id=$2`, firstDevice, secondDevice)
	refused(read(firstDevice, ""), http.StatusNotFound)
	refused(read(secondDevice, ""), http.StatusNotFound)
	f.exec(t, `UPDATE mdm_agent_device_correlations SET agent_device_id=$2 WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, second, secondDevice)

	// The MDM Authenticate after a wipe starts a new generation. Even a
	// still-live pre-wipe bearer cannot read once that Mac enrols again.
	f.exec(t, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, first)
	// Use the inactive row shape written by retirement: checkout, token
	// removal and the tally reset are one transition.
	f.exec(t, `UPDATE mdm_enrolments SET enabled=false, checked_out=true, token_update_tally=0,
 topic=NULL, push_magic=NULL, token_hex=NULL, updated_at=clock_timestamp() WHERE id=$1`, first)
	refused(read(firstDevice, ""), http.StatusNotFound)
	f.exec(t, `DELETE FROM mdm_enrolment_queue WHERE enrolment_id=$1`, first)
	f.exec(t, `DELETE FROM mdm_issued_access_rights WHERE enrolment_id=$1`, first)
	f.exec(t, `UPDATE mdm_enrolments SET enabled=true, checked_out=false, token_update_tally=1,
 topic='topic', push_magic='magic', token_hex='bb', last_seen_at=clock_timestamp(), updated_at=clock_timestamp() WHERE id=$1`, first)
	f.exec(t, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, first)
	refused(read(firstDevice, ""), http.StatusUnauthorized)

	// A fresh device enrolment and session get the new generation's evidence.
	f.exec(t, `DELETE FROM mdm_agent_device_correlations WHERE agent_device_id=$1`, firstDevice)
	replacementDigest, replacement := f.silentMac(t, first)
	if current := readTasks(replacement)[3]; string(current["state"]) != `"waiting"` {
		t.Fatalf("fresh session received old completed software: %v", current)
	}
	f.exec(t, `UPDATE device_sessions SET status='revoked', revoked_at=clock_timestamp() WHERE token_digest=$1`, replacementDigest)
	refused(read(replacement, ""), http.StatusUnauthorized)
}

func TestAgentSetupProgressReadIsLockFreeUnderConcurrentSessionUpdates(t *testing.T) {
	t.Parallel()
	f := newSetupFixture(t)
	e := f.mac(t, 8191)
	digest, device := f.silentMac(t, e)

	updater, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = updater.Rollback(context.Background()) }()
	if _, err := updater.Exec(f.ctx, `UPDATE device_sessions SET last_seen_at=last_seen_at+interval '1 second' WHERE device_id=$1`, device); err != nil {
		t.Fatal(err)
	}
	if _, err := updater.Exec(f.ctx, `SELECT 1 FROM managed_endpoints WHERE id=$1 FOR UPDATE`, device); err != nil {
		t.Fatal(err)
	}

	readCtx, cancel := context.WithTimeout(f.ctx, 2*time.Second)
	defer cancel()
	progress, err := f.setup.ForAgentSession(readCtx, digest)
	if err != nil || len(progress.Tasks) != len(setupprogress.TaskNames()) {
		t.Fatalf("ForAgentSession while writer held locks = (%d tasks, %v), want lock-free read", len(progress.Tasks), err)
	}
	if err := updater.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.setup.ForAgentSession(f.ctx, digest); err != nil {
		t.Fatalf("ForAgentSession after commit = %v", err)
	}

	f.exec(t, `UPDATE device_sessions SET status='revoked', revoked_at=clock_timestamp() WHERE token_digest=$1`, digest)
	var logs bytes.Buffer
	logCtx := obs.WithLogger(f.ctx, slog.New(slog.NewJSONHandler(&logs, nil)))
	if _, err := f.setup.ForAgentSession(logCtx, digest); !errors.Is(err, setupprogress.ErrForbidden) {
		t.Fatalf("revoked session = %v, want ErrForbidden", err)
	}
	if strings.Contains(logs.String(), string(obs.EventTransactionFailed)) || logs.Len() != 0 {
		t.Fatalf("expected rollback logged store failure: %s", logs.String())
	}
}
