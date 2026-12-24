package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Exercise the real dispatcher and intent/readback store, with only the
// provider transport replaced. A sync failure must not replay the assignment.
func TestADEPostAssignmentReadbackOffline(t *testing.T) {
	h := testdb.StartEmpty(t)
	adeLifecycleCanonicalSchema(t, h)
	store, err := adesync.NewPostgresStore(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	assignments := 0
	var syncs []string
	fail, lag := false, false
	client, err := ade.NewClient(ade.ClientConfig{UserAgent: "BrewMDM offline assignment test", Now: func() time.Time { return time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC) }, Transport: lifecycleTransportFixture(func(r *http.Request) (*http.Response, error) {
		body := ""
		status := 200
		switch r.URL.Path {
		case "/session":
			body = `{"auth_session_token":"constructed-session"}`
		case "/profile":
			body = `{"profile_uuid":"profile"}`
		case "/profile/devices":
			assignments++
			body = `{"profile_uuid":"profile","devices":{"A":"SUCCESS"}}`
		case "/server/devices", "/devices/sync":
			syncs = append(syncs, r.URL.Path)
			body = `{"cursor":"cursor","fetched_until":"2030-01-01T00:00:00Z","more_to_follow":false,"devices":[{"serial_number":"A","profile_uuid":"profile","profile_status":"pushed","op_type":"modified","op_date":"2030-01-01T00:00:00Z"}]}`
			if lag {
				if r.URL.Path == "/devices/sync" {
					body = `{"cursor":"cursor","fetched_until":"2030-01-01T00:00:00Z","more_to_follow":false,"devices":[]}`
				} else {
					// The full snapshot still contains A, but does not confirm the assignment.
					body = `{"cursor":"cursor","fetched_until":"2030-01-01T00:00:00Z","more_to_follow":false,"devices":[{"serial_number":"A","profile_status":"empty"}]}`
				}
			}
			if fail {
				status = 403
				body = `{"error":"ACCESS_DENIED","private":"constructed-private-upstream"}`
			}
		default:
			t.Fatal("unexpected provider request")
		}
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})}, lifecycleTokenFixture{})
	if err != nil {
		t.Fatal(err)
	}
	defer client.ClearCredential()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	if err = client.BindCredential(ctx, ade.CredentialCoordinates{Reference: "constructed", Version: "v1"}); err != nil {
		t.Fatal(err)
	}
	service, err := adesync.New(client, store, adesync.Binding{ServerID: "server", CredentialVersion: "v1"}, "https://control.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	publisher, err := notification.NewPublisher(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	reporter, err := adesync.NewScheduleRunner(h.ApplicationPool(), publisher)
	if err != nil {
		t.Fatal(err)
	}
	service.WithFailureReporter(reporter)
	if err = service.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = service.Define(ctx, adesync.Target{Platform: "macos", Major: 27}, ade.ProfileDefinition{ProfileName: "Offline profile", IsMDMRemovable: true}); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"current", "lagging", "failed"} {
		t.Run(mode, func(t *testing.T) {
			fail = mode == "failed"
			lag = mode == "lagging"
			beforeAssign, beforeSync := assignments, len(syncs)
			var output bytes.Buffer
			if err := executeADELifecycle(ctx, service, []string{"assign-profile", "profile", "A"}, &output); err != nil {
				t.Fatalf("committed assignment recast as failure: %v", err)
			}
			var got struct {
				Results               map[string]int           `json:"results"`
				CurrentReadback       *adesync.ReadbackSummary `json:"current_readback"`
				ReadbackSyncSucceeded bool                     `json:"readback_sync_succeeded"`
			}
			if err := json.Unmarshal(output.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			wantSyncs := []string{"/devices/sync"}
			if lag {
				wantSyncs = append(wantSyncs, "/server/devices")
			}
			if assignments != beforeAssign+1 || !slices.Equal(syncs[beforeSync:], wantSyncs) {
				t.Fatalf("assignment/readback calls: assignment delta=%d syncs=%v, want one assignment and %v", assignments-beforeAssign, syncs[beforeSync:], wantSyncs)
			}
			if got.Results["SUCCESS"] != 1 || got.ReadbackSyncSucceeded == fail || got.CurrentReadback == nil {
				t.Fatalf("untruthful outcome: %s", output.String())
			}
			want := 0
			if mode == "current" {
				want = 1
			}
			if got.CurrentReadback.Current != want || got.CurrentReadback.NotCurrent != 1-want {
				t.Fatalf("readback predicate disagrees: %s", output.String())
			}
			if fail {
				var alarms int
				if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_ade_scheduled_syncs WHERE succeeded=false`).Scan(&alarms); err != nil || alarms != 1 {
					t.Fatalf("post-assignment sync did not retain failure alarm: alarms=%d err=%v", alarms, err)
				}
			}
			if strings.Contains(output.String(), "constructed-private") {
				t.Fatal("private provider error leaked")
			}
		})
	}
}
