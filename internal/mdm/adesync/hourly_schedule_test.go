package adesync

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
)

func TestADEScheduleHourlyRecordsNewAssignment(t *testing.T) {
	t.Parallel()
	h, store := database(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	publisher, err := notification.NewPublisher(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	runner, err := NewScheduleRunner(h.ApplicationPool(), publisher)
	if err != nil {
		t.Fatal(err)
	}
	var clock time.Time
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&clock); err != nil {
		t.Fatal(err)
	}
	runner.now = func(context.Context, pgx.Tx) (time.Time, error) { return clock, nil }
	binding := Binding{"server", "v1"}
	client := wireClient(t, func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/server/devices":
			return reply(200, page("baseline", false, "")), nil
		case "/devices/sync":
			return reply(200, page("incremental", false, `{"serial_number":"NEW-ASSIGNMENT","model":"fixture","op_type":"added","op_date":"2030-01-01T00:00:00Z"}`)), nil
		default:
			t.Fatalf("unexpected sync endpoint %s", r.URL.Path)
			return nil, nil
		}
	})
	service, err := New(client, store, binding, "https://control.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	service.now = func() time.Time { return fixtureNow }
	if ran, err := runner.RunDue(ctx, binding, service.SyncWithSummary); !ran || err != nil {
		t.Fatalf("initial full fetch: ran=%t err=%v", ran, err)
	}
	// Simulate a server upgrading with a daily appointment already persisted.
	if _, err = h.ApplicationPool().Exec(ctx, `UPDATE mdm_ade_sync_schedule SET next_due_at=$1 WHERE server_id=$2`, clock.Add(24*time.Hour), binding.ServerID); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(59 * time.Minute)
	if ran, err := runner.RunDue(ctx, binding, service.SyncWithSummary); ran || err != nil {
		t.Fatalf("poll before one hour: ran=%t err=%v", ran, err)
	}
	clock = clock.Add(time.Minute)
	if ran, err := runner.RunDue(ctx, binding, service.SyncWithSummary); !ran || err != nil {
		t.Fatalf("poll at one hour: ran=%t err=%v", ran, err)
	}
	var model string
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT document->>'model' FROM mdm_ade_devices WHERE server_id=$1 AND serial_number='NEW-ASSIGNMENT' AND NOT deleted`, binding.ServerID).Scan(&model); err != nil || model != "fixture" {
		t.Fatalf("incremental assignment not recorded: model=%q err=%v", model, err)
	}
}
