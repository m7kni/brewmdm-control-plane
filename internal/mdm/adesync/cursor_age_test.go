package adesync

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"
)

// BMC-0180 AC3: a checkpoint is resumed incrementally only while younger
// than seven days. At seven days, long past it, from a future-dated
// observation, or with no cursor, sync recovers automatically through one
// full fetch that replaces the checkpoint.
func TestSyncCursorAgeChoosesIncrementalOrAutomaticFullFetch(t *testing.T) {
	week := 7 * 24 * time.Hour
	for _, tc := range []struct {
		name        string
		cursor      Cursor
		incremental bool
	}{
		{"one nanosecond inside seven days", Cursor{"AGED", fixtureNow.Add(-week + time.Nanosecond)}, true},
		{"exactly seven days", Cursor{"AGED", fixtureNow.Add(-week)}, false},
		{"one nanosecond past seven days", Cursor{"AGED", fixtureNow.Add(-week - time.Nanosecond)}, false},
		{"thirty days stale", Cursor{"AGED", fixtureNow.Add(-30 * 24 * time.Hour)}, false},
		{"future-dated observation", Cursor{"AGED", fixtureNow.Add(time.Hour)}, false},
		{"no checkpoint", Cursor{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &memoryStore{cursor: tc.cursor}
			calls := []string{}
			s := service(t, m, func(r *http.Request) (*http.Response, error) {
				raw, _ := io.ReadAll(r.Body)
				var input struct {
					Cursor string `json:"cursor"`
				}
				_ = json.Unmarshal(raw, &input)
				calls = append(calls, r.URL.Path+":"+input.Cursor)
				if r.URL.Path == "/devices/sync" {
					return reply(200, page("RECOVERED", false, `{"serial_number":"A","op_type":"modified","op_date":"2030-01-01T00:00:00Z"}`)), nil
				}
				return reply(200, page("RECOVERED", false, `{"serial_number":"A"}`)), nil
			})
			if err := s.Sync(context.Background()); err != nil {
				t.Fatal(err)
			}
			want := "/server/devices:"
			resets := 1
			if tc.incremental {
				want = "/devices/sync:AGED"
				resets = 0
			}
			if len(calls) != 1 || calls[0] != want {
				t.Fatalf("calls=%v, want [%s]", calls, want)
			}
			if m.cursor.Value != "RECOVERED" || m.commits != 1 || m.resets != resets {
				t.Fatalf("checkpoint=%q commits=%d resets=%d, want RECOVERED/1/%d", m.cursor.Value, m.commits, m.resets, resets)
			}
		})
	}
}
