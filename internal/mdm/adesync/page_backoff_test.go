package adesync

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

func TestADESyncBacksOffAndResumesSamePage(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
	}{
		{"throttled", http.StatusTooManyRequests},
		{"unavailable", http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &memoryStore{cursor: Cursor{"initial", fixtureNow}}
			calls := 0
			var waits []time.Duration
			s := service(t, m, func(r *http.Request) (*http.Response, error) {
				calls++
				var input struct{ Cursor string }
				if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
					t.Fatal(err)
				}
				if r.URL.Path != "/devices/sync" {
					t.Fatalf("wrong endpoint: %s", r.URL.Path)
				}
				switch calls {
				case 1:
					if input.Cursor != "initial" {
						t.Fatal("first page missed saved cursor")
					}
					return reply(200, page("continuation", true, `{"serial_number":"FIRST","op_type":"added","op_date":"2030-01-01T00:00:00Z"}`)), nil
				case 2:
					if input.Cursor != "continuation" || len(waits) != 0 {
						t.Fatal("continuation incorrectly delayed or cursor lost")
					}
					response := reply(tc.status, `{}`)
					response.Header.Set("Retry-After", "4")
					return response, nil
				case 3:
					if input.Cursor != "continuation" || len(waits) != 1 || waits[0] < 4*time.Second || waits[0] > 5*time.Second {
						t.Fatal("retry missed the continuation cursor or did not respect Retry-After")
					}
					return reply(200, page("complete", false, `{"serial_number":"SECOND","op_type":"added","op_date":"2030-01-01T00:00:00Z"}`)), nil
				default:
					t.Fatal("unexpected extra page")
					return nil, nil
				}
			})
			s.wait = func(_ context.Context, delay time.Duration) error { waits = append(waits, delay); return nil }
			if err := s.Sync(t.Context()); err != nil {
				t.Fatal(err)
			}
			if m.commits != 1 || m.cursor.Value != "complete" || len(m.records) != 2 || m.records[0].SerialNumber != "FIRST" || m.records[1].SerialNumber != "SECOND" {
				t.Fatal("retried pages did not commit both devices and the final cursor exactly once")
			}
		})
	}
}
