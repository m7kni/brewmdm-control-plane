package httpapi

import (
	"net/http"
	"testing"
)

// Queue closures lead the first page of each history. Neither a withdrawal
// nor the person joining a run creates a run result.
func TestScriptQueueClosuresOverHTTP(t *testing.T) {
	t.Parallel()
	f := newRootScriptFixture(t)
	request := f.runScript(t, 1, http.StatusCreated)
	f.ask(t, http.MethodPost, f.path("/archive"), map[string]any{}, http.StatusNoContent, nil)
	for _, path := range []string{f.path("/runs"), "/api/v1/devices/" + f.mac.id + "/script-runs"} {
		for _, query := range []string{"", "?failed=true", "?before=2026-12-13T10:00:00Z"} {
			var page struct {
				Items          []any
				ClosedRequests []struct {
					ID, DeviceID, ScriptID, ClosedReason, ClosedAt string
					ScriptRevision                                 int64
				}
			}
			f.ask(t, http.MethodGet, path+query, nil, http.StatusOK, &page)
			if len(page.Items) != 0 || page.ClosedRequests == nil {
				t.Fatalf("GET %s%s: want a queue history separate from results, got %+v", path, query, page)
			}
			if query != "" {
				if len(page.ClosedRequests) != 0 {
					t.Fatalf("GET %s%s: unexpected withdrawals", path, query)
				}
				continue
			}
			if len(page.ClosedRequests) != 1 {
				t.Fatalf("GET %s: want one withdrawal, got %+v", path, page)
			}
			got := page.ClosedRequests[0]
			if got.ID != request.ID || got.DeviceID != f.mac.id || got.ScriptID != f.script || got.ScriptRevision != 1 || got.ClosedReason != "archived" || got.ClosedAt == "" {
				t.Fatalf("GET %s: wrong withdrawal %+v", path, got)
			}
		}
	}
}
