package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
)

func TestAuditTimelineAllEventNamesCursorContinuationPostgres(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startQ1SchemaHarness(t)
	actor := uuid.NewString()
	at := time.Date(2026, 9, 29, 12, 0, 0, 123456000, time.UTC)
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES($1,'active',$2) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, actor, at); err != nil {
		t.Fatal(err)
	}
	eventName := "device.enrollment.preauthorization.mint-refused"
	// Tied timestamps also exercise the ID tie-breaker rather than only time ordering.
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type,actor_user_id,occurred_at,data) SELECT $1,$2::uuid,$3::timestamptz,'{"schemaVersion":1,"reason":"authority-refused"}'::jsonb FROM generate_series(1,101)`, eventName, actor, at); err != nil {
		t.Fatal(err)
	}
	service, err := auditexport.NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := MountAuditExportRoutes(router, &AuditExportRoutesConfig{Sessions: &auditExportSessionStub{}, Service: service, ExpectedOrigin: "https://console.example.test"}); err != nil {
		t.Fatal(err)
	}
	filters := url.Values{"eventNames": {strings.Join(audit.KnownFoundationEventNames(), ",")}, "actor": {actor}, "q": {eventName}}
	get := func(values url.Values, want int) auditexport.TimelinePage {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, "/api/v1/audit-events/timeline?"+values.Encode(), nil)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		request.Header.Set("X-CSRF-Token", "test-csrf-token")
		request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: "test-csrf-token", Path: "/", Secure: true, SameSite: http.SameSiteStrictMode}) // #nosec G124 -- intentional double-submit cookie.
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != want {
			t.Fatalf("timeline cursor length=%d: HTTP %d, want %d; %s", len(values.Get("cursor")), response.Code, want, response.Body.String())
		}
		var page auditexport.TimelinePage
		if want == http.StatusOK && json.Unmarshal(response.Body.Bytes(), &page) != nil {
			t.Fatal("invalid timeline JSON")
		}
		return page
	}
	first := get(filters, http.StatusOK)
	t.Logf("admitted event names=%d continuation bytes=%d", len(audit.KnownFoundationEventNames()), len(first.NextCursor))
	if len(first.Items) != 50 || !first.HasMore || first.NextCursor == "" || first.WindowTruncated {
		t.Fatalf("first page = %+v", first)
	}
	// A concurrent newer event must not enter the frozen raw window.
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type,actor_user_id,occurred_at,data) VALUES ($1,$2,$3,'{"schemaVersion":1,"reason":"authority-refused"}'::jsonb)`, eventName, actor, at.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	page := first
	var previous *auditexport.TimelineEvent
	for {
		for _, item := range page.Items {
			if seen[item.ID] {
				t.Fatalf("duplicate event %s", item.ID)
			}
			if previous != nil && (item.OccurredAt.After(previous.OccurredAt) || (item.OccurredAt.Equal(previous.OccurredAt) && item.ID >= previous.ID)) {
				t.Fatal("keyset order is not strictly descending")
			}
			if !item.OccurredAt.Equal(at) {
				t.Fatal("new event entered anchored window")
			}
			seen[item.ID] = true
			previousItem := item
			previous = &previousItem
		}
		if !page.HasMore {
			break
		}
		filters.Set("cursor", page.NextCursor)
		page = get(filters, http.StatusOK)
	}
	if len(seen) != 101 || page.NextCursor != "" {
		t.Fatalf("visited %d events, final cursor=%q", len(seen), page.NextCursor)
	}
	filters.Set("cursor", first.WindowToken)
	replay := get(filters, http.StatusOK)
	if replay.WindowToken != first.WindowToken || len(replay.Items) != len(first.Items) {
		t.Fatal("page-one replay moved window")
	}
	for i := range first.Items {
		if replay.Items[i].ID != first.Items[i].ID {
			t.Fatal("page-one replay changed items")
		}
	}
	for _, changed := range []struct{ key, value string }{{"category", "device"}, {"actor", uuid.NewString()}, {"q", "enrollment"}, {"eventNames", eventName}} {
		different := url.Values{}
		for key, values := range filters {
			different[key] = append([]string(nil), values...)
		}
		different.Set(changed.key, changed.value)
		get(different, http.StatusBadRequest)
	}
	// Even no-match windows must mint usable tokens for the maximum category and
	// search bounds. JSON escaping must not enlarge the signed wire claims.
	worst := url.Values{"category": {strings.Repeat("a", 64)}, "actor": {actor}, "q": {strings.Repeat("\x00", 100)}, "eventNames": {strings.Join(audit.KnownFoundationEventNames(), ",")}}
	bounded := get(worst, http.StatusOK)
	if bounded.WindowToken == "" || len(bounded.WindowToken) > 615 || len(bounded.Items) != 0 {
		t.Fatalf("worst-case no-match window = %+v", bounded)
	}
	worst.Set("cursor", bounded.WindowToken)
	get(worst, http.StatusOK)
}
