package mdmreadsuite

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/go-chi/chi/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
)

func TestDashboardServesDailyFindingCoverage(t *testing.T) {
	t.Parallel()
	f := newAgentRouteFixture(t, "owner")
	pool := f.h.ApplicationPool()
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(f.ctx, `INSERT INTO daily_fleet_trends(day,metric,dimension,count,observed_at,completeness,reported_count)
		SELECT (observed_at AT TIME ZONE 'UTC')::date, metric, dimension, count, observed_at, completeness, reported_count
		FROM (VALUES
		  ('liveness','current',3,now() - interval '1 day',NULL,NULL::bigint),
		  ('vulnerabilities','open',NULL,now() - interval '2 days','missing',NULL),
		  ('vulnerabilities','open',NULL,now() - interval '3 days','partial',2),
		  ('vulnerabilities','open',NULL,now() - interval '4 days','partial',0),
		  ('vulnerabilities','open',0,now() - interval '5 days','complete',0),
		  ('vulnerabilities','open',9,now() - interval '6 days',NULL,NULL))
		  AS sample(metric,dimension,count,observed_at,completeness,reported_count)`); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := httpapi.MountOwnerDashboardRoutes(router, httpapi.OwnerDashboardRoutesConfig{
		Sessions: auth.NewStore(pool), Reads: ownerread.NewService(pool, limits.PageItems, limits.ResponseBytes),
		ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: limits.ResponseBytes,
	}); err != nil {
		t.Fatal(err)
	}
	f.router = router
	response := f.get("/api/v1/dashboard", nil)
	var payload struct {
		Liveness     json.RawMessage
		DailyHistory *struct {
			AsOf  string
			Items []struct {
				Day, Metric, Dimension, Completeness string
				Count, ReportedCount                 json.RawMessage
			}
		}
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &payload) != nil || payload.Liveness == nil {
		t.Fatalf("dashboard = %d %s; want current liveness", response.Code, response.Body)
	}
	if payload.DailyHistory == nil {
		t.Fatal("dashboard dropped daily history when a finding total was unknown")
	}
	want := []struct{ metric, dimension, completeness, count, reported string }{
		{"vulnerabilities", "open", "", "9", ""},
		{"vulnerabilities", "open", "complete", "0", "0"},
		{"vulnerabilities", "open", "partial", "null", "0"},
		{"vulnerabilities", "open", "partial", "null", "2"},
		{"vulnerabilities", "open", "missing", "null", ""},
		{"liveness", "current", "", "3", ""},
	}
	items := payload.DailyHistory.Items
	if len(items) != len(want) {
		t.Fatalf("daily history = %s; want %d observations", response.Body, len(want))
	}
	for i, item := range items {
		if item.Day >= payload.DailyHistory.AsOf || item.Metric != want[i].metric || item.Dimension != want[i].dimension ||
			item.Completeness != want[i].completeness || string(item.Count) != want[i].count || string(item.ReportedCount) != want[i].reported {
			t.Fatalf("daily history row %d = %+v; want %+v", i, item, want[i])
		}
	}
}
