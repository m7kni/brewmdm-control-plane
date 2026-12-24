package ownerread

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

func TestFleetTrendsBoundsHistoryAndFiltersVulnerabilities(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	harness := startAuthoritativeOwnerReadSchema(t)
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	fleetOnly := seedOwnerReadCustomRole(ctx, t, harness, owner, authz.FleetRead)
	// The composed migration must supply the history table and the application role's grants.
	service := newOwnerReadTestService(t, harness, 10)
	type observation struct {
		Metric string `json:"metric"`
		Count  int64  `json:"count"`
	}
	read := func(session auth.Session) *struct {
		AsOf  string        `json:"asOf"`
		Items []observation `json:"items"`
	} {
		t.Helper()
		dashboard, err := service.Dashboard(ctx, session)
		if err != nil || dashboard.Liveness == nil || dashboard.Liveness.Current != 0 {
			t.Fatalf("current dashboard = %#v, %v", dashboard, err)
		}
		wire, err := json.Marshal(dashboard)
		if err != nil {
			t.Fatal(err)
		}
		var reply struct {
			DailyHistory *struct {
				AsOf  string        `json:"asOf"`
				Items []observation `json:"items"`
			} `json:"dailyHistory"`
		}
		if err := json.Unmarshal(wire, &reply); err != nil {
			t.Fatal(err)
		}
		if reply.DailyHistory == nil || reply.DailyHistory.AsOf == "" || reply.DailyHistory.Items == nil {
			t.Fatalf("dashboard is missing dated daily history: %s", wire)
		}
		return reply.DailyHistory
	}
	if empty := read(owner); len(empty.Items) != 0 {
		t.Fatalf("empty history = %+v", empty.Items)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO daily_fleet_trends (day, metric, dimension, count, observed_at)
SELECT (observed_at AT TIME ZONE 'UTC')::date, metric, dimension, count, observed_at
FROM (VALUES ('liveness', 'current', 3, now() - interval '89 days'),
             ('vulnerabilities', 'open', 0, now() - interval '1 day'),
             ('posture', 'unknown', 5, now() - interval '1 day'),
             ('liveness', 'current', 11, now() - interval '90 days')) AS sample(metric, dimension, count, observed_at)`); err != nil {
		t.Fatal(err)
	}
	full := read(owner).Items
	if len(full) != 2 || full[0] != (observation{"liveness", 3}) || full[1] != (observation{"vulnerabilities", 0}) {
		t.Fatalf("owner history = %+v", full)
	}
	if restricted := read(fleetOnly).Items; len(restricted) != 1 || restricted[0] != full[0] {
		t.Fatalf("fleet-only history = %+v", restricted)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `REVOKE SELECT ON daily_fleet_trends FROM brewmdm_app`); err != nil {
		t.Fatal(err)
	}
	dashboard, err := service.Dashboard(ctx, owner)
	wire, marshalErr := json.Marshal(dashboard)
	if err != nil || marshalErr != nil || dashboard.Liveness == nil || strings.Contains(string(wire), `"dailyHistory"`) {
		t.Fatalf("history failure must leave current evidence available: %s (%v, %v)", wire, err, marshalErr)
	}
}
