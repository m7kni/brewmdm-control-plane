package httpapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/commandanalytics"
	"github.com/m7kni/brewmdm-control-plane/internal/dependencyedge"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
)

func TestDeviceReportTiming(t *testing.T) {
	t.Parallel()
	f := newVersionLockReaderHTTPFixture(t)
	ctx, pool := t.Context(), f.h.ApplicationPool()
	authority := NewAgentSessionAuthorizer(pool)
	analytics := commandanalytics.NewStore(pool)
	if err := registerCommandAnalyticsRoutes(f.router, &CommandAnalyticsRoutesConfig{
		Authority: authority, Reporter: analytics, UserOriginReporter: analytics,
	}); err != nil {
		t.Fatal(err)
	}
	if err := MountDependencyEdgeRoutes(f.router, DependencyEdgeRoutesConfig{
		Authority: authority, Reporter: dependencyedge.NewService(pool),
	}); err != nil {
		t.Fatal(err)
	}
	token := f.session(t, "report-timing", "", nil)
	post := func(t *testing.T, path string, body []byte) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, bytes.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		f.router.ServeHTTP(response, request)
		return response
	}
	now := time.Now().UTC().Truncate(time.Second)
	near, distant := now.Add(30*time.Second), now.Add(24*time.Hour)

	t.Run("dependency-edges", func(t *testing.T) {
		submit := func(t *testing.T, collected time.Time, dependency string) *httptest.ResponseRecorder {
			t.Helper()
			return post(t, "/api/v1/agent/dependency-edges", fmt.Appendf(nil, `{
				"hashRevision":"brewmdm.homebrew-dependency-edges/v1","collectedAt":%q,
				"packages":[{"identity":{"tap":null,"token":"root"},
				"declaredDependencies":[],"installedDependencies":[{"tap":null,"token":%q}]}]
			}`, collected.Format(time.RFC3339), dependency))
		}
		assertCurrent := func(t *testing.T, wantAt time.Time, wantToken string) {
			t.Helper()
			var collected time.Time
			var token string
			if err := pool.QueryRow(ctx, `SELECT h.collected_at, c.dependency_token
				FROM device_homebrew_dependency_edge_heads h JOIN device_homebrew_dependency_edge_current c USING (device_id, observation_id)
				WHERE h.device_id=$1`, f.deviceID).Scan(&collected, &token); err != nil {
				t.Fatal(err)
			}
			if !collected.Equal(wantAt) || token != wantToken {
				t.Errorf("current dependency = %s %q, want %s %q", collected, token, wantAt, wantToken)
			}
		}
		for _, report := range []struct {
			at    time.Time
			token string
		}{{near, "initial"}, {now, "older"}} {
			if response := submit(t, report.at, report.token); response.Code != http.StatusOK {
				t.Fatalf("dependency report status = %d, want 200", response.Code)
			}
			assertCurrent(t, near, "initial")
		}
		// Model a retained observation independently of current report admission.
		if _, err := pool.Exec(ctx, `WITH retimed AS (
			UPDATE homebrew_dependency_edge_observations SET collected_at=$2
			WHERE device_id=$1 AND became_current RETURNING device_id, observation_id
		) UPDATE device_homebrew_dependency_edge_heads h SET collected_at=$2 FROM retimed r
		WHERE h.device_id=r.device_id AND h.observation_id=r.observation_id`, f.deviceID, distant); err != nil {
			t.Fatal(err)
		}
		if response := submit(t, now, "replacement"); response.Code != http.StatusOK {
			t.Fatalf("replacement dependency report status = %d, want 200", response.Code)
		}
		assertCurrent(t, now, "replacement")
		outside := distant.Add(time.Minute)
		if response := submit(t, outside, "outside"); response.Code != http.StatusBadRequest {
			t.Errorf("dependency report outside clock tolerance status = %d, want 400", response.Code)
		}
		var stored bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM homebrew_dependency_edge_observations WHERE device_id=$1 AND collected_at=$2)`, f.deviceID, outside).Scan(&stored); err != nil || stored {
			t.Errorf("stored rejected observation = %t, want false: %v", stored, err)
		}
		assertCurrent(t, now, "replacement")
	})

	for _, origin := range []struct {
		name, path, countWindows, readLastRun string
	}{
		{"owned", "/agent/v1/command-analytics", `SELECT count(*) FROM command_analytics_windows WHERE device_id=$1`, `SELECT last_run_at FROM command_analytics_counters WHERE device_id=$1 AND window_ended_at=$2`},
		{"user-origin", "/agent/v1/command-analytics/user-origin", `SELECT count(*) FROM command_analytics_user_origin_windows WHERE device_id=$1`, `SELECT last_run_at FROM command_analytics_user_origin_counters WHERE device_id=$1 AND window_ended_at=$2`},
	} {
		t.Run(origin.name, func(t *testing.T) {
			submit := func(t *testing.T, end, last time.Time, want int, description string) {
				t.Helper()
				report := analyticsCountReport(end.Add(-5*time.Minute), 1)
				if last.IsZero() {
					report.Counters = report.Counters[:0]
				} else {
					report.Counters[0].LastRunAt = last.Format(time.RFC3339)
				}
				body, err := json.Marshal(report)
				if err != nil {
					t.Fatal(err)
				}
				if response := post(t, origin.path, body); response.Code != want {
					t.Errorf("%s status = %d, want %d", description, response.Code, want)
				}
			}
			inside := near.Add(-time.Second)
			submit(t, near, inside, http.StatusNoContent, "window within clock tolerance")
			submit(t, distant, time.Time{}, http.StatusBadRequest, "window outside clock tolerance")
			submit(t, near, distant, http.StatusBadRequest, "last run outside clock tolerance")
			var windows int
			if err := pool.QueryRow(ctx, origin.countWindows, f.deviceID).Scan(&windows); err != nil || windows != 1 {
				t.Errorf("stored windows = %d, want 1: %v", windows, err)
			}
			var lastRun time.Time
			if err := pool.QueryRow(ctx, origin.readLastRun, f.deviceID, near).Scan(&lastRun); err != nil || !lastRun.Equal(inside) {
				t.Errorf("stored last run = %s, want %s: %v", lastRun, inside, err)
			}
		})
	}

	t.Run("retention", func(t *testing.T) {
		expiredEnd, freshEnd := distant.Add(time.Hour), distant.Add(2*time.Hour)
		if _, err := pool.Exec(ctx, `WITH fixture (ended_at, accepted_at) AS (VALUES ($2::timestamptz, $4::timestamptz), ($3, $5)),
			owned AS (
				INSERT INTO command_analytics_windows (device_id,window_started_at,window_ended_at,truncated,accepted_at)
				SELECT $1, ended_at-interval '5 minutes', ended_at, false, accepted_at FROM fixture
			) INSERT INTO command_analytics_user_origin_windows (device_id,window_started_at,window_ended_at,truncated,accepted_at)
			SELECT $1, ended_at-interval '5 minutes', ended_at, false, accepted_at FROM fixture`, f.deviceID, expiredEnd, freshEnd, now.Add(-2*time.Hour), now); err != nil {
			t.Fatal(err)
		}
		result, err := retention.NewService(pool, audit.NewRetentionMaintenanceAppender()).Run(ctx, retention.RunInput{
			RunID: uuid.NewString(), Class: retention.CommandAnalytics, Policy: reportTimingRetentionPolicy{},
		})
		if err != nil {
			t.Fatal(err)
		}
		if result.AffectedCount() != 2 {
			t.Errorf("retention removed %d windows, want 2", result.AffectedCount())
		}
		var expiredOwned, expiredUser, freshOwned, freshUser bool
		if err := pool.QueryRow(ctx, `SELECT
			EXISTS (SELECT 1 FROM command_analytics_windows WHERE device_id=$1 AND window_ended_at=$2),
			EXISTS (SELECT 1 FROM command_analytics_user_origin_windows WHERE device_id=$1 AND window_ended_at=$2),
			EXISTS (SELECT 1 FROM command_analytics_windows WHERE device_id=$1 AND window_ended_at=$3),
			EXISTS (SELECT 1 FROM command_analytics_user_origin_windows WHERE device_id=$1 AND window_ended_at=$3)`, f.deviceID, expiredEnd, freshEnd).Scan(&expiredOwned, &expiredUser, &freshOwned, &freshUser); err != nil {
			t.Fatal(err)
		}
		if expiredOwned || expiredUser || !freshOwned || !freshUser {
			t.Errorf("retained windows (owned/user-origin): expired=%t/%t, fresh=%t/%t; want false/false, true/true", expiredOwned, expiredUser, freshOwned, freshUser)
		}
	})
}

type reportTimingRetentionPolicy struct{}

func (reportTimingRetentionPolicy) Window(retention.Class) (time.Duration, bool) {
	return time.Hour, true
}
func (reportTimingRetentionPolicy) BatchSize(retention.Class) (int, bool) { return 10, true }
