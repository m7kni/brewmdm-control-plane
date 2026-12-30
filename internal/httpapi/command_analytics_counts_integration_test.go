package httpapi

import (
	"bytes"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/commandanalytics"
	"github.com/m7kni/brewmdm-protocol/go/brewcommandtelemetry"
)

const analyticsTestMaximumCount = 9_007_199_254_740_991

func TestCommandAnalyticsReportCountBounds(t *testing.T) {
	t.Parallel()
	f := newVersionLockReaderHTTPFixture(t)
	app := f.h.ApplicationPool()
	store := commandanalytics.NewStore(app)
	if err := registerCommandAnalyticsRoutes(f.router, &CommandAnalyticsRoutesConfig{
		Authority: NewAgentSessionAuthorizer(app), Reporter: store, UserOriginReporter: store,
	}); err != nil {
		t.Fatal(err)
	}
	token := f.session(t, "analytics", "", nil)
	for _, route := range []struct{ name, path, readCount string }{
		{"owned", "/agent/v1/command-analytics", `SELECT invocation_count FROM command_analytics_counters WHERE device_id=$1`},
		{"user-origin", "/agent/v1/command-analytics/user-origin", `SELECT invocation_count FROM command_analytics_user_origin_counters WHERE device_id=$1`},
	} {
		t.Run(route.name, func(t *testing.T) {
			for _, tc := range []struct {
				count uint64
				want  int
			}{
				{analyticsTestMaximumCount, http.StatusNoContent},
				{analyticsTestMaximumCount + 1, http.StatusBadRequest},
			} {
				// Marshal the report independently of the protocol encoder.
				body, err := json.Marshal(analyticsCountReport(time.Date(2026, 8, 14, 10, 0, 0, 0, time.UTC), tc.count))
				if err != nil {
					t.Fatal(err)
				}
				request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, route.path, bytes.NewReader(body))
				request.Header.Set("Content-Type", "application/json")
				request.Header.Set("Authorization", "Bearer "+token)
				response := httptest.NewRecorder()
				f.router.ServeHTTP(response, request)
				if response.Code != tc.want {
					t.Errorf("report status = %d, want %d: %s", response.Code, tc.want, response.Body)
				}
				var stored int64
				if err := app.QueryRow(t.Context(), route.readCount, f.deviceID).Scan(&stored); err != nil || stored != analyticsTestMaximumCount {
					t.Fatalf("stored count = %d, want %d: %v", stored, analyticsTestMaximumCount, err)
				}
			}
		})
	}
}

func TestCommandAnalyticsReadCountBounds(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startAPITokenHarness(t)
	app := h.ApplicationPool()
	owner, creds := seedReadScopeSession(ctx, t, h, authz.Owner)
	device := seedReadScopeDevice(ctx, t, h, owner.UserID, "First test Mac", time.Now().UTC())
	other := seedReadScopeDevice(ctx, t, h, owner.UserID, "Second test Mac", time.Now().UTC())
	store := commandanalytics.NewStore(app)
	start := time.Date(2026, 8, 14, 10, 0, 0, 0, time.UTC)
	for _, entry := range []struct {
		device string
		start  time.Time
		count  uint64
	}{
		{device, start, 1}, {device, start.Add(time.Hour), 1}, {other, start, 3},
	} {
		if err := store.Record(ctx, entry.device, analyticsCountReport(entry.start, entry.count)); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.RecordUserOriginStatus(ctx, device, commandanalytics.UserOriginAvailable); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordUserOrigin(ctx, device, analyticsCountReport(start, 1)); err != nil {
		t.Fatal(err)
	}
	// Model retained data independently of current report admission.
	if _, err := app.Exec(ctx, `UPDATE command_analytics_counters SET invocation_count=$2 WHERE device_id=$1`, device, int64(math.MaxInt64)); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(ctx, `UPDATE command_analytics_user_origin_counters SET invocation_count=$2 WHERE device_id=$1`, device, int64(math.MaxInt64)); err != nil {
		t.Fatal(err)
	}

	sessions, err := NewReportBrowserSessions(auth.NewStore(app), app)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := registerCommandAnalyticsReadRoutes(router, &CommandAnalyticsReadRoutesConfig{Sessions: sessions, Reads: store, FleetLimit: 2}); err != nil {
		t.Fatal(err)
	}
	read := func(t *testing.T, target string, into any) {
		t.Helper()
		request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		addBrowserSessionCredentials(request, creds.SessionToken, creds.CSRFToken)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("read status = %d, want 200: %s", response.Code, response.Body)
		}
		if err := json.Unmarshal(response.Body.Bytes(), into); err != nil {
			t.Fatal(err)
		}
	}
	assertCount := func(t *testing.T, counters []commandAnalyticsCounter, want uint64) {
		t.Helper()
		if len(counters) != 1 || counters[0].InvocationCount != want {
			t.Fatalf("counters = %+v, want one count of %d", counters, want)
		}
	}
	t.Run("fleet", func(t *testing.T) {
		var fleet commandAnalyticsFleetResponse
		read(t, "/api/v1/command-analytics/fleet", &fleet)
		byID := make(map[string]commandAnalyticsFleetDevice)
		for _, entry := range fleet.Devices {
			byID[entry.DeviceID] = entry
		}
		assertCount(t, byID[device].Counters, analyticsTestMaximumCount)
		assertCount(t, byID[other].Counters, 3)
		if !byID[device].Truncated || byID[other].Truncated {
			t.Fatal("fleet truncation should only be shown for the capped total")
		}
	})
	t.Run("device", func(t *testing.T) {
		var detail commandAnalyticsDeviceResponse
		read(t, "/api/v1/command-analytics/devices/"+device, &detail)
		if len(detail.Windows) != 2 || detail.UserOrigin.Window == nil {
			t.Fatalf("device windows did not include both origins: %+v", detail)
		}
		for _, window := range append(detail.Windows, *detail.UserOrigin.Window) {
			assertCount(t, window.Counters, analyticsTestMaximumCount)
			if !window.Truncated {
				t.Fatal("capped window did not disclose truncation")
			}
		}
	})
}

func analyticsCountReport(start time.Time, count uint64) brewcommandtelemetry.TelemetryV1 {
	return brewcommandtelemetry.TelemetryV1{
		HashRevision: brewcommandtelemetry.HashRevisionV1, WindowStartedAt: start.Format(time.RFC3339), WindowEndedAt: start.Add(5 * time.Minute).Format(time.RFC3339),
		Counters: []brewcommandtelemetry.CounterV1{{
			Subcommand: brewcommandtelemetry.BrewSubcommandV1Install, ArgumentShape: brewcommandtelemetry.BrewArgumentShapeV1SinglePackage,
			InvocationCount: count, LastRunAt: start.Format(time.RFC3339),
		}},
	}
}
