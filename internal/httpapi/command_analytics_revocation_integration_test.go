package httpapi

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/commandanalytics"
	"github.com/m7kni/brewmdm-protocol/go/brewcommandtelemetry"
)

// heldBody runs its function when the route first reads the report, which is after
// it has authenticated the Mac and before it writes anything.
type heldBody struct {
	io.Reader
	before func()
}

func (b *heldBody) Read(p []byte) (int, error) {
	if b.before != nil {
		b.before()
		b.before = nil
	}
	return b.Reader.Read(p)
}

func (*heldBody) Close() error { return nil }

// A Mac that is revoked while its report arrives writes nothing.
func TestCommandAnalyticsFromAMacRevokedMidReport(t *testing.T) {
	t.Parallel()
	f := newScriptWorkFixture(t)
	f.exec(t, `UPDATE command_analytics_user_origin_control SET enabled=true`)
	app := f.h.ApplicationPool()
	store := commandanalytics.NewStore(app)
	if err := registerCommandAnalyticsRoutes(f.router, &CommandAnalyticsRoutesConfig{Authority: NewAgentSessionAuthorizer(app), Reporter: store, UserOriginReporter: store}); err != nil {
		t.Fatal(err)
	}
	const telemetry = `{"hashRevision":"` + brewcommandtelemetry.HashRevisionV1 + `","windowStartedAt":"2026-08-14T10:00:00Z","windowEndedAt":"2026-08-14T10:05:00Z","truncated":false,"counters":[]}`
	for _, test := range []struct{ method, path, body, table string }{
		{http.MethodPost, "/agent/v1/command-analytics", telemetry, "command_analytics_windows"},
		{http.MethodPost, "/agent/v1/command-analytics/user-origin", telemetry, "command_analytics_user_origin_windows"},
		{http.MethodPut, "/agent/v1/command-analytics/user-origin/status", `{"status":"available"}`, "command_analytics_user_origin_statuses"},
	} {
		t.Run(test.table, func(t *testing.T) {
			for _, revoked := range []bool{false, true} {
				mac, held := f.enrol(t), false
				body := &heldBody{Reader: strings.NewReader(test.body), before: func() {
					held = true
					if revoked {
						f.exec(t, `UPDATE managed_endpoints SET status='revoked',revoked_at=clock_timestamp() WHERE id=$1`, mac.id)
					}
				}}
				request := httptest.NewRequestWithContext(t.Context(), test.method, test.path, body)
				request.Header.Set("Content-Type", "application/json")
				request.Header.Set("Authorization", "Bearer "+mac.token)
				response := httptest.NewRecorder()
				f.router.ServeHTTP(response, request)
				status, rows := http.StatusNoContent, 1
				if revoked {
					status, rows = http.StatusUnauthorized, 0
				}
				if found := f.count(t, `SELECT count(*) FROM `+test.table+` WHERE device_id=$1`, mac.id); !held || response.Code != status || found != rows {
					t.Fatalf("revoked=%t: held=%t status=%d %s, %d rows; want status %d and %d rows", revoked, held, response.Code, response.Body, found, status, rows)
				}
			}
		})
	}
}
