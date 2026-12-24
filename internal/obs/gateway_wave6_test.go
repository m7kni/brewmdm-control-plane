package obs_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

func TestGatewayAllowsOnlyCanonicalWaveSixRoutes(t *testing.T) {
	t.Parallel()

	routes := []obs.Route{
		obs.RouteCatalogue,
		obs.RouteCatalogueRequests,
		obs.RouteCatalogueRequestApprove,
		obs.RouteCatalogueRequestReject,
		obs.RouteCatalogueRequestWithdraw,
		obs.RouteAgentCatalogueQuery,
		obs.RouteAgentCatalogueSelfInstall,
		obs.RouteAgentCatalogueRequest,
		obs.RouteReports,
		obs.RouteReport,
		obs.RouteReportRecipients,
		obs.RouteReportSchedules,
		obs.RouteReportSchedule,
		obs.RouteReportScheduleNextRun,
	}
	for _, route := range routes {
		var output bytes.Buffer
		gateway, err := obs.NewGateway(slog.New(slog.NewJSONHandler(&output, nil)), obs.Resource{
			ReleaseVersion: "test-release", DeploymentEnvironment: obs.EnvironmentTest, RuntimeName: obs.RuntimeGo,
		})
		if err != nil {
			t.Fatalf("NewGateway() error = %v", err)
		}
		gateway.RequestCompleted(context.Background(), obs.RequestEvent{Method: obs.MethodGet, Route: route, StatusCode: 200})
		if !strings.Contains(output.String(), string(route)) {
			t.Errorf("closed Wave 6 route %q was not logged: %s", route, output.String())
		}
	}

	for _, route := range []obs.Route{
		"/api/v1/catalogue/requests/real-request-id/approve",
		"/agent/v1/catalogue/self-installs?device=secret",
		"/api/v1/reports/compliance-posture?start=secret",
		"/api/v1/report-schedules/real-schedule-id",
	} {
		var output bytes.Buffer
		gateway, err := obs.NewGateway(slog.New(slog.NewJSONHandler(&output, nil)), obs.Resource{
			ReleaseVersion: "test-release", DeploymentEnvironment: obs.EnvironmentTest, RuntimeName: obs.RuntimeGo,
		})
		if err != nil {
			t.Fatalf("NewGateway() error = %v", err)
		}
		gateway.RequestCompleted(context.Background(), obs.RequestEvent{Method: obs.MethodGet, Route: route, StatusCode: 400})
		if output.Len() != 0 {
			t.Errorf("dynamic Wave 6 route %q was logged: %s", route, output.String())
		}
	}
}
