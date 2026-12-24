package httpapi

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

func TestWaveSixTelemetryUsesOnlyClosedTemplates(t *testing.T) {
	t.Parallel()
	for _, want := range []obs.Route{
		obs.RouteCatalogue,
		obs.RouteCatalogueRequests,
		obs.RouteCatalogueRequestApprove,
		obs.RouteCatalogueRequestReject,
		obs.RouteCatalogueRequestWithdraw,
		obs.RouteAgentCatalogueQuery,
		obs.RouteAgentCatalogueSelfInstall,
		obs.RouteAgentCatalogueRequest,
		obs.RouteOwnerDeviceInventoryDiff,
		obs.RouteOwnerPackageInventory,
		obs.RouteOwnerPackageInventoryHistory,
		obs.RouteReports,
		obs.RouteReport,
		obs.RouteReportRecipients,
		obs.RouteReportSchedules,
		obs.RouteReportSchedule,
		obs.RouteReportScheduleNextRun,
		obs.RouteOperationSchedules,
		obs.RouteOperationSchedule,
		obs.RouteOperationScheduleCancel,
	} {
		got, ok := observedRoute(string(want))
		if !ok || got != want {
			t.Errorf("observedRoute(%q) = %q, %v", want, got, ok)
		}
	}

	for _, dynamic := range []string{
		"/api/v1/catalogue/requests/real-request-id/approve",
		"/agent/v1/catalogue/self-installs?device=secret",
		"/api/v1/reports/compliance-posture",
		"/api/v1/report-schedules/real-schedule-id",
		"/api/v1/operation-schedules/real-schedule-id",
		"/api/v1/operation-schedules/real-schedule-id/cancel",
	} {
		if got, ok := observedRoute(dynamic); ok {
			t.Errorf("observedRoute(%q) = %q, want rejected dynamic path", dynamic, got)
		}
	}
}
