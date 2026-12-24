package notification

import (
	"net/url"
	"strings"
)

// The console paths this package links to, as the console's route manifest
// (web/src/app/route-manifest.ts) names them: the canonical seven-section
// paths, never the legacy aliases that only redirect for one release. A path
// parameter is written :name and filled by consoleLink. Every link the package
// emits is built through consoleLink from one of these constants, and
// console_links_test.go checks each against the real manifest, so a legacy path
// cannot come back.
const (
	routeGovernance          = "/settings/governance"
	routeAuditExport         = "/activity/audit-export"
	routeOperationDetail     = "/activity/operations/:operationId"
	routeDevices             = "/devices"
	routeDeviceDetail        = "/devices/:deviceId"
	routeVulnerabilities     = "/software/vulnerabilities"
	routeNotifications       = "/settings/notifications"
	routeDevicePosture       = "/compliance/device-posture"
	routeDevicePostureDetail = "/compliance/devices/:enrolmentId"
	routeMDMEnrolmentDetail  = "/devices/enrolments/:enrolmentId"
	routeFleetCertificates   = "/devices/certificates"
	routeEnrolmentIssuer     = "/settings/enrolment-identity-issuer"
	routeReports             = "/activity/reports"
	routeRequests            = "/software/requests"
	routePackageCatalogue    = "/library/signed-packages"
	routeMigrationWave       = "/devices/enrolment/migration/:waveId"
)

// emittedConsoleRoutes lists every route constant above for the guard test.
var emittedConsoleRoutes = []string{
	routeGovernance,
	routeAuditExport,
	routeOperationDetail,
	routeDevices,
	routeDeviceDetail,
	routeVulnerabilities,
	routeNotifications,
	routeDevicePosture,
	routeDevicePostureDetail,
	routeMDMEnrolmentDetail,
	routeFleetCertificates,
	routeEnrolmentIssuer,
	routeReports,
	routeRequests,
	routePackageCatalogue,
	routeMigrationWave,
}

// consoleLink builds an absolute console URL from the public origin and a route
// pattern, filling each :parameter, in order, with a path-escaped segment. A
// query string is the caller's to append.
func consoleLink(publicOrigin, route string, segments ...string) string {
	parts := strings.Split(route, "/")
	next := 0
	for index, part := range parts {
		if strings.HasPrefix(part, ":") && next < len(segments) {
			parts[index] = url.PathEscape(segments[next])
			next++
		}
	}
	return publicOrigin + strings.Join(parts, "/")
}
