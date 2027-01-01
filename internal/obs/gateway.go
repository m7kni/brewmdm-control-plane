// Package obs is the only gateway from application values to slog and OTel.
package obs

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

type Environment string
type Runtime string
type Method string
type Route string
type ErrorType string

const (
	EnvironmentDevelopment Environment = "development"
	EnvironmentTest        Environment = "test"
	EnvironmentPreprod     Environment = "preprod"
	EnvironmentProduction  Environment = "production"

	RuntimeGo Runtime = "go"

	MethodOther   Method = "_OTHER"
	MethodHead    Method = "HEAD"
	MethodOptions Method = "OPTIONS"
	MethodPatch   Method = "PATCH"
	MethodConnect Method = "CONNECT"
	MethodTrace   Method = "TRACE"
	MethodGet     Method = "GET"
	MethodPost    Method = "POST"
	MethodPut     Method = "PUT"
	MethodDelete  Method = "DELETE"

	RouteDeviceHostRefused                   Route = "/device-host-refused"
	RouteHealth                              Route = "/healthz"
	RouteReady                               Route = "/readyz"
	RouteSystemInfo                          Route = "/api/v1/system/info"
	RouteOpenAPI                             Route = "/api/v1/openapi.json"
	RouteDevelopmentSession                  Route = "/api/v1/development/session"
	RouteBrowserSession                      Route = "/api/v1/session"
	RouteBrowserSessionRefresh               Route = "/api/v1/session/refresh"
	RouteBrowserSessionLogout                Route = "/api/v1/session/logout"
	RouteAgentEnrollmentClaims               Route = "/agent/v1/enrollment/claims"
	RouteAgentEnrollmentChallenges           Route = "/agent/v1/enrollment/challenges"
	RouteAgentReaderSelection                Route = "/agent/v1/enrollment/reader-selection"
	RouteAgentEnrollmentComplete             Route = "/agent/v1/enrollment/complete"
	RouteAgentAuthenticationChallenges       Route = "/agent/v1/authentication/challenges"
	RouteAgentAuthenticationSession          Route = "/agent/v1/authentication/session"
	RouteAgentRotationChallenges             Route = "/agent/v1/device-key-rotation/challenges"
	RouteAgentRotationComplete               Route = "/agent/v1/device-key-rotation/complete"
	RouteOwnerEnrollmentClaims               Route = "/api/v1/device-enrollment/claims"
	RouteOwnerEnrollmentApprove              Route = "/api/v1/device-enrollment/claims/{claimId}/approve"
	RouteOwnerEnrollmentReject               Route = "/api/v1/device-enrollment/claims/{claimId}/reject"
	RouteOwnerDeviceRevoke                   Route = "/api/v1/devices/{deviceId}/revoke"
	RouteOwnerDeviceRetirements              Route = "/api/v1/device-retirements"
	RouteAgentHomebrewInventory              Route = "/agent/v1/inventory/homebrew/snapshots"
	RouteAgentPolicyBootstrap                Route = "/agent/v1/policy/trust-bootstrap"
	RouteAgentEffectivePolicy                Route = "/agent/v1/policy/effective"
	RouteAgentHomebrewContainment            Route = "/agent/v1/policy/homebrew/containment-reports"
	RouteAgentEndpointUpdateResolve          Route = "/agent/v1/endpoint-update/resolve"
	RouteAgentEndpointUpdateStages           Route = "/agent/v1/endpoint-update/stages"
	RouteAgentEndpointUpdateOutcomes         Route = "/agent/v1/endpoint-update/outcomes"
	RouteOwnerDeviceUpdateRing               Route = "/api/v1/devices/{deviceId}/update-ring"
	RouteOwnerEndpointUpdateReleases         Route = "/api/v1/endpoint-update/releases"
	RouteOwnerEndpointUpdateRelease          Route = "/api/v1/endpoint-update/releases/{releaseId}"
	RouteOwnerEndpointUpdateRollbacks        Route = "/api/v1/endpoint-update/rollback-directives"
	RouteOwnerEndpointUpdatePromote          Route = "/api/v1/endpoint-update/releases/{releaseId}/promote"
	RouteOwnerEndpointUpdateHalt             Route = "/api/v1/endpoint-update/releases/{releaseId}/halt"
	RouteOwnerEndpointUpdatePackage          Route = "/api/v1/endpoint-update/packages/{manifestId}"
	RouteAgentEndpointUpdatePackage          Route = "/agent/v1/endpoint-update/packages/{manifestId}"
	RouteOwnerDevices                        Route = "/api/v1/devices"
	RouteOwnerDevice                         Route = "/api/v1/devices/{deviceId}"
	RouteOwnerDeviceInventory                Route = "/api/v1/devices/{deviceId}/inventory/homebrew"
	RouteOwnerDeviceCompliance               Route = "/api/v1/devices/{deviceId}/compliance/homebrew"
	RouteOwnerDeviceInventoryHistory         Route = "/api/v1/devices/{deviceId}/inventory/homebrew/history"
	RouteOwnerDeviceInventoryDiff            Route = "/api/v1/devices/{deviceId}/inventory/homebrew/history/diff"
	RouteOwnerPackageInventory               Route = "/api/v1/inventory/homebrew/packages"
	RouteOwnerPackageInventoryHistory        Route = "/api/v1/inventory/homebrew/packages/history"
	RouteOwnerHomebrewBreach                 Route = "/api/v1/devices/{deviceId}/compliance/homebrew/breach"
	RouteOwnerHomebrewBreachClearance        Route = "/api/v1/devices/{deviceId}/compliance/homebrew/breach/clear"
	RouteOwnerDeviceComplianceHistory        Route = "/api/v1/devices/{deviceId}/compliance/homebrew/history"
	RouteOwnerDeviceTimeline                 Route = "/api/v1/devices/{deviceId}/timeline"
	RouteOwnerDevicePackageAdoption          Route = "/api/v1/devices/{deviceId}/packages/adoption"
	RouteOwnerPolicy                         Route = "/api/v1/policy"
	RouteOwnerPolicyActivate                 Route = "/api/v1/policy/activate"
	RouteOwnerOperations                     Route = "/api/v1/operations"
	RouteOwnerOperation                      Route = "/api/v1/operations/{operationId}"
	RouteOwnerOperationCancel                Route = "/api/v1/operations/{operationId}/cancel"
	RouteOwnerOperationCampaigns             Route = "/api/v1/operation-campaigns"
	RouteOwnerOperationCampaign              Route = "/api/v1/operation-campaigns/{campaignId}"
	RouteOwnerOperationCampaignPromote       Route = "/api/v1/operation-campaigns/{campaignId}/promote"
	RouteOwnerOperationCampaignCancel        Route = "/api/v1/operation-campaigns/{campaignId}/cancel"
	RouteOwnerOperationCampaignStopRemaining Route = "/api/v1/operation-campaigns/{campaignId}/stop-remaining"
	RouteAgentUbuntuUpdatesStatus            Route = "/agent/v1/ubuntu-security-updates/status"
	RouteAgentUbuntuUpdatesWork              Route = "/agent/v1/ubuntu-security-updates/work"
	RouteAgentUbuntuUpdatesResults           Route = "/agent/v1/ubuntu-security-updates/results"
	RouteUbuntuUpdatesDevice                 Route = "/api/v1/devices/{deviceId}/ubuntu-security-updates"
	RouteUbuntuUpdatesDevicePlan             Route = "/api/v1/devices/{deviceId}/ubuntu-security-updates/plan"
	RouteUbuntuUpdatesList                   Route = "/api/v1/ubuntu-security-updates"
	RouteUbuntuUpdatesDetail                 Route = "/api/v1/ubuntu-security-updates/{runId}"
	RouteUbuntuUpdatesCancel                 Route = "/api/v1/ubuntu-security-updates/{runId}/cancel"
	RouteDeviceGroups                        Route = "/api/v1/device-groups"
	RouteDeviceGroup                         Route = "/api/v1/device-groups/{groupId}"
	RouteDeviceGroupRevisions                Route = "/api/v1/device-groups/{groupId}/revisions"
	RouteDeviceGroupRevision                 Route = "/api/v1/device-groups/{groupId}/revisions/{revision}"
	RouteDeviceCustodians                    Route = "/api/v1/devices/{deviceId}/custodians"
	RouteDeviceDetails                       Route = "/api/v1/devices/{deviceId}/details"
	RouteDeviceAttachments                   Route = "/api/v1/devices/{deviceId}/attachments"
	RouteDeviceAttachment                    Route = "/api/v1/devices/{deviceId}/attachments/{attachmentId}"
	RouteDeviceAttachmentContent             Route = "/api/v1/devices/{deviceId}/attachments/{attachmentId}/content"
	RouteAppleBusinessDeviceActivities       Route = "/api/v1/mdm/apple-business/device-activities"
	RouteDeviceDetailsExport                 Route = "/api/v1/device-details/export"
	RouteDeviceDetailsImportPreview          Route = "/api/v1/device-details/import/preview"
	RouteDeviceDetailsImport                 Route = "/api/v1/device-details/import"
	RouteDeviceTags                          Route = "/api/v1/device-tags"
	RouteDeviceDirectoryAssignment           Route = "/api/v1/devices/{deviceId}/directory"
	RouteDirectoryUserSearch                 Route = "/api/v1/directory-users/search"
	RouteDirectoryUser                       Route = "/api/v1/directory-users/{directoryUserId}"
	RouteDeviceNotes                         Route = "/api/v1/devices/{deviceId}/notes"
	RouteDeviceNoteSearch                    Route = "/api/v1/devices/{deviceId}/notes/search"
	RouteDeviceNoteSupersede                 Route = "/api/v1/devices/{deviceId}/notes/{noteId}/supersede"
	RouteDeviceNoteRedact                    Route = "/api/v1/devices/{deviceId}/notes/{noteId}/redact"
	RouteOperationSchedules                  Route = "/api/v1/operation-schedules"
	RouteOperationSchedule                   Route = "/api/v1/operation-schedules/{scheduleId}"
	RouteOperationScheduleCancel             Route = "/api/v1/operation-schedules/{scheduleId}/cancel"
	RouteAgentOperationStream                Route = "/agent/v1/operations/stream"
	RouteAgentOperationPoll                  Route = "/agent/v1/operations/poll"
	RouteAgentOperationAcknowledge           Route = "/agent/v1/operations/{operationId}/acknowledgements"
	RouteAgentOperationStart                 Route = "/agent/v1/operations/{operationId}/starts"
	RouteAgentOperationOutputChunk           Route = "/agent/v1/operations/{operationId}/output-chunks"
	RouteAgentOperationResult                Route = "/agent/v1/operations/{operationId}/results"
	RouteOIDCConnection                      Route = "/api/v1/oidc/connection"
	RouteOIDCAdmission                       Route = "/api/v1/oidc/admission"
	RouteOIDCStart                           Route = "/api/v1/auth/oidc/start"
	RouteOIDCCallback                        Route = "/api/v1/auth/oidc/callback"
	RouteUserEnrolmentCallback               Route = "/api/v1/user-enrolment/callback"
	RouteADEWebStart                         Route = "/mdm/v1/ade/auth"
	RouteADEWebCallback                      Route = "/mdm/v1/ade/auth/callback"
	RouteADEPlatformSSOStart                 Route = "/mdm/v1/ade/psso/authenticate/{reference}"
	RouteADEPlatformSSOCallback              Route = "/mdm/v1/ade/psso/callback"
	RouteMagicLinkConfirmation               Route = "/email/confirm"
	RouteAdmissionQuotas                     Route = "/api/v1/admission/quotas"
	RouteRetentionPolicy                     Route = "/api/v1/retention/policy"
	RouteRetentionPreview                    Route = "/api/v1/retention/preview"
	RouteMaintenanceHealth                   Route = "/api/v1/maintenance/health"
	RoutePolicyRevisions                     Route = "/api/v1/policy/revisions"
	RoutePolicyRevision                      Route = "/api/v1/policy/revisions/{revision}"
	RouteAccessUsers                         Route = "/api/v1/access/users"
	RouteAccessRoles                         Route = "/api/v1/access/roles"
	RouteCatalogue                           Route = "/api/v1/catalogue"
	RouteCatalogueRequests                   Route = "/api/v1/catalogue/requests"
	RouteCatalogueRequestApprove             Route = "/api/v1/catalogue/requests/{requestId}/approve"
	RouteCatalogueRequestReject              Route = "/api/v1/catalogue/requests/{requestId}/reject"
	RouteCatalogueRequestWithdraw            Route = "/api/v1/catalogue/requests/{requestId}/withdraw"
	RouteAgentAppReportingScope              Route = "/agent/v1/app-reporting/scope"
	RouteAgentAppReportingPending            Route = "/agent/v1/app-reporting/pending-app"
	RouteAgentAppReportingPatcher            Route = "/agent/v1/app-reporting/patcher-progress"
	RouteAgentDefinitionFiles                Route = "/agent/v1/app-reporting/definition-files"
	RouteAgentDefinitionFilesScope           Route = "/agent/v1/app-reporting/definition-files/scope"
	RouteAgentCatalogueQuery                 Route = "/agent/v1/catalogue/query"
	RouteAgentCatalogueSelfInstall           Route = "/agent/v1/catalogue/self-installs"
	RouteAgentCatalogueRequest               Route = "/agent/v1/catalogue/requests"
	RouteReports                             Route = "/api/v1/reports"
	RouteReport                              Route = "/api/v1/reports/{type}"
	RouteReportRecipients                    Route = "/api/v1/report-recipients"
	RouteReportSchedules                     Route = "/api/v1/report-schedules"
	RouteReportSchedule                      Route = "/api/v1/report-schedules/{scheduleId}"
	RouteReportScheduleNextRun               Route = "/api/v1/report-schedules/next-run"

	ErrorNone       ErrorType = ""
	ErrorUnexpected ErrorType = "unexpected"
)

// Service identifies one of the two existing normal process runtimes. The zero
// value preserves the control-plane default; arbitrary service names are not
// accepted, including names belonging to the other binary.
type Service uint8

const (
	ServiceControlPlane Service = iota
	ServiceMDMAssets
)

type Resource struct {
	Service               Service
	ReleaseVersion        string
	DeploymentEnvironment Environment
	// TelemetryEnvironment overrides the resource label, not the service name.
	TelemetryEnvironment Environment
	RuntimeName          Runtime
	// TraceSampleRatio is the fraction of request traces kept, from 0 to 1, judged
	// on the trace id for a root and for a span under an inbound parent. Nil keeps
	// every trace, so a caller that says nothing exports what it always has.
	TraceSampleRatio *float64
	serviceName      string // set only by telemetry resource resolution
}

type RequestEvent struct {
	Method     Method
	Route      Route
	StatusCode int
	ErrorType  ErrorType
	Duration   time.Duration
	// Vocabulary is the startup snapshot of mounted router templates. Nil is
	// reserved for non-router callers using the closed authentication vocabulary.
	Vocabulary *RouteVocabulary
	// MDMSignatureHeaderPresent is an optional presence bit for admitted MDM
	// content fetches. It is never a credential or a metric dimension.
	MDMSignatureHeaderPresent *bool
}

type Gateway struct {
	logger   *slog.Logger
	resource Resource
	requests metric.Int64Counter
	duration metric.Float64Histogram
	tracer   trace.Tracer
}

func NewGateway(logger *slog.Logger, resource Resource) (*Gateway, error) {
	return NewGatewayWithProviders(logger, resource, otel.GetMeterProvider(), otel.GetTracerProvider())
}

func NewGatewayWithProviders(logger *slog.Logger, resource Resource, meters metric.MeterProvider, traces trace.TracerProvider) (*Gateway, error) {
	if logger == nil || resource.ReleaseVersion == "" {
		return nil, errors.New("complete observability resource is required")
	}
	if !resource.validEnvironments() {
		return nil, errors.New("invalid deployment environment")
	}
	if resource.RuntimeName != RuntimeGo {
		return nil, errors.New("invalid runtime")
	}
	if meters == nil || traces == nil {
		return nil, errors.New("OpenTelemetry providers are required")
	}
	serviceName := defaultServiceName
	switch resource.Service {
	case ServiceControlPlane:
	case ServiceMDMAssets:
		serviceName = "brewmdm-mdm-assets"
	default:
		return nil, errInvalidResourceConfiguration
	}
	if resource.serviceName == "" {
		resource.serviceName = serviceName
	}
	requests, err := meters.Meter("github.com/m7kni/brewmdm-control-plane/internal/obs").Int64Counter("brewmdm.http.server.requests", metric.WithUnit("{request}"))
	if err != nil {
		return nil, errors.New("create safe request counter")
	}
	duration, err := meters.Meter("github.com/m7kni/brewmdm-control-plane/internal/obs").Float64Histogram("http.server.request.duration", metric.WithUnit("s"),
		// HTTP semantic-convention boundaries in seconds, including sub-second
		// buckets; the SDK defaults are unsuitable for a seconds instrument.
		metric.WithExplicitBucketBoundaries(0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1, 2.5, 5, 7.5, 10))
	if err != nil {
		return nil, errors.New("create safe request duration histogram")
	}
	return &Gateway{
		logger:   logger,
		resource: resource,
		requests: requests,
		duration: duration,
		tracer:   traces.Tracer("github.com/m7kni/brewmdm-control-plane/internal/obs"),
	}, nil
}

// RequestStarted creates the server span before routing. Only exact probe
// paths are passed to the sampler; no operational raw path is ever emitted.
func (gateway *Gateway) RequestStarted(ctx context.Context, method Method, path, requestID string) (context.Context, trace.Span) {
	if !validMethod(method) {
		method = MethodOther
	}
	attributes := []attribute.KeyValue{attribute.String("http.request.method", string(method)), attribute.String("http.request.id", requestID)}
	switch path {
	case "/healthz", "/readyz", "/readyz/database":
		attributes = append(attributes, attribute.String("url.path", path))
	}
	ctx, span := gateway.tracer.Start(ctx, string(method), trace.WithSpanKind(trace.SpanKindServer), trace.WithAttributes(attributes...))
	return context.WithValue(ctx, serverSpanKey{}, &serverSpan{span: span}), span
}

type serverSpanKey struct{}

// serverSpan is the request's server span, reachable from any child context so
// request-level attribution lands on it whatever span is active.
type serverSpan struct {
	span   trace.Span
	caller atomic.Bool
}

func (gateway *Gateway) RequestCompleted(ctx context.Context, event RequestEvent) {
	routeOK := false
	if event.Vocabulary != nil {
		routeOK = event.Vocabulary.contains(event.Route)
	} else {
		routeOK = validRoute(event.Route)
	}
	if !validMethod(event.Method) || !routeOK || event.StatusCode < 100 || event.StatusCode > 599 {
		return
	}
	if event.ErrorType != ErrorNone {
		event.ErrorType = ErrorUnexpected
	}
	logAttributes := []any{
		"service.name", gateway.resource.serviceName,
		"service.version", gateway.resource.ReleaseVersion,
		"deployment.environment.name", string(gateway.resource.telemetryEnvironment()),
		"runtime.name", string(gateway.resource.RuntimeName),
		"schema.version", 1,
		"http.request.method", string(event.Method),
		"http.route", string(event.Route),
		"http.response.status_code", event.StatusCode,
	}
	if event.ErrorType != ErrorNone {
		logAttributes = append(logAttributes, "error.type", string(event.ErrorType))
	}
	if event.MDMSignatureHeaderPresent != nil && gateway.resource.Service == ServiceMDMAssets {
		logAttributes = append(logAttributes, "brewmdm.mdm.signature_header_present", *event.MDMSignatureHeaderPresent)
	}
	gateway.logger.InfoContext(ctx, "brewmdm.request.completed", logAttributes...)

	metricAttributes := []attribute.KeyValue{
		attribute.String("http.request.method", string(event.Method)),
		attribute.String("http.route", string(event.Route)),
		attribute.Int("http.response.status_code", event.StatusCode),
	}
	if event.ErrorType != ErrorNone {
		metricAttributes = append(metricAttributes, attribute.String("error.type", string(event.ErrorType)))
	}
	gateway.requests.Add(ctx, 1, metric.WithAttributes(metricAttributes...))
	gateway.duration.Record(ctx, event.Duration.Seconds(), metric.WithAttributes(metricAttributes...))
	span := trace.SpanFromContext(ctx)
	name := string(event.Method)
	if event.Route != "" {
		name += " " + string(event.Route)
	}
	span.SetName(name)
	span.SetAttributes(metricAttributes...)
	if event.StatusCode >= 500 {
		span.SetStatus(codes.Error, "")
	}
}

func ClassifyError(err error) ErrorType {
	if err == nil {
		return ErrorNone
	}
	return ErrorUnexpected
}

func validMethod(method Method) bool {
	switch method {
	case MethodOther, MethodGet, MethodPost, MethodPut, MethodDelete, MethodHead, MethodOptions, MethodPatch, MethodConnect, MethodTrace:
		return true
	default:
		return false
	}
}

func validRoute(route Route) bool {
	switch route {
	case RouteDeviceHostRefused, RouteHealth, RouteReady, RouteSystemInfo, RouteOpenAPI, RouteDevelopmentSession,
		RouteBrowserSession, RouteBrowserSessionRefresh, RouteBrowserSessionLogout,
		RouteAgentEnrollmentClaims, RouteAgentEnrollmentChallenges, RouteAgentReaderSelection,
		RouteAgentEnrollmentComplete, RouteAgentAuthenticationChallenges,
		RouteAgentAuthenticationSession, RouteAgentRotationChallenges,
		RouteAgentRotationComplete, RouteOwnerEnrollmentClaims,
		RouteOwnerEnrollmentApprove, RouteOwnerEnrollmentReject,
		RouteOwnerDeviceRevoke, RouteOwnerDeviceRetirements, RouteAgentHomebrewInventory,
		RouteAgentPolicyBootstrap, RouteAgentEffectivePolicy,
		RouteAgentHomebrewContainment, RouteAgentEndpointUpdateResolve, RouteAgentEndpointUpdateOutcomes,
		RouteOwnerDeviceUpdateRing, RouteOwnerEndpointUpdateReleases, RouteOwnerEndpointUpdateRelease,
		RouteOwnerEndpointUpdateRollbacks, RouteOwnerEndpointUpdatePromote, RouteOwnerEndpointUpdateHalt,
		RouteOwnerEndpointUpdatePackage, RouteAgentEndpointUpdatePackage,
		RouteOwnerDevices, RouteOwnerDevice,
		RouteOwnerDeviceInventory, RouteOwnerDeviceCompliance,
		RouteOwnerDeviceInventoryHistory, RouteOwnerDeviceInventoryDiff,
		RouteOwnerPackageInventory, RouteOwnerPackageInventoryHistory,
		RouteOwnerDeviceComplianceHistory, RouteOwnerHomebrewBreach, RouteOwnerHomebrewBreachClearance,
		RouteOwnerDeviceTimeline, RouteOwnerDevicePackageAdoption,
		RouteOwnerPolicy, RouteOwnerPolicyActivate, RouteOwnerOperations,
		RouteOwnerOperation, RouteOwnerOperationCancel,
		RouteAgentUbuntuUpdatesStatus, RouteAgentUbuntuUpdatesWork, RouteAgentUbuntuUpdatesResults,
		RouteUbuntuUpdatesDevice, RouteUbuntuUpdatesDevicePlan,
		RouteUbuntuUpdatesList, RouteUbuntuUpdatesDetail, RouteUbuntuUpdatesCancel,
		RouteAgentOperationStream, RouteAgentOperationPoll, RouteAgentOperationAcknowledge,
		RouteAgentOperationStart, RouteAgentOperationOutputChunk,
		RouteAgentOperationResult,
		RouteOIDCConnection, RouteOIDCAdmission, RouteOIDCStart,
		RouteOIDCCallback, RouteUserEnrolmentCallback, RouteADEWebStart, RouteADEWebCallback, RouteADEPlatformSSOStart, RouteADEPlatformSSOCallback, RouteMagicLinkConfirmation,
		RouteAdmissionQuotas, RouteRetentionPolicy,
		RouteRetentionPreview, RouteMaintenanceHealth,
		RoutePolicyRevisions, RoutePolicyRevision, RouteAccessUsers, RouteAccessRoles,
		RouteCatalogue, RouteCatalogueRequests,
		RouteCatalogueRequestApprove, RouteCatalogueRequestReject,
		RouteAgentAppReportingScope, RouteAgentAppReportingPending, RouteAgentAppReportingPatcher,
		RouteAgentDefinitionFiles, RouteAgentDefinitionFilesScope,
		RouteCatalogueRequestWithdraw, RouteAgentCatalogueQuery,
		RouteAgentCatalogueSelfInstall, RouteAgentCatalogueRequest,
		RouteReports, RouteReport, RouteReportRecipients, RouteReportSchedules, RouteReportSchedule,
		RouteReportScheduleNextRun:
		return true
	default:
		return false
	}
}
