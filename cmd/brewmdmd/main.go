// Command brewmdmd runs the single-instance BrewMDM control plane.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/clientaddr"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/capture"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/migrationwave"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/accessread"
	"github.com/m7kni/brewmdm-control-plane/internal/advisory"
	"github.com/m7kni/brewmdm-control-plane/internal/appsession"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/auditstream"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/availabilityindex"
	"github.com/m7kni/brewmdm-control-plane/internal/availabilityindex/embedded"
	"github.com/m7kni/brewmdm-control-plane/internal/brewconfiguration"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
	"github.com/m7kni/brewmdm-control-plane/internal/campaign"
	"github.com/m7kni/brewmdm-control-plane/internal/catalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/commandanalytics"
	"github.com/m7kni/brewmdm-control-plane/internal/commandanalyticscontrol"
	"github.com/m7kni/brewmdm-control-plane/internal/commandanalyticsexport"
	"github.com/m7kni/brewmdm-control-plane/internal/compliance"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/conformance"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/delivery"
	"github.com/m7kni/brewmdm-control-plane/internal/dependencyedge"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/devicefacts"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemeta"
	"github.com/m7kni/brewmdm-control-plane/internal/diagnostics"
	"github.com/m7kni/brewmdm-control-plane/internal/email"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointlogstream"
	"github.com/m7kni/brewmdm-control-plane/internal/export"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/lifecycledeadline"
	"github.com/m7kni/brewmdm-control-plane/internal/maintenance"
	"github.com/m7kni/brewmdm-control-plane/internal/maintenancewindow"
	mdmenrol "github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mirrorassignment"
	"github.com/m7kni/brewmdm-control-plane/internal/mirrormaterialization"
	"github.com/m7kni/brewmdm-control-plane/internal/nodes"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/onboarding"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
	"github.com/m7kni/brewmdm-control-plane/internal/packagerollup"
	"github.com/m7kni/brewmdm-control-plane/internal/packagetaxonomy"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/policyack"
	"github.com/m7kni/brewmdm-control-plane/internal/policyassignmentstate"
	"github.com/m7kni/brewmdm-control-plane/internal/policyread"
	"github.com/m7kni/brewmdm-control-plane/internal/policyterm"
	"github.com/m7kni/brewmdm-control-plane/internal/quota"
	"github.com/m7kni/brewmdm-control-plane/internal/remediation"
	"github.com/m7kni/brewmdm-control-plane/internal/report"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	"github.com/m7kni/brewmdm-control-plane/internal/retentionpolicy"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesurfacestatus"
	"github.com/m7kni/brewmdm-control-plane/internal/sbom"
	"github.com/m7kni/brewmdm-control-plane/internal/sbom/validation"
	"github.com/m7kni/brewmdm-control-plane/internal/schedule"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/scim"
	"github.com/m7kni/brewmdm-control-plane/internal/scriptwork"
	"github.com/m7kni/brewmdm-control-plane/internal/serverlimits"
	"github.com/m7kni/brewmdm-control-plane/internal/store/externaldevicemetadatadb"
	operationtransport "github.com/m7kni/brewmdm-control-plane/internal/transport"
	"github.com/m7kni/brewmdm-control-plane/internal/ubuntuupdates"
	"github.com/m7kni/brewmdm-control-plane/internal/update"
	"github.com/m7kni/brewmdm-control-plane/internal/upgradesafety"
	"github.com/m7kni/brewmdm-control-plane/internal/versionceiling"
	"github.com/m7kni/brewmdm-control-plane/internal/versionlock"
	"github.com/m7kni/brewmdm-control-plane/internal/vettedcommand"
	"github.com/m7kni/brewmdm-control-plane/internal/webui"
	cataloguelimits "github.com/m7kni/brewmdm-protocol/go/catalogue"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	protocolruntime "github.com/m7kni/brewmdm-protocol/go/protocol"
	reportlimits "github.com/m7kni/brewmdm-protocol/go/report"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logFailure := newStartupFailureLogger(config.Environment(os.Getenv("BREWMDM_DEPLOYMENT_ENVIRONMENT")))
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		// Operator commands retain their explicit CLI diagnostics. The daemon
		// reports through its OTLP logger before shutdown, never stderr fallback.
		if len(os.Args) > 1 && !logADEOperatorFailure(os.Stderr, os.Args[1:], err) {
			logFailure(os.Stderr, err)
		}
		os.Exit(1)
	}
}

type startupSubsystem string

const (
	startupSubsystemReceiptMaintenance        startupSubsystem = "receipt-maintenance"
	startupSubsystemRuntime                   startupSubsystem = "runtime"
	startupSubsystemDevelopmentAuthentication startupSubsystem = "development-authentication"
)

type startupFailure struct {
	subsystem startupSubsystem
	cause     error
}

func newStartupFailure(subsystem startupSubsystem, cause error) error {
	if cause == nil {
		return nil
	}
	return &startupFailure{subsystem: subsystem, cause: cause}
}

func (*startupFailure) Error() string { return "startup subsystem unavailable" }

func (failure *startupFailure) Unwrap() error { return failure.cause }

func startupFailureSubsystem(err error) startupSubsystem {
	if receiptMaintenanceFailureReason(err) != "" {
		return startupSubsystemReceiptMaintenance
	}
	var failure *startupFailure
	if errors.As(err, &failure) && failure.subsystem == startupSubsystemDevelopmentAuthentication {
		return failure.subsystem
	}
	return startupSubsystemRuntime
}

type startupFailureLogger func(io.Writer, error)

// newStartupFailureLogger selects disclosure once while the process starts.
// Unknown environments use the production-safe logger because configuration
// validation may itself have failed.
func newStartupFailureLogger(environment config.Environment) startupFailureLogger {
	switch environment {
	case config.EnvironmentDevelopment, config.EnvironmentTest:
		return logVerboseStartupFailure
	default:
		return logStartupFailure
	}
}

func logStartupFailure(output io.Writer, err error) {
	logStartupFailureWithAttributes(output, err, nil)
}

func logVerboseStartupFailure(output io.Writer, err error) {
	if _, rule := startupClosedCause(err); rule != "" {
		logStartupFailure(output, err)
		return
	}
	logStartupFailureWithAttributes(output, err, []any{"error.cause", startupFailureCause(err)})
}

func startupFailureCause(err error) string {
	var failure *startupFailure
	if errors.As(err, &failure) && failure.cause != nil {
		return failure.cause.Error()
	}
	return err.Error()
}

func logStartupFailureWithAttributes(output io.Writer, err error, disclosure []any) {
	step, rule := startupClosedCause(err)
	subsystem := string(startupFailureSubsystem(err))
	if step == obs.StepOIDCBinding {
		subsystem = string(obs.StepOIDCBinding)
	}
	attributes := []any{
		"brewmdmd startup failed",
		"error.type", "unavailable",
		"error.subsystem", subsystem,
	}
	if reason := receiptMaintenanceFailureReason(err); reason != "" {
		attributes = append(attributes, "error.reason", reason)
	}
	if rule != "" {
		attributes = append(attributes, "error.cause", string(rule))
		outcome := schemaCLIOutcome(rule, err)
		if outcome != "" {
			attributes = append(attributes, "error.outcome", outcome)
		}
		if action := obs.SchemaAction(rule); action != "" && action != outcome {
			attributes = append(attributes, "error.action", action)
		}
		if names := unlistedAuditEventTypes(err); len(names) != 0 {
			attributes = append(attributes, "error.audit_event_types", names)
		}
		if key, _, ok := config.FailureDetails(err); ok {
			attributes = append(attributes, "config.key", string(key))
		}
	}
	attributes = append(attributes, disclosure...)
	slog.New(slog.NewJSONHandler(output, nil)).Error(attributes[0].(string), attributes[1:]...)
}

func run(ctx context.Context, arguments []string, stdout io.Writer) error {
	if len(arguments) > 0 && arguments[0] == "mdm-ade" {
		return runADESyncCommand(ctx, arguments[1:], stdout)
	}
	if len(arguments) > 0 && (arguments[0] == "mdm-import-ade" || arguments[0] == "mdm-ade-account") {
		return runADECommand(ctx, arguments, stdout)
	}
	switch len(arguments) {
	case 4:
		if arguments[0] == "mdm-import-push" {
			return runMDMPushImport(ctx, arguments[1], arguments[2], arguments[3]) // #nosec G602 -- this case requires exactly four arguments.
		}
		if arguments[0] == "mdm-issuing-install" {
			return mdmenrol.InstallIssuingCertificate(arguments[1], arguments[2], arguments[3]) // #nosec G602 -- this case requires exactly four arguments.
		}
		if arguments[0] == "mdm-enrollment-profile" {
			rights, err := parseMDMEnrollmentRights(arguments[3]) // #nosec G602 - this case requires exactly four arguments.
			if err != nil {
				return err
			}
			return runMDMEnrollmentProfile(ctx, arguments[1], arguments[2], rights) // #nosec G602 - this case requires exactly four arguments.
		}
	case 3:
		if arguments[0] == "mdm-enrollment-profile" {
			return runMDMEnrollmentProfile(ctx, arguments[1], arguments[2], mdmenrol.AccessRights) // #nosec G602 -- this case requires exactly three arguments.
		}
	case 0:
		return runServer(ctx)
	case 2:
		if arguments[0] == recoveryCheckCommand && arguments[1] == "--config-only" { // #nosec G602 -- this case requires exactly two arguments.
			return runRecoveryConfigCheck(stdout)
		}
		if arguments[0] == "mdm-bootstrap" {
			return mdmenrol.BootstrapHierarchy(arguments[1]) // #nosec G602 -- this case requires exactly two arguments.
		}
		if arguments[0] == "mdm-issuing-request" {
			return mdmenrol.RequestIssuingCertificate(arguments[1]) // #nosec G602 -- this case requires exactly two arguments.
		}
		if arguments[0] == "mdm-restore-renewal-profile" {
			return runMDMRestoreRenewalProfile(ctx, arguments[1]) // #nosec G602 -- this case requires exactly two arguments.
		}
		if arguments[0] == oidcConfigCommand {
			return runOIDCConfigCommand(ctx, arguments[1], stdout) // #nosec G602 -- this case requires exactly two arguments.
		}
	case 1:
		if arguments[0] == nestedKeyReportCommand {
			return runNestedKeyReport(ctx, stdout)
		}
		if arguments[0] == payloadReportCommand {
			return runPayloadReport(ctx, stdout)
		}
		if arguments[0] == displayNameReportCommand {
			return runDisplayNameReport(ctx, stdout)
		}
		if arguments[0] == userDisplayNameReportCommand {
			return runUserDisplayNameReport(ctx, stdout)
		}
		if arguments[0] == recoveryCheckCommand {
			return runRecoveryCheck(ctx, stdout)
		}
		if arguments[0] == copyPackagesCommand {
			return runCopyPackages(ctx, stdout)
		}
	}
	return errors.New("unsupported brewmdmd command")
}

var (
	startupSBOMValidator = newProductionSBOMValidator
	startupConsole       = webui.HandlerWithFaro
)

func runServer(ctx context.Context) (resultErr error) {
	// A refused configuration uses only the reserved bootstrap diagnostic
	// lifecycle; it cannot continue normal startup or use a fallback transport.
	logger := obs.NewLogger(slog.LevelInfo)
	processConfig, startupAuthentication, err := loadServingConfiguration(os.LookupEnv)
	if err != nil {
		reportInvalidStartupConfiguration(ctx, err, logger)
		return err
	}
	// Preserve the deployment-owned origins and signing provision even when
	// the device runtime cannot be composed yet.
	mdmHostProcess := processConfig
	if !mdmDeviceInfrastructureConfigured(processConfig.MDM) {
		processConfig.MDM = nil
	}
	logger = obs.NewLogger(processConfig.LogLevel)
	resource := obs.Resource{
		ReleaseVersion:        processConfig.ReleaseVersion,
		DeploymentEnvironment: obs.Environment(processConfig.Environment),
		TelemetryEnvironment:  processConfig.TelemetryEnvironment,
		RuntimeName:           obs.RuntimeGo,
		TraceSampleRatio:      &processConfig.TraceSampleRatio,
	}
	telemetry, err := obs.NewTelemetry(resource, logger)
	if err != nil {
		logger.ErrorContext(ctx, "brewmdmd startup failed", "error.type", "unavailable", "error.subsystem", "telemetry")
		return err
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if resultErr != nil {
			recordStartupFailure(obs.WithLogger(shutdownCtx, logger), resultErr)
		}
		resultErr = errors.Join(resultErr, telemetry.Shutdown(shutdownCtx))
	}()
	ctx = obs.WithLogger(ctx, logger)
	gateway, err := obs.NewGatewayWithProviders(logger, telemetry.GatewayResource(), telemetry.MeterProvider, telemetry.TracerProvider)
	if err != nil {
		return err
	}

	var localHealth nodes.LocalHealth
	applicationPool, closeApplicationPool, err := openPoolWithHealth(ctx, processConfig.DatabaseURL, obs.DatabaseApplication, &localHealth)
	if err != nil {
		return err
	}
	defer closeApplicationPool()
	if err := applicationPool.Ping(ctx); err != nil {
		return errors.New("application database is unavailable")
	}
	if err := verifyDatabaseRole(ctx, applicationPool, "brewmdm_app"); err != nil {
		return errors.New("application database authority is invalid")
	}
	if err := preflightInstanceKeys(ctx, applicationPool, processConfig, startupAuthentication.mailQuota, false); err != nil {
		return err
	}
	if err := verifyServingTrustBeforeSchema(ctx, applicationPool, processConfig, startupAuthentication.trust); err != nil {
		return err
	}
	// The hosted credential asset key is independent of enrolment and push
	// setup. Without it, new credential asset writes still refuse to seal,
	// and schema preparation still refuses any conversion that needs the key.
	assetKeys, err := loadMDMAssetKeys(processConfig)
	if err != nil {
		return errors.New("BREWMDM_MDM_ASSET_KEY_REFERENCE is unavailable")
	}
	if err := prepareSchemaWithAssetKeys(ctx, processConfig, startupAuthentication.mailQuota, assetKeys); err != nil {
		return err
	}
	if err := access.ApplyReleaseGains(ctx, applicationPool); err != nil {
		return err
	}
	receiptMaintenance, closeReceiptMaintenance, err := newReceiptMaintenanceRuntime(ctx, processConfig, logger)
	if err != nil {
		return err
	}
	defer closeReceiptMaintenance()
	if err := preflightInstanceKeys(ctx, applicationPool, processConfig, startupAuthentication.mailQuota, true); err != nil {
		return err
	}
	if processConfig.PreauthorizedEnrollmentConfigured() {
		if err := endpoint.ValidateStoredLookupKeyVersions(
			ctx,
			applicationPool,
			processConfig.PreauthorizedEnrollmentLookupKeyVersion,
			processConfig.PreauthorizedEnrollmentPreviousLookupKeyVersion,
		); err != nil {
			return err
		}
	}
	auditAppender := audit.NewPostgresAppender()
	adminLimits, err := adminapi.LimitsV1()
	if err != nil {
		return err
	}
	endpointUpdateService := update.NewService(applicationPool, auditAppender, update.ConcurrentManifestVerifier, update.ConcurrentRollbackVerifier)
	diagnosticsService := diagnostics.NewService(applicationPool, auditAppender)
	endpointLogStreamRepository := endpointlogstream.NewPostgresRepository(applicationPool)
	endpointLogStreamService := endpointlogstream.New(endpointLogStreamRepository, endpointlogstream.P1363Verifier{}, endpointLogStreamRepository)
	if err := endpointUpdateService.ConfigureReleaseReadPageItems(adminLimits.PageItems); err != nil {
		return err
	}
	endpointUpdatePackageStore, err := update.NewPackageStore(processConfig.EndpointUpdatePackageRoot)
	if err != nil {
		return err
	}
	defer func() { _ = endpointUpdatePackageStore.Close() }()
	endpointUpdatePackageService := update.NewPackageService(applicationPool, endpointUpdatePackageStore)
	agentEndpointUpdateRoutes := httpapi.AgentEndpointUpdateRoutesConfig{
		Authority: httpapi.NewAgentSessionAuthorizer(applicationPool),
		Resolver:  endpointUpdateService,
		Stager:    endpointUpdateService,
		Reporter:  endpointUpdateService,
	}
	agentDiagnosticsRoutes := httpapi.AgentDiagnosticsRoutesConfig{Authority: httpapi.NewAgentSessionAuthorizer(applicationPool), Resolver: diagnosticsService}
	agentEndpointLogStreamRoutes := httpapi.AgentEndpointLogStreamRoutesConfig{Authority: httpapi.NewAgentSessionAuthorizer(applicationPool), Service: endpointLogStreamService}
	runtimeSurfaceStatusRoutes := httpapi.RuntimeSurfaceStatusRoutesConfig{Authority: httpapi.NewAgentSessionAuthorizer(applicationPool), Service: runtimesurfacestatus.NewService(applicationPool)}
	upgradeSafetyAuthority := upgradesafety.NewOperationAuthority(applicationPool)
	upgradeSafetyService := upgradesafety.NewService(applicationPool, upgradeSafetyAuthority, upgradeSafetyAuthority)
	upgradeSafetyRoutes := httpapi.UpgradeSafetyRoutesConfig{Authority: httpapi.NewAgentSessionAuthorizer(applicationPool), Reporter: upgradeSafetyService}
	policyKeys, err := policy.NewStaticWrappingKeyProvider(1, processConfig.PolicyWrappingKey())
	if err != nil {
		return err
	}
	commandService := command.NewStore(applicationPool, auditAppender).WithPolicyKeys(policyKeys)
	commandAnalyticsStore := commandanalytics.NewStore(applicationPool)
	commandAnalyticsControl := commandanalyticscontrol.NewService(applicationPool)
	groupMaximumMembers := uint64(fleetconfig.ServerLimits().MaximumTargets) // #nosec G115 -- a positive count from the limits authority.
	groupService := groups.NewService(applicationPool, groups.Limits{
		PageItems: adminLimits.PageItems, CursorUTF8Bytes: adminLimits.CursorUTF8Bytes, ResponseBytes: adminLimits.ResponseBytes,
		NameUTF8Bytes: adminLimits.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: adminLimits.DeviceGroupDescriptionUTF8Bytes,
		MaximumTargets: groupMaximumMembers,
	})
	catalogueRequestPolicy := quota.CatalogueRequestPolicy{
		LocalUserMaximum: cataloguelimits.CatalogueV1RequestUserMaximum,
		LocalUserWindow:  time.Duration(cataloguelimits.CatalogueV1RequestUserWindowSeconds) * time.Second,
	}
	catalogueRequestAdmission, err := quota.NewCatalogueRequestController(catalogueRequestPolicy)
	if err != nil {
		return err
	}
	quotaMaintenance, err := quota.NewResolvedIdentityMaintenanceController(catalogueRequestPolicy)
	if err != nil {
		return err
	}
	catalogueCommand, err := catalogue.NewCommandDeviceSelfInstallCreator(commandService)
	if err != nil {
		return err
	}
	agentCatalogueService, err := catalogue.NewPostgresAgentService(applicationPool, catalogueRequestAdmission, catalogueCommand)
	if err != nil {
		return err
	}
	agentCatalogueRoutes := httpapi.AgentCatalogueRoutesConfig{
		Authority: httpapi.NewAgentSessionAuthorizer(applicationPool), Service: agentCatalogueService,
		IngressBytes: deviceauthv2.DeviceAuthenticationV2AuthenticationIngressBytes,
	}
	if err := reportPolicySigningKey(ctx, applicationPool, policyKeys, logger); err != nil {
		return err
	}
	policyService := policy.NewService(applicationPool, policyKeys, auditAppender)
	agentRoutes, err := httpapi.NewAgentRoutesConfig(applicationPool, auditAppender, policyService, processConfig.PublicOrigin)
	if err != nil {
		return err
	}
	rotationRoutes := httpapi.AgentRotationRoutesConfig{
		Service: device.NewRotationService(applicationPool, auditAppender, nil, commandService),
	}
	ownerSessions := auth.NewStore(applicationPool, auditAppender)
	effectivePolicyExplainerRoutes := httpapi.EffectivePolicyExplainerRoutesConfig{
		Sessions: ownerSessions, Explainer: policyService, ExpectedOrigin: processConfig.PublicOrigin, ResponseBytes: adminLimits.ResponseBytes,
	}
	policyAssignmentStateRoutes := httpapi.PolicyAssignmentStateRoutesConfig{
		Sessions: ownerSessions, Reader: policyassignmentstate.NewService(applicationPool), ExpectedOrigin: processConfig.PublicOrigin, ResponseBytes: adminLimits.ResponseBytes,
	}
	apiTokenService, err := newServingAPITokenService(applicationPool)
	if err != nil {
		return err
	}
	apiTokenRoutes := httpapi.APITokenRoutesConfig{
		Sessions: ownerSessions, Service: apiTokenService, ExpectedOrigin: processConfig.PublicOrigin,
	}
	fleetConfigService, err := fleetconfig.NewService(applicationPool, fleetconfig.ServerLimits())
	if err != nil {
		return err
	}
	fleetConfigRoutes := httpapi.FleetConfigRoutesConfig{
		Tokens: apiTokenService, Sessions: ownerSessions, Service: fleetConfigService, ExpectedOrigin: processConfig.PublicOrigin,
	}
	fleetConfigApplyService, err := fleetconfig.NewApplyService(applicationPool, fleetconfig.ServerLimits(), apiTokenService, groupService, brewfile.NewService(applicationPool, policyService), policyService, auditAppender)
	if err != nil {
		return err
	}
	fleetConfigApplyRoutes := httpapi.FleetConfigApplyRoutesConfig{Service: fleetConfigApplyService}
	externalDeviceMetadataRoutes := httpapi.ExternalDeviceMetadataRoutesConfig{
		Sessions:       ownerSessions,
		Service:        externaldevicemetadatadb.NewReadService(applicationPool),
		ExpectedOrigin: processConfig.PublicOrigin,
		ResponseBytes:  adminLimits.ResponseBytes,
	}
	ownerEnrollmentRoutes := httpapi.OwnerEnrollmentRoutesConfig{
		Sessions:       ownerSessions,
		Service:        httpapi.NewOwnerEnrollmentService(applicationPool, auditAppender),
		ExpectedOrigin: processConfig.PublicOrigin,
	}
	var preauthorizedEnrollmentRoutes *httpapi.PreauthorizedEnrollmentRoutesConfig
	var portalAgentAuthorizer *endpoint.PreauthorizedEnrollmentService
	if processConfig.PreauthorizedEnrollmentConfigured() {
		preauthorizedService, err := endpoint.NewPreauthorizedEnrollmentService(
			applicationPool,
			auditAppender,
			processConfig.PreauthorizedEnrollmentLookupKeyVersion,
			processConfig.PreauthorizedEnrollmentLookupKey(),
		)
		if err != nil {
			return err
		}
		preauthorizedEnrollmentRoutes = &httpapi.PreauthorizedEnrollmentRoutesConfig{
			Sessions:       ownerSessions,
			Service:        preauthorizedService,
			ExpectedOrigin: processConfig.PublicOrigin,
		}
		preauthorizedAgentService, err := endpoint.NewPreauthorizedEnrollmentPrepareServiceWithPrevious(
			applicationPool,
			processConfig.PreauthorizedEnrollmentLookupKeyVersion,
			processConfig.PreauthorizedEnrollmentLookupKey(),
			processConfig.PreauthorizedEnrollmentPreviousLookupKeyVersion,
			processConfig.PreauthorizedEnrollmentPreviousLookupKey(),
		)
		if err != nil {
			return err
		}
		agentRoutes.PreauthorizedClaims = preauthorizedAgentService
		portalAgentAuthorizer = preauthorizedService
	}
	ownerRevocationRoutes := httpapi.OwnerRevocationRoutesConfig{
		Sessions:       ownerSessions,
		Service:        device.NewOwnerRevocationService(applicationPool, auditAppender, commandService),
		ExpectedOrigin: processConfig.PublicOrigin,
	}
	ownerRetirementRoutes := httpapi.OwnerRetirementRoutesConfig{
		Sessions:       ownerSessions,
		Service:        device.NewOwnerRetirementService(applicationPool, auditAppender, commandService, adminLimits.EndpointRetirementMaximumDevices),
		ExpectedOrigin: processConfig.PublicOrigin,
		MaximumDevices: adminLimits.EndpointRetirementMaximumDevices,
	}
	deviceErasureRoutes := httpapi.DeviceErasureRoutesConfig{
		Sessions:       ownerSessions,
		Service:        device.NewErasureService(applicationPool, auditAppender),
		ExpectedOrigin: processConfig.PublicOrigin,
	}
	ownerOperationService := httpapi.NewOwnerOperationServiceWithGroups(commandService, adminLimits.PageItems, groupService)
	ownerOperationRoutes := httpapi.OwnerOperationRoutesConfig{
		Sessions: ownerSessions, Service: ownerOperationService, ExpectedOrigin: processConfig.PublicOrigin,
		IngressBytes: protocolruntime.OperationCommandIngressBytes, CursorUTF8Bytes: adminLimits.CursorUTF8Bytes,
		PackageIdentityUTF8Bytes: protocolruntime.OperationCommandPackageIdentityUtf8Bytes, MaximumTargets: protocolruntime.OperationCommandOperationTargets,
		ResponseBytes: adminLimits.ResponseBytes,
	}
	packageTaxonomyService := packagetaxonomy.NewService(applicationPool)
	policyTermRoutes := httpapi.PolicyTermRoutesConfig{
		Sessions: ownerSessions, AgentAuthority: httpapi.NewAgentSessionAuthorizer(applicationPool),
		Evidence: policyterm.NewEvidenceService(applicationPool), Activation: policyService,
		Conformance: conformance.NewService(applicationPool, adminLimits.PageItems), Remediation: ownerOperationService,
		Taxonomy: packageTaxonomyService, ExpectedOrigin: processConfig.PublicOrigin, ResponseBytes: adminLimits.ResponseBytes,
		Ceilings: versionceiling.NewService(applicationPool, adminLimits.PageItems), CeilingAuthoring: policyService,
	}
	ownerCampaignRoutes := httpapi.NewOwnerCampaignRoutesConfig(ownerSessions, httpapi.NewOwnerCampaignService(campaign.NewStore(applicationPool, commandService), groupService), processConfig.PublicOrigin, adminLimits)
	agentRollout, err := newAgentRolloutService(processConfig, applicationPool)
	if err != nil {
		return fmt.Errorf("configure automatic agent rollout: %w", err)
	}
	deviceGroupRoutes := httpapi.DeviceGroupRoutesConfig{
		AgentRollouts: agentRollout,
		Sessions:      ownerSessions, Service: groupService, ExpectedOrigin: processConfig.PublicOrigin,
		// A roster goes back in one request, so a request may be as large as the
		// response that lists it.
		IngressBytes: adminLimits.ResponseBytes, CursorUTF8Bytes: adminLimits.CursorUTF8Bytes, ResponseBytes: adminLimits.ResponseBytes,
		NameUTF8Bytes: adminLimits.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: adminLimits.DeviceGroupDescriptionUTF8Bytes,
		MaximumTargets: groupMaximumMembers,
	}
	attachmentLimits, err := adminapi.DeviceAttachmentLimitsV1()
	if err != nil {
		return err
	}
	deviceMetadataService, err := devicemeta.NewService(applicationPool, devicemeta.Limits{
		PageItems: adminLimits.PageItems, CursorUTF8Bytes: adminLimits.CursorUTF8Bytes, ResponseBytes: adminLimits.ResponseBytes,
		CustodianLabelUTF8Bytes: adminLimits.CustodianLabelUTF8Bytes, NoteBodyUTF8Bytes: adminLimits.NoteBodyUTF8Bytes,
		DetailImportRows: adminLimits.DeviceDetailImportRows,
		AttachmentBytes:  attachmentLimits.MaximumAttachmentBytes, AttachmentsPerDevice: attachmentLimits.MaximumAttachmentsPerDevice,
	})
	if err != nil {
		return err
	}
	purchasingExpirySweeper := devicemeta.NewPurchasingExpirySweeper(applicationPool, runtimeSettingsSource(applicationPool))
	deviceDetailsRoutes := httpapi.DeviceDetailsRoutesConfig{Sessions: ownerSessions, Service: deviceMetadataService, ExpectedOrigin: processConfig.PublicOrigin, ResponseBytes: adminLimits.ResponseBytes, AttachmentBytes: attachmentLimits.MaximumAttachmentBytes}
	deviceMetadataRoutes := httpapi.DeviceMetadataRoutesConfig{Sessions: ownerSessions, Service: deviceMetadataService, ExpectedOrigin: processConfig.PublicOrigin, Limits: devicemeta.Limits{
		PageItems: adminLimits.PageItems, CursorUTF8Bytes: adminLimits.CursorUTF8Bytes, ResponseBytes: adminLimits.ResponseBytes,
		CustodianLabelUTF8Bytes: adminLimits.CustodianLabelUTF8Bytes, NoteBodyUTF8Bytes: adminLimits.NoteBodyUTF8Bytes,
	}}
	deviceFactsService := devicefacts.NewService(applicationPool)
	deviceFactsRoutes := httpapi.DeviceFactsRoutesConfig{
		Authority: httpapi.NewAgentSessionAuthorizer(applicationPool), Sessions: ownerSessions,
		Service: deviceFactsService, ExpectedOrigin: processConfig.PublicOrigin,
	}
	exportService, err := export.NewService(applicationPool)
	if err != nil {
		return err
	}
	operationScheduleLimits := schedule.Limits{
		PageItems: adminLimits.PageItems, CursorUTF8Bytes: adminLimits.CursorUTF8Bytes, ResponseBytes: adminLimits.ResponseBytes,
		MaximumTargets: campaign.MaximumTargets(), MaximumLeadSeconds: adminLimits.OperationScheduleMaximumLeadSeconds,
		MaximumWindowSeconds: adminLimits.OperationScheduleMaximumWindowSeconds,
	}
	operationScheduleService, err := schedule.NewService(applicationPool, commandService, groupService, operationScheduleLimits, auditAppender)
	if err != nil {
		return err
	}
	maintenanceWindowService := maintenancewindow.NewService(applicationPool)
	if err := operationScheduleService.SetMaintenanceWindowGate(maintenanceWindowService); err != nil {
		return err
	}
	operationScheduleRoutes := httpapi.OperationScheduleRoutesConfig{
		Sessions: ownerSessions, Service: operationScheduleService, ExpectedOrigin: processConfig.PublicOrigin,
		// A request lists its devices, so it may be as large as the answer that does.
		IngressBytes: adminLimits.ResponseBytes, Limits: operationScheduleLimits,
	}
	maintenanceWindowRoutes := httpapi.MaintenanceWindowRoutesConfig{
		Sessions: ownerSessions, Service: maintenanceWindowService, ExpectedOrigin: processConfig.PublicOrigin,
	}
	agentOperationRoutes := operationtransport.Config{
		Resolver: operationtransport.NewPostgresAuthorityResolver(applicationPool), Service: commandService,
		TrustDevice: func(ctx context.Context, endpointID string) { httpapi.SetTrustedRequestDevice(ctx, endpointID) },
	}
	enrollmentClaimQueueRoutes := httpapi.EnrollmentClaimQueueRoutesConfig{
		Sessions: ownerSessions, Reads: httpapi.NewEnrollmentClaimQueueService(applicationPool, adminLimits.PageItems),
		ExpectedOrigin: processConfig.PublicOrigin, CursorUTF8Bytes: adminLimits.CursorUTF8Bytes,
		ResponseBytes: adminLimits.ResponseBytes,
	}
	inventoryService := inventory.NewService(applicationPool, auditAppender)
	availabilityService, err := catalogue.NewAvailabilityService(applicationPool)
	if err != nil {
		return err
	}
	if err := publishEmbeddedAvailability(ctx, availabilityService, embedded.Registry, logger); err != nil {
		return err
	}
	runtimeSettings := runtimesettings.NewStore(applicationPool, runtimesettings.Shipped)
	installGeneralSessionLifetimes(runtimeSettings)
	warnRetiredConfigurationKeys(processConfig, logger)
	warnLabBuild(capture.LabBuild(), logger)
	advisoryRuntime, err := advisory.NewRuntime(ctx, applicationPool, processConfig.Advisory, advisory.WithProviderSwitch(advisoryProvidersSwitch(runtimeSettings)))
	if err != nil {
		return err
	}
	complianceService := compliance.NewService(applicationPool, auditAppender)
	brewConfigurationService := brewconfiguration.NewService(applicationPool)
	mirrorAssignmentService := mirrorassignment.NewService(mirrorassignment.NewPostgresRepository(applicationPool))
	mirrorMaterializationService := mirrormaterialization.NewService(mirrormaterialization.NewPostgresRepository(applicationPool, policyService))
	customAttributeService := customattribute.NewService(applicationPool)
	dependencyEdgeService := dependencyedge.NewService(applicationPool)
	agentWaveTwoRoutes := httpapi.AgentWaveTwoRoutesConfig{
		Authority:  httpapi.NewAgentSessionAuthorizer(applicationPool),
		Inventory:  httpapi.NewAgentInventoryHTTPServiceWithAdvisoryRefresh(inventoryService, advisoryRuntime.Scheduler),
		Policy:     policyService,
		Compliance: httpapi.NewAgentComplianceHTTPService(complianceService),
	}
	ownerReads := ownerread.NewService(applicationPool, adminLimits.PageItems, adminLimits.ResponseBytes).WithPolicyKeys(policyKeys)
	ownerWaveTwoRoutes := httpapi.OwnerWaveTwoRoutesConfig{
		Sessions: ownerSessions, Reads: ownerReads, Activation: policyService, Compliance: complianceService, BreachGroups: groupService,
		ExpectedOrigin: processConfig.PublicOrigin, CursorUTF8Bytes: adminLimits.CursorUTF8Bytes, ResponseBytes: adminLimits.ResponseBytes,
	}
	ownerEndpointUpdateRoutes := httpapi.OwnerEndpointUpdateRoutesConfig{
		Sessions: ownerSessions, Service: endpointUpdateService, ExpectedOrigin: processConfig.PublicOrigin,
		CursorUTF8Bytes: adminLimits.CursorUTF8Bytes, ResponseBytes: adminLimits.ResponseBytes,
	}
	ownerDiagnosticsRoutes := httpapi.OwnerDiagnosticsRoutesConfig{Sessions: ownerSessions, Service: diagnosticsService, ExpectedOrigin: processConfig.PublicOrigin}
	ownerEndpointLogStreamRoutes := httpapi.OwnerEndpointLogStreamRoutesConfig{Sessions: ownerSessions, Service: endpointLogStreamService, ExpectedOrigin: processConfig.PublicOrigin}
	agentBrewConfigurationRoutes := httpapi.AgentBrewConfigurationRoutesConfig{Authority: httpapi.NewAgentSessionAuthorizer(applicationPool), Resolver: brewConfigurationService, Reporter: brewConfigurationService}
	agentMirrorAssignmentRoutes := httpapi.AgentMirrorAssignmentRoutesConfig{Authority: httpapi.NewAgentSessionAuthorizer(applicationPool), Service: mirrorAssignmentService}
	policyAcknowledgementRoutes := httpapi.PolicyAcknowledgementRoutesConfig{Authority: httpapi.NewAgentSessionAuthorizer(applicationPool), Service: policyack.NewService(applicationPool)}
	ownerBrewConfigurationRoutes := httpapi.OwnerBrewConfigurationRoutesConfig{Sessions: ownerSessions, Service: brewConfigurationService, ExpectedOrigin: processConfig.PublicOrigin}
	ownerMirrorAssignmentRoutes := httpapi.OwnerMirrorAssignmentRoutesConfig{Sessions: ownerSessions, Service: mirrorAssignmentService, ExpectedOrigin: processConfig.PublicOrigin}
	mirrorMaterializationRoutes := httpapi.MirrorMaterializationRoutesConfig{Sessions: ownerSessions, Authority: httpapi.NewAgentSessionAuthorizer(applicationPool), Service: mirrorMaterializationService, ExpectedOrigin: processConfig.PublicOrigin}
	agentCommandRoutes := httpapi.AgentCommandRoutesConfig{Authority: httpapi.NewAgentSessionAuthorizer(applicationPool), Resolver: commandService, Reporter: commandService, IngressBytes: protocolruntime.OperationCommandIngressBytes}
	commandAnalyticsRoutes := httpapi.CommandAnalyticsRoutesConfig{Authority: httpapi.NewAgentSessionAuthorizer(applicationPool), Reporter: commandAnalyticsStore, UserOriginReporter: commandAnalyticsStore}
	ownerCommandRoutes := httpapi.OwnerCommandRoutesConfig{Sessions: ownerSessions, Service: commandService, Groups: commandGroupResolver{service: groupService}, ExpectedOrigin: processConfig.PublicOrigin, RequestBytes: protocolruntime.OperationCommandIngressBytes}
	agentCustomAttributeRoutes := httpapi.AgentCustomAttributeRoutesConfig{Authority: httpapi.NewAgentSessionAuthorizer(applicationPool), Resolver: customAttributeService, Reporter: customAttributeService}
	ownerCustomAttributeRoutes := httpapi.OwnerCustomAttributeRoutesConfig{Sessions: ownerSessions, Service: customAttributeService, ExpectedOrigin: processConfig.PublicOrigin}
	dependencyEdgeRoutes := httpapi.DependencyEdgeRoutesConfig{Authority: httpapi.NewAgentSessionAuthorizer(applicationPool), Reporter: dependencyEdgeService}
	// Tap dispatch is off: no authoring is composed, so the server accepts no
	// tap operation, and the agent transport below offers none.
	tapRoutes := httpapi.TapRoutesConfig{
		Sessions: ownerSessions, Reads: ownerReads, ExpectedOrigin: processConfig.PublicOrigin,
		IngressBytes: protocolruntime.OperationCommandIngressBytes, MaximumTargets: protocolruntime.OperationCommandOperationTargets, ResponseBytes: adminLimits.ResponseBytes,
	}
	endpointUpdatePackageRoutes := httpapi.EndpointUpdatePackageRoutesConfig{
		Sessions: ownerSessions, Authority: httpapi.NewAgentSessionAuthorizer(applicationPool), Service: endpointUpdatePackageService,
		ExpectedOrigin: processConfig.PublicOrigin,
	}
	fleetDepthRoutes := httpapi.FleetDepthRoutesConfig{
		Sessions: ownerSessions, Reads: ownerReads, ExpectedOrigin: processConfig.PublicOrigin,
		CursorUTF8Bytes: adminLimits.CursorUTF8Bytes, ResponseBytes: adminLimits.ResponseBytes,
	}
	packageRollupService := packagerollup.NewService(applicationPool, adminLimits.PageItems)
	packageRollupRoutes := httpapi.PackageRollupRoutesConfig{
		Sessions: ownerSessions, Reads: packageRollupService,
		ExpectedOrigin: processConfig.PublicOrigin, QueryUTF8Bytes: adminLimits.CursorUTF8Bytes, ResponseBytes: adminLimits.ResponseBytes,
	}
	versionLocks := versionlock.NewService(applicationPool)
	versionLockVisibility := versionlock.NewVisibilityService(applicationPool, adminLimits.PageItems)
	versionLockRoutes := httpapi.VersionLockRoutesConfig{
		Sessions: ownerSessions, Reads: versionLockVisibility, Author: versionLocks, GroupLocks: versionLocks, CompareManifests: versionLockVisibility.CompareManifests,
		ExpectedOrigin: processConfig.PublicOrigin, ResponseBytes: adminLimits.ResponseBytes,
	}
	versionLockReceiptRoutes := httpapi.VersionLockReceiptRoutesConfig{
		Authority: httpapi.NewAgentSessionAuthorizer(applicationPool), Service: versionLocks,
	}
	tapTrustReportRoutes := httpapi.TapTrustReportRoutesConfig{
		Authority: httpapi.NewAgentSessionAuthorizer(applicationPool), Service: policyService,
	}
	lifecycleDeadlineRoutes := httpapi.LifecycleDeadlineRoutesConfig{
		Sessions: ownerSessions, Reads: lifecycledeadline.NewService(applicationPool, adminLimits.PageItems),
		ExpectedOrigin: processConfig.PublicOrigin, ResponseBytes: adminLimits.ResponseBytes,
	}
	packageTaxonomyRoutes := httpapi.PackageTaxonomyRoutesConfig{
		Sessions: ownerSessions, Reads: packageTaxonomyService, Writes: packageTaxonomyService,
		ExpectedOrigin: processConfig.PublicOrigin, ResponseBytes: adminLimits.ResponseBytes,
	}
	configurableRetentionRoutes := httpapi.ConfigurableRetentionRoutesConfig{
		Sessions: ownerSessions, Service: retentionpolicy.NewService(applicationPool), ExpectedOrigin: processConfig.PublicOrigin,
	}
	thirdPartyPatcherLimits, err := thirdpartypatcher.LoadLimits()
	if err != nil {
		return err
	}
	thirdPartyPatcherService, err := thirdpartypatcher.NewService(applicationPool, runtimeSettings.Organisation)
	if err != nil {
		return err
	}
	thirdPartyPatcherRoutes := httpapi.ThirdPartyPatcherRoutesConfig{
		Sessions: ownerSessions, Service: thirdPartyPatcherService, Limits: thirdPartyPatcherLimits, ExpectedOrigin: processConfig.PublicOrigin,
	}
	licenseRollupRoutes := httpapi.LicenseRollupRoutesConfig{
		Sessions: ownerSessions, Reads: packageRollupService,
		ExpectedOrigin: processConfig.PublicOrigin, ResponseBytes: adminLimits.ResponseBytes,
	}
	advisoryRoutes := httpapi.AdvisoryRoutesConfig{
		Sessions: ownerSessions, Reads: advisory.NewReadService(applicationPool, adminLimits.PageItems, advisory.CatalogueCoverageFromCatalogue(advisoryRuntime.Catalogue)),
		Risk:           advisoryRuntime.Service,
		ExpectedOrigin: processConfig.PublicOrigin, ResponseBytes: adminLimits.ResponseBytes,
	}
	ownerDashboardRoutes := httpapi.OwnerDashboardRoutesConfig{
		Sessions: ownerSessions, Reads: ownerReads, ExpectedOrigin: processConfig.PublicOrigin, ResponseBytes: adminLimits.ResponseBytes,
	}
	accessReads := accessread.NewService(applicationPool, adminLimits.PageItems)
	waveFiveReads := httpapi.WaveFiveReadRoutesConfig{
		Sessions: ownerSessions, Policy: policyread.NewService(applicationPool, adminLimits.PageItems, adminLimits.ResponseBytes), Access: accessReads,
		ExpectedOrigin: processConfig.PublicOrigin, CursorUTF8Bytes: adminLimits.CursorUTF8Bytes, ResponseBytes: adminLimits.ResponseBytes,
	}
	waveFour, err := newServingServices(ctx, applicationPool, processConfig, startupAuthentication, ownerSessions, auditAppender, quotaMaintenance, servingProviderClient(), email.NewSender)
	if err != nil {
		return err
	}
	fleetConfigService.UseGitCredential(waveFour.gitCredential)
	deviceGroupRoutes.Assignments = groups.NewAssignmentReader(groupService, waveFour.secretService)
	if err := accessReads.SetSSOProfileCustody(waveFour.mdmCipherFactory); err != nil {
		return err
	}
	if err := ownerSessions.SetBrowserDisplayCustody(waveFour.mdmCipherFactory); err != nil {
		return err
	}
	if err := ownerReads.SetEmailIndex(waveFour.emailIdentityCustody); err != nil {
		return err
	}
	if err := accessReads.SetEmailIdentityCustody(waveFour.emailIdentityCustody); err != nil {
		return err
	}
	accessLifecycle := access.NewService(applicationPool, auditAppender)
	accessLifecycle.SetEmailAssignmentCustody(waveFour.mdmCipherFactory)
	accessLifecycleRoutes := httpapi.AccessLifecycleRoutesConfig{Sessions: ownerSessions, Service: accessLifecycle, ExpectedOrigin: processConfig.PublicOrigin}
	onboardingRoutes := httpapi.OnboardingRoutesConfig{Sessions: ownerSessions, Service: onboarding.NewService(applicationPool, auditAppender), ExpectedOrigin: processConfig.PublicOrigin}
	advisoryHealthRoutes := httpapi.AdvisoryHealthRoutesConfig{Sessions: ownerSessions, Reader: advisory.NewHealthReader(applicationPool), ExpectedOrigin: processConfig.PublicOrigin}
	node, err := newNodeRegistry(processConfig, applicationPool, telemetry.InstanceID(), logger)
	if err != nil {
		return err
	}
	packages, err := openPackageStorage(waveFour.packageBucket)
	if err != nil {
		return err
	}
	nodeReader := nodes.NewReader(applicationPool).
		WithPackageStorage(packages.verified.Load).
		WithSignInDiscovery(waveFour.signInWatch.failed.Load).
		WithLocalHealth(&localHealth)
	systemNodesRoutes := httpapi.SystemNodesRoutesConfig{Sessions: ownerSessions, Reader: nodeReader, ExpectedOrigin: processConfig.PublicOrigin}
	reportSessions, err := httpapi.NewReportBrowserSessions(ownerSessions, applicationPool)
	if err != nil {
		return err
	}
	commandAnalyticsExportService, err := commandanalyticsexport.NewService(applicationPool)
	if err != nil {
		return err
	}
	commandAnalyticsExportRoutes := httpapi.CommandAnalyticsExportRoutesConfig{Sessions: reportSessions, Service: commandAnalyticsExportService, ExpectedOrigin: processConfig.PublicOrigin}
	commandAnalyticsReadRoutes := httpapi.CommandAnalyticsReadRoutesConfig{
		Sessions: reportSessions, Reads: commandAnalyticsStore, FleetLimit: adminLimits.PageItems,
	}
	commandAnalyticsControlRoutes := httpapi.CommandAnalyticsControlRoutesConfig{Sessions: reportSessions, Service: commandAnalyticsControl, ExpectedOrigin: processConfig.PublicOrigin}
	sbomValidator, err := startupSBOMValidator(ctx, processConfig)
	if err != nil {
		return err
	}
	sbomService, err := newSBOMService(applicationPool, processConfig, sbomValidator, logger)
	if err != nil {
		return err
	}
	if err := sbomService.Bootstrap(ctx); err != nil {
		return err
	}
	sbomRoutes := httpapi.SBOMRoutesConfig{Sessions: reportSessions, Service: sbomService, ExpectedOrigin: processConfig.PublicOrigin}
	vettedCommandService := vettedcommand.NewService(applicationPool, commandService)
	if err := operationScheduleService.SetSavedCheckMaterializer(vettedCommandService); err != nil {
		return err
	}
	vettedCommandRoutes := httpapi.VettedCommandRoutesConfig{
		Sessions: ownerSessions, Service: vettedCommandService,
		ExpectedOrigin: processConfig.PublicOrigin, RequestBytes: protocolruntime.OperationCommandIngressBytes,
	}
	managedScriptRoutes := httpapi.ManagedScriptRoutesConfig{
		Sessions: ownerSessions, Service: managedscript.NewService(applicationPool),
		ExpectedOrigin: processConfig.PublicOrigin, RequestBytes: managedscript.RequestBytes(),
	}
	agentManagedScriptRoutes := httpapi.AgentManagedScriptRoutesConfig{
		Authority: agentWaveTwoRoutes.Authority, Service: managedscript.NewIngress(applicationPool),
	}
	notificationService, err := notification.NewService(applicationPool, waveFour.endpointSecretCipher)
	if err != nil {
		return err
	}
	appleBusiness, err := newAppleBusinessRuntime(ctx, processConfig, runtimeSettings, applicationPool, notificationService, logger, nil)
	if err != nil {
		return err
	}
	var migrationApple migrationwave.AppleBusiness
	appleBusinessActivities := httpapi.AppleBusinessActivityRoutesConfig{Authorize: appleBusinessAuthorizer(applicationPool), Sessions: ownerSessions, ExpectedOrigin: processConfig.PublicOrigin, ResponseBytes: adminLimits.ResponseBytes}
	if appleBusiness != nil {
		deviceMetadataService.WithAppleBusiness(appleBusiness.server)
		if err := appleBusiness.wireActivities(&appleBusinessActivities, runtimeSettings, auditAppender); err != nil {
			return err
		}
		migrationApple = migrationwave.AppleBusiness{ServerID: string(appleBusiness.server), Connected: appleBusinessActivities.Connected, Activities: appleBusiness.activities}
	}
	migrationWaveService, err := migrationwave.NewService(applicationPool, auditAppender, migrationApple)
	if err != nil {
		return err
	}
	migrationWaveRoutes := httpapi.MigrationWaveRoutesConfig{Sessions: ownerSessions, Service: migrationWaveService, ExpectedOrigin: processConfig.PublicOrigin}
	runtimeSettingsRoutes := httpapi.RuntimeSettingsRoutesConfig{
		Sessions: ownerSessions, Service: runtimeSettings, Features: runtimeFeatureStatus(processConfig, runtimeSettings, func(ctx context.Context) (bool, error) {
			return maintenance.ADETokenStored(ctx, applicationPool)
		}, appleBusiness), ExpectedOrigin: processConfig.PublicOrigin,
		OutboundMail: waveFour.outboundMail, PackageStorage: waveFour.packageStorage, GitCredential: waveFour.gitCredential, Intune: waveFour.intuneRuntime.service,
	}
	if err := advisoryRuntime.Service.AttachPublisher(notificationService); err != nil {
		return err
	}
	go advisoryRuntime.Service.RunRiskExpiry(ctx)
	notificationRoutes := httpapi.NotificationRoutesConfig{Sessions: ownerSessions, Service: notificationService, ExpectedOrigin: processConfig.PublicOrigin}
	brewfileRoutes := httpapi.BrewfileRoutesConfig{Sessions: ownerSessions, Service: brewfile.NewService(applicationPool, policyService, auditAppender), ExpectedOrigin: processConfig.PublicOrigin}
	auditExportService, err := auditexport.NewService(applicationPool)
	if err != nil {
		return err
	}
	if err := auditExportService.SetSSOProfileCustody(waveFour.mdmCipherFactory); err != nil {
		return err
	}
	auditStreamSettings := auditstream.DefaultSettings()
	auditStreamService, err := auditstream.NewService(auditstream.Dependencies{
		Pool: applicationPool, Cipher: waveFour.endpointSecretCipher, Audit: auditAppender, Sender: newAuditStreamSender(auditStreamSettings, runtimeSettings), Settings: auditStreamSettings,
	})
	if err != nil {
		return err
	}
	auditExportRoutes := httpapi.AuditExportRoutesConfig{Sessions: reportSessions, Service: auditExportService, Stream: auditStreamService, ExpectedOrigin: processConfig.PublicOrigin}
	scimService, err := scim.NewService(applicationPool)
	if err != nil {
		return err
	}
	scimRoutes := httpapi.SCIMRoutesConfig{Service: scimService, Sessions: reportSessions, ExpectedOrigin: processConfig.PublicOrigin}
	remediationStore := remediation.NewStore(applicationPool)
	remediationRoutes := httpapi.RemediationRoutesConfig{Sessions: ownerSessions, Service: remediationStore, ExpectedOrigin: processConfig.PublicOrigin}
	remediationScheduler, err := remediation.NewScheduler(applicationPool, remediation.NewCommandUpgradeMaterializer(commandService))
	if err != nil {
		return err
	}
	if err := remediationScheduler.SetMaintenanceWindowGate(maintenanceWindowService); err != nil {
		return err
	}
	reportRuntimeLimits := report.Limits{
		MaximumWindowSeconds:          reportlimits.ReportV1MaximumWindowSeconds,
		DefaultWindowSeconds:          reportlimits.ReportV1DefaultWindowSeconds,
		MaximumRowsPerReport:          reportlimits.ReportV1MaximumRowsPerReport,
		MaximumExportBytes:            reportlimits.ReportV1MaximumExportBytes,
		ScheduleCadenceMinimumSeconds: reportlimits.ReportV1ScheduleCadenceMinimumSeconds,
		DefaultScheduleCadenceSeconds: reportlimits.ReportV1DefaultScheduleCadenceSeconds,
		MaximumRecipientsPerSchedule:  reportlimits.ReportV1MaximumRecipientsPerSchedule,
	}
	if reportlimits.ReportV1MaximumRowsPerReport > uint64(math.MaxInt) {
		return errors.New("report row limit exceeds runtime capacity")
	}
	reportGenerator, err := report.NewPostgreSQLGenerator(applicationPool, int(reportlimits.ReportV1MaximumRowsPerReport)) // #nosec G115 -- checked against MaxInt above.
	if err != nil {
		return err
	}
	reportSchedules, err := report.NewScheduleService(applicationPool, reportRuntimeLimits, reportEmailAvailability{enabled: waveFour.emailConfig.Enabled})
	if err != nil {
		return err
	}
	reportRecipients, err := report.NewRecipientDirectory(applicationPool, waveFour.emailIdentityCustody, int(adminLimits.PageItems)) // #nosec G115 -- the admin page bound is a small protocol constant.
	if err != nil {
		return err
	}
	reportRoutes := report.HTTPConfig{
		Sessions: reportSessions, Generator: reportGenerator, Limits: reportRuntimeLimits,
		GeneratedAt: databaseReportTime(applicationPool), Schedules: reportSchedules.WithChangeRecorder(reportScheduleAudit(auditAppender)),
		Recipients: reportRecipients, ExpectedOrigin: processConfig.PublicOrigin,
	}
	exportRoutes := export.HTTPConfig{Sessions: reportSessions, Service: exportService, ExpectedOrigin: processConfig.PublicOrigin}
	reportDueWorker := report.DueWorker{
		Pool: applicationPool, Schedules: report.NewPostgreSQLScheduleStore(applicationPool),
		Generator: reportGenerator, Outbox: report.NewPostgreSQLDigestOutboxWriter(),
	}
	catalogueBrowserService, err := catalogue.NewPostgresBrowserServiceWithActivation(applicationPool, catalogue.BrowserServiceLimits{PageItems: adminLimits.PageItems}, policyService)
	if err != nil {
		return err
	}
	catalogueRoutes := httpapi.CatalogueBrowserRoutesConfig{
		Sessions: ownerSessions, Service: catalogueBrowserService, Availability: availabilityService, ExpectedOrigin: processConfig.PublicOrigin,
		JustificationUTF8Bytes:   cataloguelimits.CatalogueV1JustificationUTF8BytesMaximum,
		RejectionReasonUTF8Bytes: cataloguelimits.CatalogueV1RejectionReasonUTF8BytesMaximum,
		CursorUTF8Bytes:          adminLimits.CursorUTF8Bytes, AvailabilityPageItems: adminLimits.PageItems,
	}
	auditWakeup, err := outbox.NewPostgresAuditWakeupSink(applicationPool)
	if err != nil {
		return err
	}
	auditNotificationBridge, err := notification.NewAuditBridgeDispatcher(applicationPool, auditWakeup, notificationService)
	if err != nil {
		return err
	}
	livenessDetector, err := notification.NewLivenessDetector(applicationPool, auditAppender, config.DefaultEndpointStoppedReportingThreshold)
	if err != nil {
		return err
	}
	livenessDetector.WithThresholdSource(endpointStoppedReportingSource(runtimeSettings))
	auditRemediationBridge, err := remediation.NewAuditFailureHaltDispatcher(applicationPool, auditNotificationBridge)
	if err != nil {
		return err
	}
	notificationDispatcher, err := notification.NewDispatcher(
		applicationPool,
		waveFour.endpointSecretCipher,
		notification.WebhookLimits{MaximumBodyBytes: 64 << 10, Timeout: 10 * time.Second},
		waveFour.emailSender,
		waveFour.emailConfig.From,
		processConfig.PublicOrigin,
	)
	if err != nil {
		return err
	}
	if err := notificationService.SetSinkTester(notificationDispatcher); err != nil {
		return err
	}
	outboxDispatcher, err := delivery.NewCompositeDispatcher(auditRemediationBridge, waveFour.reportDelivery, notificationDispatcher)
	if err != nil {
		return err
	}
	outboxDrainer, err := outbox.NewDrainer(applicationPool, outbox.DrainerSettings{
		Lease:        time.Duration(protocolruntime.OutboxRuntimeV1LeaseSeconds) * time.Second,
		PollInterval: time.Duration(protocolruntime.OutboxRuntimeV1PollIntervalSeconds) * time.Second,
		Lanes:        outbox.ServingLanes(),
		Prepare: func(ctx context.Context) (bool, error) {
			prepared, err := operationScheduleService.RunNextDue(ctx)
			if err != nil || prepared {
				return prepared, err
			}
			reported, err := livenessDetector.Run(ctx)
			if err != nil || reported > 0 {
				return reported > 0, err
			}
			return runReportTick(ctx, func(ctx context.Context) (time.Time, error) { return databaseTime(ctx, applicationPool) }, reportDueWorker.RunNextDue)
		},
	}, outboxDispatcher, outboxLogTelemetry{logger: logger})
	if err != nil {
		return err
	}
	ui, err := startupConsole(processConfig.Faro)
	if err != nil {
		return err
	}
	mdmPreparation, err := newMDMPreparations(processConfig, applicationPool, waveFour.mdmCipherFactory)
	if err != nil {
		return err
	}
	mdmDestructive, mdmDestructiveMaterialiser, err := newMDMDestructiveRuntime(processConfig, applicationPool, ownerSessions, waveFour.mdmCipherFactory)
	if err != nil {
		return err
	}
	mdmServiceCertificates, mdmServiceCertificateService, mdmServiceCertificateRenewal, err := newMDMServiceCertificateRuntime(processConfig, applicationPool, waveFour.mdmCustody, ownerSessions, logger)
	if err != nil {
		return err
	}
	mdmEnrolmentIssuer, err := newMDMEnrolmentIssuerRuntime(processConfig, applicationPool, waveFour.mdmCustody, ownerSessions)
	if err != nil {
		return err
	}
	mdmRecoveryLock, mdmRecoveryLockService, err := newMDMRecoveryLockRuntime(processConfig, applicationPool, waveFour.mdmCustody, ownerSessions)
	if err != nil {
		return err
	}
	mdmFileVaultRotation, err := newMDMFileVaultRotationMaterialiser(processConfig, waveFour.mdmCustody)
	if err != nil {
		return err
	}
	mdmLocalAdmin, mdmLocalAdminService, err := newMDMLocalAdminRuntime(processConfig, applicationPool, waveFour.mdmCustody, ownerSessions)
	if err != nil {
		return err
	}
	if mdmLocalAdminService != nil {
		mdmLocalAdminService.SetDisplayCustody(waveFour.mdmCipherFactory)
	}
	hostedCatalogue, err := newMDMPackageCatalogueRuntime(processConfig, applicationPool, waveFour.mdmCustody, packageCatalogueDirectory, catalogueRequestAdmission)
	if err != nil {
		return err
	}
	var packageCatalogue *pkgcatalogue.Service
	packages.attach(endpointUpdatePackageStore, hostedCatalogue, &localHealth)
	if hostedCatalogue != nil {
		packageCatalogue = hostedCatalogue.Service
		packageCatalogue.SetPolicyKeys(policyKeys)
	}
	packageCatalogueSweep, err := pkgcatalogue.NewAssignmentSweep(packageCatalogue)
	if err != nil {
		return fmt.Errorf("configure MDM package catalogue sweep: %w", err)
	}
	definitionRollout, err := newDefinitionRollout(processConfig, applicationPool, packageCatalogue)
	if err != nil {
		return fmt.Errorf("configure MDM definition rollout: %w", err)
	}
	packageReleaseChecker := pkgcatalogue.NewTitleReleaseChecker(packageCatalogue, packageReleaseCheckInterval(runtimeSettingsSource(applicationPool)))
	secrets := mdmSecretMaterialisers(mdmDestructiveMaterialiser, mdmServiceCertificateService, mdmRecoveryLockService, mdmFileVaultRotation, packageCatalogue)
	if processConfig.MDM != nil {
		secrets = withAgentRolloutMaterialiser(secrets, agentRollout)
	}
	mdmRoutes, err := newMDMRuntimeWithOptionalPackages(processConfig, applicationPool, waveFour.mdmCustody, mdmPreparation.core, mdmPreparation.credentials, mdmPreparation.escrow, mdmPreparation.verifier, waveFour.oidc.Authentication, packageCatalogue, withLocalAdminMaterialiser(secrets, mdmLocalAdminService)...)
	if errors.Is(err, errMDMSCEPCustodyUnavailable) {
		logger.WarnContext(ctx, "Apple MDM device handlers unavailable: check the host SCEP issuing authority")
	} else if err != nil {
		return err
	}
	mdmLayer, mdmLayerAuthoring, err := newMDMLayerRuntime(ctx, processConfig, applicationPool, ownerSessions, adminLimits.PageItems)
	if err != nil {
		return err
	}
	fleetConfigApplyService.UseProfileAssignments(mdmLayerAuthoring)
	fleetConfigApplyService.UsePackageAssignments(packageCatalogue)
	mdmCohorts, mdmCohortReconciliation, err := newMDMCohortRuntime(processConfig, applicationPool, ownerSessions, mdmLayerAuthoring)
	if err != nil {
		return err
	}
	mdmWithdrawals, err := newMDMConfigurationWithdrawalRuntime(processConfig, applicationPool, mdmCohorts)
	if err != nil {
		return err
	}
	mdmProfiles, mdmOnboarding, err := newMDMConsoleRuntime(mdmHostProcess, applicationPool, waveFour.mdmCustody, ownerSessions, mdmLayerAuthoring)
	if err != nil {
		return err
	}
	mdmDeviceReady := mdmRoutes != nil
	setMDMHostReadiness(mdmOnboarding, mdmHostProcess.MDM, mdmDeviceReady, assetKeys != nil)
	var mdmEnrolmentLifecycle *httpapi.MDMEnrolmentLifecycleRoutesConfig
	if mdmDeviceReady {
		describeBuiltInCA(mdmEnrolmentIssuer, mdmRoutes)
		mdmEnrolmentLifecycle, err = newMDMEnrolmentLifecycleRuntime(processConfig, applicationPool, waveFour.mdmCustody, ownerSessions, mdmRoutes, mdmPreparation.core)
		if err != nil {
			return err
		}
		if err = bindProfileReturn(mdmDestructive, mdmDestructiveMaterialiser, mdmEnrolmentLifecycle, waveFour.mdmCustody); err != nil {
			return err
		}
	} else {
		mdmRoutes = unavailableMDMDeviceRoutes()
	}
	// The built-in service CA publishes its CRLs and issuing certificates on
	// the device origin whenever it exists (#2948).
	if mdmServiceCertificates != nil && mdmRoutes != nil {
		if publication, ok := mdmServiceCertificates.BuiltInCA.(httpapi.ServiceCAPublication); ok {
			mdmRoutes.ServiceCA = publication
		}
	}
	mdmInactiveRetirement, err := newMDMInactiveRetirementRuntime(processConfig.PublicOrigin, applicationPool, ownerSessions, mdmEnrolmentLifecycle, adminLimits)
	if err != nil {
		return err
	}
	mdmUpdateLatest, err := newMDMUpdateLatestRuntime(processConfig, applicationPool, ownerSessions, mdmCohorts, adminLimits)
	if err != nil {
		return err
	}
	postureRoutes, postureSweep, err := newPostureRuntime(processConfig, applicationPool, ownerSessions, adminLimits, logger)
	if err != nil {
		return err
	}
	var assetCipher *brewcrypto.HostedAssetCipher
	// The converter uses custody independently. The authoring runtime only
	// uses it when the existing MDM host infrastructure is configured.
	if processConfig.MDM != nil && processConfig.MDM.AssetOrigin != "" && assetKeys != nil {
		instance, err := brewcrypto.ParseInstanceIdentity(waveFour.mdmCipherFactory.InstanceID())
		if err != nil {
			return errors.New("MDM asset custody requires an installation identity")
		}
		assetCipher = brewcrypto.NewHostedAssetCipher(assetKeys, instance)
	}
	mdmDeclarations, err := newMDMDeclarationConsoleRuntime(processConfig, applicationPool, ownerSessions, waveFour.mdmCustody, assetCipher)
	if err != nil {
		return err
	}
	mdmDeclarationsRead, err := newMDMDeclarationsReadConsoleRuntime(processConfig, applicationPool)
	if err != nil {
		return err
	}
	mdmBuilder, err := newMDMBuilderConsoleRuntime(processConfig, applicationPool)
	if err != nil {
		return err
	}
	mdmDevices, mdmDeviceReconciliation, err := newMDMDeviceRuntime(processConfig, applicationPool, ownerSessions, adminLimits)
	if err != nil {
		return err
	}
	adeOnboarding, err := newADEOnboardingRuntime(processConfig, applicationPool, ownerSessions, mdmPreparation.credentials)
	if err != nil {
		return err
	}
	adeRead, err := newMDMADEReadRuntime(processConfig, applicationPool, ownerSessions, adminLimits, mdmPreparation.credentials, auditAppender, waveFour.mdmCustody)
	if err != nil {
		return err
	}
	adeProfiles, adeProfileWorker, err := newADEProfileRuntime(processConfig, applicationPool, mdmPreparation.credentials, ownerSessions, fleetConfigApplyService, auditAppender, adminLimits, logger)
	if err != nil {
		return err
	}
	adeMinimumRefusals, err := newADEMinimumRefusalReadRuntime(processConfig, applicationPool, ownerSessions, adminLimits)
	if err != nil {
		return err
	}
	appsCatalogue, appsCatalogueSync, err := newMDMAppsCatalogueRuntime(processConfig, applicationPool, ownerSessions, adminLimits, waveFour.mdmCipherFactory.InstanceID(), waveFour.mdmCustody, logger)
	if err != nil {
		return err
	}
	if err := useAppStoreAssignments(fleetConfigApplyService, processConfig, applicationPool, adminLimits); err != nil {
		return err
	}
	credentialAlarms, err := newMDMCredentialAlarmReadRuntime(processConfig, applicationPool, ownerSessions, adminLimits, appleBusiness != nil)
	if err != nil {
		return err
	}
	mdmConfiguration, err := newMDMConfigurationReadRuntime(processConfig, applicationPool, ownerSessions, adminLimits)
	if err != nil {
		return err
	}
	mdmInventory, mdmApplications, err := newMDMCommandConsoleRuntime(processConfig, applicationPool, ownerSessions)
	if err != nil {
		return err
	}
	var mdmPackageCatalogue *httpapi.MDMPackageCatalogueRoutesConfig
	if packageCatalogue != nil {
		mdmPackageCatalogue = &httpapi.MDMPackageCatalogueRoutesConfig{Sessions: ownerSessions, Service: packageCatalogue, ExpectedOrigin: processConfig.PublicOrigin}
	}
	mdmSetupProgress, err := newMDMSetupProgressRuntime(processConfig, applicationPool, ownerSessions, adminLimits, mdmPackageCatalogue)
	if err != nil {
		return err
	}
	var agentManagedItems *httpapi.AgentManagedItemsRoutesConfig
	var agentAppReporting *httpapi.AgentAppReportingRoutesConfig
	if mdmPackageCatalogue != nil {
		agentAppReporting = &httpapi.AgentAppReportingRoutesConfig{
			Authority: httpapi.NewAgentSessionAuthorizer(applicationPool), Service: packageCatalogue,
		}
		agentManagedItems = &httpapi.AgentManagedItemsRoutesConfig{
			Authority: httpapi.NewAgentSessionAuthorizer(applicationPool), Service: mdmPackageCatalogue.Service,
			IngressBytes: deviceauthv2.DeviceAuthenticationV2AuthenticationIngressBytes,
		}
	}
	mdmSettingsCommands, err := newMDMSettingsCommandsRuntime(processConfig, applicationPool, ownerSessions)
	if err != nil {
		return err
	}
	mdmRemoteOperations, err := newMDMRemoteOperationsRuntime(processConfig, applicationPool, ownerSessions)
	if err != nil {
		return err
	}
	mdmLostMode, err := newMDMLostModeRuntime(processConfig, applicationPool, ownerSessions)
	if err != nil {
		return err
	}
	mdmActivationLock, err := newMDMActivationLockRuntime(processConfig, applicationPool, waveFour.mdmCustody, ownerSessions, mdmPreparation.credentials)
	if err != nil {
		return err
	}
	mdmFileVaultReveal, err := newOIDCFileVaultRevealRuntime(processConfig, applicationPool, waveFour.mdmCustody)
	if err != nil {
		return err
	}
	mdmBaseline, err := newMDMBaselineRuntime(processConfig, applicationPool, waveFour.mdmCustody, ownerSessions, adminLimits)
	if err != nil {
		return err
	}
	ubuntuUpdateService := ubuntuupdates.NewService(applicationPool, policyService)
	routerConfig := httpapi.RouterConfig{
		ReleaseVersion:           processConfig.ReleaseVersion,
		BuildCommitSHA:           capture.BuildSourceSHA,
		MDM:                      mdmRoutes,
		MDMProfiles:              mdmProfiles,
		MDMLayer:                 mdmLayer,
		MDMCohorts:               mdmCohorts,
		MDMWithdrawals:           mdmWithdrawals,
		MDMDeclarations:          mdmDeclarations,
		MDMDeclarationsRead:      mdmDeclarationsRead,
		MDMBuilder:               mdmBuilder,
		MDMOnboarding:            mdmOnboarding,
		MDMEnrolmentLifecycle:    mdmEnrolmentLifecycle,
		MDMInactiveRetirement:    mdmInactiveRetirement,
		MDMUpdateLatest:          mdmUpdateLatest,
		Posture:                  postureRoutes,
		MDMDevices:               mdmDevices,
		ADEOnboarding:            adeOnboarding,
		ADERead:                  adeRead,
		ADEProfiles:              adeProfiles,
		ADEMinimumRefusals:       adeMinimumRefusals,
		AppsCatalogue:            appsCatalogue,
		CredentialAlarms:         credentialAlarms,
		MDMConfiguration:         mdmConfiguration,
		MDMInventory:             mdmInventory,
		MDMApplications:          mdmApplications,
		MDMPackageCatalogue:      mdmPackageCatalogue,
		MDMSetupProgress:         mdmSetupProgress,
		MDMRemoteOperations:      mdmRemoteOperations,
		MDMCommandCancel:         newMDMCommandCancelRuntime(processConfig, applicationPool, ownerSessions),
		MDMSettingsCommands:      mdmSettingsCommands,
		MDMLostMode:              mdmLostMode,
		MDMActivationLock:        mdmActivationLock,
		MDMFileVaultReveal:       mdmFileVaultReveal,
		MDMRecoveryLock:          mdmRecoveryLock,
		MDMLocalAdmin:            mdmLocalAdmin,
		MDMDestructive:           mdmDestructive,
		Ready:                    databaseReadiness{pool: applicationPool},
		NodeReady:                node,
		UI:                       ui,
		BrowserSessions:          ownerSessions,
		Agent:                    &agentRoutes,
		AgentRotation:            &rotationRoutes,
		OwnerEnrollment:          &ownerEnrollmentRoutes,
		PreauthorizedEnrollment:  preauthorizedEnrollmentRoutes,
		EnrollmentClaimQueue:     &enrollmentClaimQueueRoutes,
		OwnerRevocation:          &ownerRevocationRoutes,
		OwnerRetirement:          &ownerRetirementRoutes,
		DeviceErasure:            &deviceErasureRoutes,
		OwnerOperations:          &ownerOperationRoutes,
		OwnerCampaigns:           &ownerCampaignRoutes,
		EndpointSecrets:          waveFour.endpointSecrets,
		PolicyTerms:              &policyTermRoutes,
		DeviceGroups:             &deviceGroupRoutes,
		DeviceMetadata:           &deviceMetadataRoutes,
		DeviceDetails:            &deviceDetailsRoutes,
		AppleBusinessActivities:  &appleBusinessActivities,
		DeviceFacts:              &deviceFactsRoutes,
		EffectivePolicyExplainer: &effectivePolicyExplainerRoutes,
		PolicyAssignmentState:    &policyAssignmentStateRoutes,
		LifecycleDeadlines:       &lifecycleDeadlineRoutes,
		OperationSchedules:       &operationScheduleRoutes,
		MaintenanceWindows:       &maintenanceWindowRoutes,
		AgentOperations:          &agentOperationRoutes,
		UpgradeSafety:            &upgradeSafetyRoutes,
		AgentWaveTwo:             &agentWaveTwoRoutes,
		AgentEndpointUpdate:      &agentEndpointUpdateRoutes,
		AgentDiagnostics:         &agentDiagnosticsRoutes,
		AgentEndpointLogStream:   &agentEndpointLogStreamRoutes,
		RuntimeSurfaceStatus:     &runtimeSurfaceStatusRoutes,
		AgentBrewConfiguration:   &agentBrewConfigurationRoutes,
		AgentMirrorAssignment:    &agentMirrorAssignmentRoutes,
		MirrorMaterialization:    &mirrorMaterializationRoutes,
		AgentVersionLockReceipts: &versionLockReceiptRoutes,
		AgentTapTrustReports:     &tapTrustReportRoutes,
		PolicyAcknowledgements:   &policyAcknowledgementRoutes,
		AgentCommands:            &agentCommandRoutes,
		OwnerCommands:            &ownerCommandRoutes,
		CommandAnalytics:         &commandAnalyticsRoutes,
		CommandAnalyticsReads:    &commandAnalyticsReadRoutes,
		CommandAnalyticsExport:   &commandAnalyticsExportRoutes,
		CommandAnalyticsControl:  &commandAnalyticsControlRoutes,
		AgentCustomAttributes:    &agentCustomAttributeRoutes,
		OwnerWaveTwo:             &ownerWaveTwoRoutes,
		OwnerEndpointUpdate:      &ownerEndpointUpdateRoutes,
		OwnerDiagnostics:         &ownerDiagnosticsRoutes,
		OwnerEndpointLogStream:   &ownerEndpointLogStreamRoutes,
		OwnerBaseline:            mdmBaseline,
		OwnerServiceCertificates: mdmServiceCertificates,
		OwnerEnrolmentIssuer:     mdmEnrolmentIssuer,
		PolicySigningKey:         &httpapi.PolicySigningKeyRoutesConfig{Sessions: ownerSessions, Service: policyService, Profile: agentRollout, ExpectedOrigin: processConfig.PublicOrigin},
		OwnerBrewConfiguration:   &ownerBrewConfigurationRoutes,
		OwnerMirrorAssignment:    &ownerMirrorAssignmentRoutes,
		OwnerCustomAttributes:    &ownerCustomAttributeRoutes,
		DependencyEdges:          &dependencyEdgeRoutes,
		Taps:                     &tapRoutes,
		EndpointUpdatePackages:   &endpointUpdatePackageRoutes,
		FleetDepth:               &fleetDepthRoutes,
		PackageRollups:           &packageRollupRoutes,
		VersionLocks:             &versionLockRoutes,
		PackageTaxonomy:          &packageTaxonomyRoutes,
		LicenseRollups:           &licenseRollupRoutes,
		Advisories:               &advisoryRoutes,
		ExternalDeviceMetadata:   &externalDeviceMetadataRoutes,
		OwnerDashboard:           &ownerDashboardRoutes,
		WaveFiveReads:            &waveFiveReads,
		VettedCommands:           &vettedCommandRoutes,
		ManagedScripts:           &managedScriptRoutes,
		AgentManagedScripts:      &agentManagedScriptRoutes,
		AgentScriptWork: &httpapi.AgentScriptWorkRoutesConfig{
			Authority: agentWaveTwoRoutes.Authority, Root: policyService, Service: scriptwork.NewService(applicationPool, policyService).WithEmailOpener(waveFour.mdmCustody),
		},
		UbuntuUpdates: &httpapi.UbuntuUpdateRoutesConfig{
			Sessions: ownerSessions, Service: ubuntuUpdateService, ExpectedOrigin: processConfig.PublicOrigin,
		},
		AgentUbuntuUpdates: &httpapi.AgentUbuntuUpdateRoutesConfig{
			Authority: agentWaveTwoRoutes.Authority, Service: ubuntuUpdateService,
		},
		Notifications:         &notificationRoutes,
		Brewfiles:             &brewfileRoutes,
		AuditExport:           &auditExportRoutes,
		SBOM:                  &sbomRoutes,
		SCIM:                  &scimRoutes,
		APITokens:             &apiTokenRoutes,
		FleetConfig:           &fleetConfigRoutes,
		FleetConfigApply:      &fleetConfigApplyRoutes,
		CodeOwnership:         &httpapi.CodeOwnershipRoutesConfig{Sessions: ownerSessions, Service: codeownership.NewService(applicationPool), ExpectedOrigin: processConfig.PublicOrigin},
		Remediation:           &remediationRoutes,
		Catalogue:             &catalogueRoutes,
		AgentCatalogue:        &agentCatalogueRoutes,
		AgentManagedItems:     agentManagedItems,
		AgentAppReporting:     agentAppReporting,
		Reports:               &reportRoutes,
		Exports:               &exportRoutes,
		Retention:             waveFour.retention,
		ConfigurableRetention: &configurableRetentionRoutes,
		RuntimeSettings:       &runtimeSettingsRoutes,
		ThirdPartyPatcher:     &thirdPartyPatcherRoutes,
		Onboarding:            &onboardingRoutes,
		AdvisoryHealth:        &advisoryHealthRoutes,
		SystemNodes:           &systemNodesRoutes,
		MigrationWaves:        &migrationWaveRoutes,
		AccessLifecycle:       &accessLifecycleRoutes,
		Logger:                logger,
		Observe:               gateway,
	}
	// The management app's routes are served on the device origin (#4394).
	if mdmRoutes != nil && processConfig.MDMDeviceOrigin() != "" {
		appSessions, err := newAppSessions(applicationPool, waveFour.mdmCustody, runtimeSettings)
		if err != nil {
			return err
		}
		if appSessions != nil && postureRoutes != nil {
			compliance, ok := postureRoutes.Service.(appsession.Compliance)
			if !ok {
				return errors.New("management app compliance reads are unavailable")
			}
			content, err := appsession.NewContent(appSessions, runtimeSettings, compliance)
			if err != nil {
				return err
			}
			routerConfig.App = &httpapi.AppRoutesConfig{DeviceOrigin: processConfig.MDMDeviceOrigin(), Sessions: appSessions, Content: content}
		}
	}
	mdmMaintenance, err := newMDMMaintenanceRuntimeWithOptionalPackages(processConfig, applicationPool, auditAppender, mdmPreparation.credentials, notificationService, logger, packageCatalogue, mdmLocalAdminService, waveFour.mdmCustody)
	if err != nil {
		return err
	}
	if maintenance, ok := mdmMaintenance.(*periodicMDMMaintenanceRunner); ok {
		maintenance.localHealth = &localHealth
		maintenance.migrationWaveNotices = migrationWaveService.RaiseNotices
		if reads, ok := mdmDevices.Service.(*deviceread.Service); ok {
			reads.WithMaintenanceRetries(maintenance.pendingRetries)
		}
	}
	if maintenance, ok := mdmMaintenance.(*periodicMDMMaintenanceRunner); ok && mdmRoutes != nil {
		if assetCipher != nil && processConfig.MDM.AssetOrigin != "" {
			publisher := declarative.NewPostgresEngine(applicationPool, false, processConfig.MDM.AssetOrigin).WithStatusSubscriptionsEnabled(true).WithHostedAssetCipher(assetCipher)
			publisher.BindAppConfigurations(maintenance.queue, waveFour.mdmCustody)
		}
		if scep, ok := mdmRoutes.SCEP.(*mdmSCEPHandler); ok && scep.renewal != nil {
			maintenance.identityRenewal = scep.renewal.Sweep
		}
		maintenance.enrolmentChain = builtInCAChain(mdmRoutes)
		maintenance.agentRollout = agentRollout.Sweep
	}
	mdmDispatch, err := newMDMDispatchRuntime(processConfig, applicationPool, waveFour.mdmCustody, auditAppender)
	if err != nil {
		return err
	}
	groupEvaluationRequests := newGroupEvaluationPrompt()
	mdmProfileRouting, err := newMDMProfileRoutingRuntime(processConfig, applicationPool, groupEvaluationRequests.Request)
	if err != nil {
		return err
	}
	mdmLayerComposer, err := newMDMLayerComposerRuntime(processConfig, applicationPool, logger, telemetry.MeterProvider)
	if err != nil {
		return err
	}
	// Partial Apple MDM setup must not change the agent origin or host gate.
	server, _, err := bindAndAssembleServingServer(ctx, mdmHostProcess, applicationPool, routerConfig, waveFour.oidcOnlyServices, servingPortalSources{
		profiles: servingPortalProfiles(mdmEnrolmentLifecycle), authorizer: portalAgentAuthorizer, packages: endpointUpdatePackageService,
	}, hostedCatalogue)
	if err != nil {
		return err
	}
	if mdmDeviceReady {
		recordMountedSurfaces(ctx, mdmHostProcess, mdmRoutes)
	} else {
		recordMountedSurfaces(ctx, mdmHostProcess, nil)
	}
	// Every start-up check has passed: record this node, and remove the row
	// again on a clean stop.
	node.WatchClock(&localHealth)
	if err := node.Register(ctx); err != nil {
		if errors.Is(err, nodes.ErrWrappingKeyMissing) {
			return config.StoredKeyMismatch("BREWMDM_DEK_WRAPPING_KEY", err)
		}
		return errors.New("control plane node registry is unavailable")
	}
	defer deregisterNode(node, logger)
	// The check compares this node with the live ones, so it needs the row.
	if err := packages.start(ctx, node, endpointUpdatePackageStore, hostedCatalogue, logger); err != nil {
		return err
	}
	nodeTelemetry, err := node.RegisterTelemetry()
	if err != nil {
		return errors.New("control plane node metrics could not start")
	}
	defer func() { _ = nodeTelemetry.Unregister() }()
	logConfiguredConnections(ctx, processConfig, logger)
	serving, stopServing := drainBeforeStop(ctx, node, shutdownDrainWindow(runtimeSettings), logger)
	defer stopServing()
	deliveryRuntime := auditStreamRunner{worker: auditStreamService, logger: logger}
	scheduledWorkLease, err := nodes.NewLease(node)
	if err != nil {
		return err
	}
	// Every runner is placed in the claimed or the singleton set in
	// scheduled_runners.go; only the node holding the lease runs the second.
	maintenanceRuntime := observedServiceRunner{service: scheduledRunners{
		Node:                      node,
		DeviceWatch:               newDeviceWatch(processConfig.MDMDeviceOrigin(), mdmRoutes, &localHealth, logger),
		SignInWatch:               waveFour.signInWatch,
		MaintenanceDomains:        waveFour.maintenance,
		ADEProfileWorker:          adeProfileWorker,
		PushDispatcher:            mdmDispatch,
		LayerComposer:             mdmLayerComposer,
		WrappingKeyRewrap:         wrappingKeyRewrapRunner{envelope: waveFour.mdmCustody, gate: nodes.EveryLiveNodeHoldsKey, interval: nodes.HeartbeatInterval, logger: logger},
		ReceiptMaintenance:        receiptMaintenance,
		MDMMaintenance:            mdmMaintenance,
		AppleBusiness:             appleBusiness,
		ProfileRouting:            mdmProfileRouting,
		EnrolmentLock:             newMDMEnrolmentLockRuntime(mdmActivationLock),
		DeviceReconciliation:      mdmDeviceReconciliation,
		CohortReconciliation:      mdmCohortReconciliation,
		AppsCatalogueSync:         appsCatalogueSync,
		PackageCatalogueSweep:     packageCatalogueSweep,
		DefinitionRollout:         definitionRollout,
		PackageReleaseChecker:     packageReleaseChecker,
		ServiceCertificateRenewal: mdmServiceCertificateRenewal,
		PostureSweep:              postureSweep,
		OperationExpiry:           operationExpiryRunner{service: commandService, ubuntuUpdates: ubuntuUpdateService, cadence: time.Duration(protocolruntime.OperationTransportRecoveryPollSeconds) * time.Second, logger: logger},
		GroupEvaluation:           periodicGroupEvaluationRunner{service: groupService, cadence: time.Minute, logger: logger, prompt: groupEvaluationRequests, promptRest: groupEvaluationPromptRest},
		VettedCommandRetention:    periodicVettedCommandRetentionRunner{service: vettedCommandService, cadence: time.Hour, batchSize: 1_000},
		UpgradeSafetyReplaySweep:  periodicUpgradeSafetyReplaySweepRunner{service: upgradeSafetyService, cadence: upgradeSafetyReplaySweepCadence, batchSize: upgradeSafetyReplaySweepBatch},
		RollupRepair:              inventory.NewRollupRepairRunner(applicationPool, 24*time.Hour, 1_000),
		Remediation:               periodicRemediationRunner{scheduler: remediationScheduler, cadence: time.Minute},
		PurchasingExpiry:          periodicPurchasingExpiryRunner{sweeper: purchasingExpirySweeper, cadence: time.Hour},
		AdvisoryPeriodicRefresh:   serviceRunnerFunc(advisoryRuntime.RunPeriodicRefresh),
		GitRefresh:                periodicGitRefreshRunner{refresh: fleetConfigService.RefreshGit, cadence: time.Minute},
	}.runtime(scheduledWorkLease), domain: obs.WorkerMaintenance}
	// The stack serves until the node has drained, not until the stop signal.
	return runSupervisedMDMServices(serving, processConfig, applicationPool, http.DefaultTransport, logger, listeningNodeServer{server: server, node: node}, maintenanceRuntime, deliveryRuntime, outboxDrainer)
}

// newHTTPServer is the final handler assembly used by runServer, after all
// application routes have been composed.
func newHTTPServer(processConfig config.Config, boundAgentOrigin string, router http.Handler, observation httpapi.DeviceHostGateObservability, hostedCatalogue *hostedPackageCatalogue) (*http.Server, error) {
	// The device origin serves MDM and only adds the agent allowlist when the
	// instance has bound this origin for agents. Other hosts are unchanged.
	deviceOrigin := ""
	if processConfig.MDM != nil {
		deviceOrigin = processConfig.MDM.DeviceOrigin
	}
	// Snapshot and observe the final topology, including outer composers.
	// Inner router boundaries yield to this one, preserving one request span.
	router, err := httpapi.ObserveHTTPRoutes(router, observation)
	if err != nil {
		return nil, err
	}
	router, err = httpapi.ComposeDeviceHostGate(router, deviceOrigin, boundAgentOrigin, observation)
	if err != nil {
		return nil, err
	}
	if hostedCatalogue != nil {
		router, err = httpapi.ComposePrivateHostedPackageRoutes(router, hostedCatalogue.origin, hostedCatalogue.Service)
		if err != nil {
			return nil, err
		}
	}
	// Bound body arrival per request; a server-wide ReadTimeout would cancel
	// long-polls, so none is set below.
	router, err = httpapi.ComposeBodyReadDeadline(router, httpapi.DefaultBodyReadLimits())
	if err != nil {
		return nil, err
	}
	// Outermost, so that logs and every limit see the same client.
	router = processConfig.TrustedProxies.Compose(router)
	return &http.Server{
		Addr:              processConfig.HTTPAddr,
		BaseContext:       func(net.Listener) context.Context { return obs.WithLogger(context.Background(), observation.Logger) },
		ErrorLog:          obs.HTTPErrorLog(observation.Logger),
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    serverlimits.HeaderBytes,
		IdleTimeout:       90 * time.Second,
	}, nil
}

// publishEmbeddedAvailability publishes the registry built into the binary as the control-plane
// availability baseline. An expired or invalid registry is logged and left unactivated, so authoring
// answers unknown; a registry with no entries is the build's placeholder and is reported at info; only a failed database write stops startup. It makes no network call.
func publishEmbeddedAvailability(ctx context.Context, service *catalogue.AvailabilityService, load func() (*availabilityindex.Registry, error), logger *slog.Logger) error {
	registry, err := load()
	if err != nil {
		logger.WarnContext(ctx, "embedded availability registry is invalid and was not activated", "availability.index.outcome", catalogue.EmbeddedBaselineInvalid)
		if err := service.PublishEmbeddedUnavailable(ctx); err != nil {
			return fmt.Errorf("retire embedded availability baseline: %w", err)
		}
		return nil
	}
	result, err := service.PublishEmbeddedRegistry(ctx, registry, time.Now())
	if err != nil {
		return fmt.Errorf("publish embedded availability baseline: %w", err)
	}
	// Nothing was shipped to go out of date: a warning is kept for data that did.
	if registry.Manifest().EntryCount == 0 {
		logger.InfoContext(ctx, "no availability data shipped", "availability.index.outcome", result.Outcome, "availability.index.state", string(result.State))
		return nil
	}
	switch result.Outcome {
	case catalogue.EmbeddedBaselinePublished, catalogue.EmbeddedBaselineUnchanged:
		logger.InfoContext(ctx, "embedded availability baseline active", "availability.index.outcome", result.Outcome, "availability.index.state", string(result.State), "availability.index.entries_skipped", result.Skipped)
	default:
		logger.WarnContext(ctx, "embedded availability registry was not activated", "availability.index.outcome", result.Outcome, "availability.index.state", string(result.State))
	}
	return nil
}

func newSBOMService(pool *pgxpool.Pool, processConfig config.Config, validator sbom.DocumentValidator, logger *slog.Logger) (*sbom.Service, error) {
	provider, err := sbom.NewProductionAttestationWrappingKeyProvider(
		processConfig.SBOMAttestationSourceID,
		processConfig.SBOMAttestationWrappingKeyReference,
		processConfig.SBOMAttestationWrappingKey(),
	)
	if err != nil {
		return nil, err
	}
	return sbom.NewServiceWithLogger(pool, provider, validator, logger)
}

func newProductionSBOMValidator(ctx context.Context, processConfig config.Config) (sbom.StandardValidator, error) {
	spdx := validation.NewExecutableSPDXAdapter(processConfig.JavaExecutablePath, processConfig.JenaSHACLPath, processConfig.SPDXToolsJARPath)
	if _, err := spdx.Identity(ctx); err != nil {
		return sbom.StandardValidator{}, err
	}
	return sbom.StandardValidator{SPDX: spdx}, nil
}

type serviceRunner interface {
	Run(context.Context) error
}

type remediationScheduler interface {
	Run(context.Context) (remediation.Result, error)
}

type periodicRemediationRunner struct {
	scheduler remediationScheduler
	cadence   time.Duration
}

func (runner periodicRemediationRunner) Run(ctx context.Context) error {
	if ctx == nil || runner.scheduler == nil || runner.cadence <= 0 {
		return errors.New("remediation runner dependencies are unavailable")
	}
	ticker := time.NewTicker(runner.cadence)
	defer ticker.Stop()
	for {
		if _, err := runner.scheduler.Run(ctx); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			obs.StartWorkerTick(ctx, obs.WorkerMaintenance).Failed(obs.WorkerCauseUnavailable)
			obs.Logger(ctx).WarnContext(ctx, "automatic remediation tick failed; retrying next interval")
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			// select picks at random when both are ready: never run after cancellation.
			if ctx.Err() != nil {
				return nil
			}
		}
	}
}

type purchasingExpirySweeper interface {
	Run(context.Context) (int, error)
}

type periodicPurchasingExpiryRunner struct {
	sweeper purchasingExpirySweeper
	cadence time.Duration
}

func (runner periodicPurchasingExpiryRunner) Run(ctx context.Context) error {
	if ctx == nil || runner.sweeper == nil || runner.cadence <= 0 {
		return errors.New("purchasing expiry runner dependencies are unavailable")
	}
	ticker := time.NewTicker(runner.cadence)
	defer ticker.Stop()
	for {
		if _, err := runner.sweeper.Run(ctx); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			obs.StartWorkerTick(ctx, obs.WorkerMaintenance).Failed(obs.WorkerCauseUnavailable)
			obs.Logger(ctx).WarnContext(ctx, "purchasing expiry alarm sweep failed; retrying next interval")
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if ctx.Err() != nil {
				return nil
			}
		}
	}
}

// periodicGitRefreshRunner asks the service each tick whether its comparison
// with Git is due. The service keeps the hourly pace and compares only.
type periodicGitRefreshRunner struct {
	refresh func(context.Context, http.RoundTripper) error
	cadence time.Duration
}

func (runner periodicGitRefreshRunner) Run(ctx context.Context) error {
	if ctx == nil || runner.refresh == nil || runner.cadence <= 0 {
		return errors.New("git refresh runner dependencies are unavailable")
	}
	ticker := time.NewTicker(runner.cadence)
	defer ticker.Stop()
	for {
		if err := runner.refresh(ctx, nil); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			obs.StartWorkerTick(ctx, obs.WorkerMaintenance).Failed(obs.WorkerCauseUnavailable)
			obs.Logger(ctx).WarnContext(ctx, "comparison with Git could not be recorded; retrying next interval")
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if ctx.Err() != nil {
				return nil
			}
		}
	}
}

type scheduledGroupEvaluator interface {
	EvaluateScheduled(context.Context) ([]groups.ScheduledEvaluation, error)
}

type commandGroupResolver struct {
	service *groups.Service
}

func (resolver commandGroupResolver) ResolveCommandGroup(ctx context.Context, session auth.Session, groupID string, revision uint64) ([]string, error) {
	if resolver.service == nil {
		return nil, groups.ErrUnavailable
	}
	resolved, err := resolver.service.ReadRevision(ctx, session.UserID, session.ID, groupID, revision)
	if err != nil {
		return nil, err
	}
	return resolved.EndpointIDs, nil
}

type periodicGroupEvaluationRunner struct {
	service scheduledGroupEvaluator
	cadence time.Duration
	logger  *slog.Logger
	// prompt, when set, asks for a pass before the next tick. promptRest is
	// the least time between the end of one pass and a prompted one.
	prompt     groupEvaluationPrompt
	promptRest time.Duration
}

// groupEvaluationPromptRest keeps prompted passes apart: every pass evaluates
// every rule over the whole fleet.
const groupEvaluationPromptRest = 5 * time.Second

// groupEvaluationPrompt carries at most one pending request for an early rule
// evaluation. The held-release sweep sends one while a device waits at Setup
// Assistant for the rules to be evaluated over it.
type groupEvaluationPrompt chan struct{}

func newGroupEvaluationPrompt() groupEvaluationPrompt { return make(groupEvaluationPrompt, 1) }

// Request never blocks: a request already pending covers this one.
func (prompt groupEvaluationPrompt) Request() {
	select {
	case prompt <- struct{}{}:
	default:
	}
}

type vettedCommandRetentionSweeper interface {
	SweepResults(context.Context, uint64) (uint64, error)
}

type periodicVettedCommandRetentionRunner struct {
	service   vettedCommandRetentionSweeper
	cadence   time.Duration
	batchSize uint64
}

func (runner periodicVettedCommandRetentionRunner) Run(ctx context.Context) error {
	if ctx == nil || runner.service == nil || runner.cadence <= 0 || runner.batchSize == 0 {
		return errors.New("vetted command retention dependencies are unavailable")
	}
	ticker := time.NewTicker(runner.cadence)
	defer ticker.Stop()
	for {
		if _, err := runner.service.SweepResults(ctx, runner.batchSize); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			obs.StartWorkerTick(ctx, obs.WorkerMaintenance).Failed(obs.WorkerCauseUnavailable)
			obs.Logger(ctx).WarnContext(ctx, "vetted command retention sweep failed; retrying next interval")
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			// select picks at random when both are ready: never run after cancellation.
			if ctx.Err() != nil {
				return nil
			}
		}
	}
}

func (runner periodicGroupEvaluationRunner) Run(ctx context.Context) error {
	if ctx == nil || runner.service == nil || runner.cadence <= 0 || runner.logger == nil {
		return errors.New("scheduled group evaluation dependencies are unavailable")
	}
	ticker := time.NewTicker(runner.cadence)
	defer ticker.Stop()
	for {
		// A request made before this pass began is answered by it.
		select {
		case <-runner.prompt:
		default:
		}
		if _, err := runner.service.EvaluateScheduled(ctx); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			runner.logger.WarnContext(ctx, "scheduled group evaluation failed")
		}
		// A nil channel never delivers: requests are not heard until the rest
		// has passed, and never without a prompt.
		var prompted <-chan struct{}
		var rested <-chan time.Time
		var rest *time.Timer
		if runner.prompt != nil && runner.promptRest > 0 {
			rest = time.NewTimer(runner.promptRest)
			rested = rest.C
		}
		for waiting := true; waiting; {
			select {
			case <-ctx.Done():
				waiting = false
			case <-ticker.C:
				waiting = false
			case <-rested:
				rested, prompted = nil, runner.prompt
			case <-prompted:
				waiting = false
			}
		}
		if rest != nil {
			rest.Stop()
		}
		// select picks at random when several are ready: never run after cancellation.
		if ctx.Err() != nil {
			return nil
		}
	}
}

type idleServiceRunner struct{}

func (idleServiceRunner) Run(ctx context.Context) error {
	if ctx == nil {
		return errors.New("service context is unavailable")
	}
	<-ctx.Done()
	return nil
}

type observedServiceRunner struct {
	service serviceRunner
	domain  obs.WorkerDomain
}

func (runner observedServiceRunner) Run(ctx context.Context) error {
	if runner.service == nil || ctx == nil {
		return errors.New("observed service dependencies are unavailable")
	}
	obs.RecordWorkerTick(ctx, runner.domain, obs.WorkerStarted)
	err := runner.service.Run(ctx)
	if err != nil {
		obs.RecordWorkerTick(ctx, runner.domain, obs.WorkerFailed)
	} else {
		obs.RecordWorkerTick(ctx, runner.domain, obs.WorkerCompleted)
	}
	return err
}

type combinedServiceRunner struct{ services []serviceRunner }

func (runner combinedServiceRunner) Run(ctx context.Context) error {
	if ctx == nil || len(runner.services) == 0 {
		return errors.New("combined service dependencies are unavailable")
	}
	serviceCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	errorsChannel := make(chan error, len(runner.services))
	var services sync.WaitGroup
	for _, candidate := range runner.services {
		if candidate == nil {
			return errors.New("combined service dependency is unavailable")
		}
		services.Add(1)
		go func(service serviceRunner) {
			defer services.Done()
			errorsChannel <- service.Run(serviceCtx)
		}(candidate)
	}
	var result error
	select {
	case <-ctx.Done():
	case err := <-errorsChannel:
		if err != nil {
			result = err
		} else if serviceCtx.Err() == nil {
			result = errors.New("combined service stopped unexpectedly")
		}
	}
	cancel()
	services.Wait()
	return result
}

type httpServer interface {
	ListenAndServe() error
	Shutdown(context.Context) error
}

func superviseServices(ctx context.Context, server httpServer, maintenance, delivery, outboxDrainer serviceRunner) error {
	return superviseServicesWithTimeout(ctx, server, maintenance, delivery, outboxDrainer, 20*time.Second)
}

func superviseServicesWithTimeout(ctx context.Context, server httpServer, maintenance, delivery, outboxDrainer serviceRunner, shutdownTimeout time.Duration) error {
	return superviseServicesWithCatalogue(ctx, server, maintenance, delivery, outboxDrainer, shutdownTimeout, nil)
}

func superviseServicesWithCatalogue(ctx context.Context, server httpServer, maintenance, delivery, outboxDrainer serviceRunner, shutdownTimeout time.Duration, catalogue *catalogueJoinSlot) error {
	if ctx == nil || server == nil || maintenance == nil || delivery == nil || outboxDrainer == nil || shutdownTimeout <= 0 || (catalogue != nil && (catalogue.service == nil || catalogue.catalogueIOGrace <= 0 || catalogue.logger == nil)) {
		return closedStartupFailure(obs.StepSupervision, obs.CauseSupervisionDependencies, "service supervision dependencies are unavailable", nil)
	}
	serviceCtx, cancelServices := context.WithCancel(ctx)
	defer cancelServices()

	serverErrors := make(chan error, 1)
	maintenanceErrors := make(chan error, 1)
	deliveryErrors := make(chan error, 1)
	outboxErrors := make(chan error, 1)
	var services sync.WaitGroup
	services.Add(4)
	go func() {
		defer services.Done()
		serverErrors <- server.ListenAndServe()
	}()
	go func() {
		defer services.Done()
		maintenanceErrors <- maintenance.Run(serviceCtx)
	}()
	go func() {
		defer services.Done()
		deliveryErrors <- delivery.Run(serviceCtx)
	}()
	go func() {
		defer services.Done()
		outboxErrors <- outboxDrainer.Run(serviceCtx)
	}()

	// Distinct completion closes only after the whole observed invocation returns.
	// A nil result channel disables the slot for all legacy/default-off callers.
	var catalogueErrors chan error
	var catalogueStopped chan struct{}
	if catalogue != nil {
		catalogueErrors = make(chan error, 1)
		catalogueStopped = make(chan struct{})
		go func() {
			defer close(catalogueStopped)
			catalogueErrors <- catalogue.service.Run(serviceCtx)
		}()
	}

	var result error
	select {
	case err := <-catalogueErrors:
		if err != nil {
			result = closedStartupFailure(obs.StepSupervision, obs.CauseSupervisionCatalogue, "MDM catalogue service failed", err)
		} else if serviceCtx.Err() == nil {
			result = closedStartupFailure(obs.StepSupervision, obs.CauseSupervisionStopped, "MDM catalogue service stopped unexpectedly", nil)
		}
	case err := <-serverErrors:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			result = closedStartupFailure(obs.StepSupervision, obs.CauseSupervisionHTTP, "HTTP server failed", err)
		}
	case <-ctx.Done():
	case err := <-maintenanceErrors:
		if err != nil {
			result = closedStartupFailure(obs.StepSupervision, obs.CauseSupervisionMaintenance, "maintenance scheduler failed", err)
		} else if serviceCtx.Err() == nil {
			result = closedStartupFailure(obs.StepSupervision, obs.CauseSupervisionStopped, "maintenance scheduler stopped unexpectedly", nil)
		}
	case err := <-deliveryErrors:
		if err != nil {
			result = closedStartupFailure(obs.StepSupervision, obs.CauseSupervisionDelivery, "delivery worker failed", err)
		} else if serviceCtx.Err() == nil {
			result = closedStartupFailure(obs.StepSupervision, obs.CauseSupervisionStopped, "delivery worker stopped unexpectedly", nil)
		}
	case err := <-outboxErrors:
		if err != nil {
			result = closedStartupFailure(obs.StepSupervision, obs.CauseSupervisionOutbox, "outbox drainer failed", err)
		} else if serviceCtx.Err() == nil {
			result = closedStartupFailure(obs.StepSupervision, obs.CauseSupervisionStopped, "outbox drainer stopped unexpectedly", nil)
		}
	}
	// A service can report its clean end before the select sees ctx end, so the
	// reason is read here and not in one of its cases.
	if result == nil {
		result = supersededStop(ctx)
	}

	cancelServices()
	// Anchor both clocks to the cancellation edge, not to the end of HTTP drain.
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancelShutdown()
	if catalogue != nil {
		grace := time.NewTimer(catalogue.catalogueIOGrace)
		joined := make(chan struct{})
		go func() {
			defer close(joined)
			defer grace.Stop()
			select {
			case <-catalogueStopped:
				return
			case <-grace.C:
				// Completion wins a coincident expiry. Grace never authorizes return.
				select {
				case <-catalogueStopped:
					return
				default:
				}
				catalogue.logger.ErrorContext(context.WithoutCancel(ctx), "MDM catalogue IO grace exhausted; waiting for service join")
				<-catalogueStopped
			}
		}()
		defer func() { <-joined }()
	}
	shutdownErr := server.Shutdown(shutdownCtx)
	servicesStopped := make(chan struct{})
	go func() {
		services.Wait()
		close(servicesStopped)
	}()
	select {
	case <-servicesStopped:
	case <-shutdownCtx.Done():
		return closedStartupFailure(obs.StepSupervision, obs.CauseSupervisionShutdown, "service shutdown timed out", errors.Join(result, shutdownCtx.Err()))
	}
	if shutdownErr != nil && result == nil {
		return closedStartupFailure(obs.StepSupervision, obs.CauseSupervisionDrain, "HTTP server drain failed", shutdownErr)
	}
	return result
}

// runReportTick is the report step of outbox preparation. Record report
// failures without stopping the drainer, but propagate errors on shutdown.
func runReportTick(ctx context.Context, now func(context.Context) (time.Time, error), runNextDue func(context.Context, time.Time) (bool, error)) (bool, error) {
	prepared, err := observeReportTick(ctx, now, runNextDue)
	if err != nil && ctx.Err() == nil {
		return false, nil
	}
	return prepared, err
}

// observeReportTick records the result of the database clock read and the next
// due report without changing their results.
func observeReportTick(ctx context.Context, now func(context.Context) (time.Time, error), runNextDue func(context.Context, time.Time) (bool, error)) (bool, error) {
	obs.RecordWorkerTick(ctx, obs.WorkerReport, obs.WorkerStarted)
	tick := obs.StartWorkerTick(ctx, obs.WorkerReport)
	current, err := now(ctx)
	if err != nil {
		tick.Failed(obs.WorkerCauseUnavailable)
		return false, err
	}
	prepared, err := runNextDue(ctx, current)
	if err != nil {
		tick.Failed(obs.WorkerCauseUnavailable)
	} else if prepared {
		tick.Completed()
	} else {
		tick.Idle()
	}
	return prepared, err
}

type outboxLogTelemetry struct{ logger *slog.Logger }

// RecordOutboxDelivery keeps the delivery line at info and emits it with the
// drainer's context, so any span active there is correlated.
func (telemetry outboxLogTelemetry) RecordOutboxDelivery(ctx context.Context, event outbox.DeliveryTelemetry) {
	if telemetry.logger == nil {
		return
	}
	telemetry.logger.InfoContext(ctx, "outbox delivery", "outbox.topic", event.Topic().String(), "outbox.outcome", event.Outcome().String())
}

type retentionHTTPSessions struct{ store *auth.Store }

func (sessions retentionHTTPSessions) AuthorizeRuntimePolicySession(ctx context.Context, sessionToken, csrfToken []byte) (retention.RuntimePolicyBrowserSession, error) {
	if sessions.store == nil {
		return retention.RuntimePolicyBrowserSession{}, auth.ErrSessionUnavailable
	}
	session, err := sessions.store.AuthorizeSession(ctx, sessionToken, csrfToken, auth.GeneralSession)
	if err != nil {
		return retention.RuntimePolicyBrowserSession{}, err
	}
	return retention.RuntimePolicyBrowserSession{ID: session.ID, UserID: session.UserID}, nil
}

type retentionAuditAppender struct{ appender audit.Appender }

func (appender retentionAuditAppender) AppendRuntimePolicyChanged(ctx context.Context, tx pgx.Tx, event retention.RuntimePolicyChangedEvent) error {
	if appender.appender == nil || tx == nil {
		return errors.New("retention policy audit is unavailable")
	}
	entry, err := audit.NewRetentionPolicyChanged(event.ActorOwnerUserID.String(), event.Revision, event.OccurredAt)
	if err != nil {
		return err
	}
	return appender.appender.Append(ctx, tx, entry)
}

// A sign-in start needs no credential and spends a budget everyone shares, so
// each source has its own, smaller one in front of it. It is below the shared
// burst, so that one source cannot empty that.
const (
	signInStartsPerSource    = 60
	signInStartWindowSeconds = 60
	signInStartSources       = 4096
)

type oidcStartAdmission struct {
	controller oidc.AuthorizationStartAdmission
	sources    *clientaddr.Limiter
}

func (admission oidcStartAdmission) AdmitOIDCAuthorizationStart(ctx context.Context, tx pgx.Tx) error {
	if admission.controller == nil {
		return oidc.ErrUnavailable
	}
	if source, ok := clientaddr.Source(ctx); ok && admission.sources != nil {
		if _, admitted := admission.sources.Take(clientaddr.Key(source), time.Now()); !admitted {
			return oidc.ErrAdmissionExhausted
		}
	}
	err := admission.controller.AdmitOIDCAuthorizationStart(ctx, tx)
	if errors.Is(err, quota.ErrExhausted) {
		return oidc.ErrAdmissionExhausted
	}
	if err != nil {
		return oidc.ErrUnavailable
	}
	return nil
}

func verifyServingTrustBeforeSchema(ctx context.Context, pool *pgxpool.Pool, process config.Config, inputs config.OIDCStartupTrust) error {
	trust, err := oidc.NewStartupTrust(inputs)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, process.MigrationApplyTimeout)
	defer cancel()
	return oidc.VerifyServingAttemptBinding(ctx, pool, trust)
}

func loadMDMAssetKeys(process config.Config) (brewcrypto.KeyCustody, error) {
	if process.MDMAssetKeyReference == "" {
		return nil, nil
	}
	return brewcrypto.LoadMDMAssetKeys(process.MDMAssetKeyReference)
}

func prepareSchemaWithAssetKeys(ctx context.Context, processConfig config.Config, mailQuota config.MailQuotaKey, keys brewcrypto.KeyCustody) error {
	migrationPool, closeMigrationPool, err := openPool(ctx, processConfig.MigrationDatabaseURL, obs.DatabaseMigration)
	if err != nil {
		return err
	}
	defer closeMigrationPool()
	return prepareSchemaOnPool(ctx, migrationPool, processConfig, mailQuota, keys)
}

func prepareSchemaOnPool(ctx context.Context, migrationPool *pgxpool.Pool, processConfig config.Config, mailQuota config.MailQuotaKey, keys brewcrypto.KeyCustody) error {
	if err := preflightInstanceKeys(ctx, migrationPool, processConfig, mailQuota, false); err != nil {
		return err
	}
	source, err := dbschema.Source()
	if err != nil {
		return err
	}
	report, err := appschema.ApplyWithAssetKeysReport(ctx, migrationPool, source, appschema.Bounds{
		Lock: processConfig.MigrationLockTimeout, Statement: processConfig.MigrationStatementTimeout, Apply: processConfig.MigrationApplyTimeout,
	}, keys)
	// prepareSchema also serves the offline OIDC apply command.
	// Bind the OTLP-only logger explicitly; never fall back to default stderr.
	report.Record(obs.WithLogger(ctx, obs.NewLogger(processConfig.LogLevel)))
	if err != nil {
		return schemaStartupFailure(err)
	}
	return appschema.BindPublicOrigin(ctx, migrationPool, processConfig.PublicOrigin)
}

type databaseRoleQuerier interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func verifyDatabaseRole(ctx context.Context, database databaseRoleQuerier, expected string) error {
	if ctx == nil || database == nil || expected == "" {
		return errors.New("database role verification is unavailable")
	}
	var current string
	if err := database.QueryRow(ctx, "SELECT current_user").Scan(&current); err != nil {
		return errors.New("database role verification failed")
	}
	if current != expected {
		return errors.New("database role is not least privileged")
	}
	return nil
}

type databaseReadiness struct{ pool *pgxpool.Pool }

func (readiness databaseReadiness) Ready(ctx context.Context) error {
	if readiness.pool == nil {
		return errors.New("database unavailable")
	}
	return nodes.DatabaseReady(ctx, readiness.pool)
}
