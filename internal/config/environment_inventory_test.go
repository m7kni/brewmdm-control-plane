package config_test

import (
	"fmt"
	"io/fs"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
)

// environmentInput records why one environment key may be read by the shipped
// Go binaries (#1688). The classes are the only reasons the repository accepts:
//
//	startup      a deployment fact read once at start-up (database, listen
//	             address, origin, release identity, migration budget,
//	             image-local path)
//	custody      a root key or secret reference held by deployment custody
//	first-owner  first Owner single sign-on, before any Settings page exists
//	telemetry    logging, trace sampling, Faro and OpenTelemetry inputs
//	test-only    refused in production, or compiled only into a test binary
//	historical-auth  refused by the serving command, but recognised by
//	                 upgrade tooling or historical configuration fixtures
//	capture-build operative only in a capture build (stage evidence capture)
//	file-field   a field inside a private file, not a process input
//	retired      a name whose value is never used and whose presence is reported
//	exception    a product value still read from the environment while its
//	             migration issue is open; the issue removes the row
//
// What the repository's own code reads comes from scanEnvironmentReads; what
// its libraries read is environmentLibraryKeys.
type environmentInput struct {
	class    string
	consumer string // repository path of a reader of the key
	reason   string
	issue    int // the migration issue, for exception rows only
}

var environmentInventory = map[string]environmentInput{
	"BREWMDM_ADE_FIXTURE_VERIFY_AT":                                           {"test-only", "internal/mdm/machineinfo/fixture_verifier.go", "Verification clock of the synthetic ADE fixture, inside a test-tagged binary.", 0},
	"BREWMDM_ADVISORY_EPSS_BASE_URL":                                          {"test-only", "internal/config/config.go", "Refused unless the deployment environment is test.", 0},
	"BREWMDM_ADVISORY_KEV_BASE_URL":                                           {"test-only", "internal/config/config.go", "Refused unless the deployment environment is test.", 0},
	"BREWMDM_ADVISORY_NVD_BASE_URL":                                           {"test-only", "internal/config/config.go", "Refused unless the deployment environment is test.", 0},
	"BREWMDM_ADVISORY_OSV_BASE_URL":                                           {"test-only", "internal/config/config.go", "Refused unless the deployment environment is test.", 0},
	"BREWMDM_ADVISORY_PROVIDER_ENABLED":                                       {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_APPLE_BUSINESS_CUSTODY_DIR":                                      {"custody", "internal/config/apple_business.go", "Deployment directory for private Apple Business key files; Settings selects the version.", 0},
	"BREWMDM_CF_ACCOUNT_ID":                                                   {"retired", "internal/config/config.go", "Outbound delivery is configured in Settings.", 0},
	"BREWMDM_CF_EMAIL_API_TOKEN":                                              {"retired", "internal/config/config.go", "Outbound delivery is configured in Settings.", 0},
	"BREWMDM_CYCLONEDX_CLI_PATH":                                              {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_DATABASE_URL":                                                    {"startup", "internal/config/config.go", "Request-serving database authority, required before reading Settings; the asset sidecar also needs the key, with its separate asset login.", 0},
	"BREWMDM_DEK_PREVIOUS_WRAPPING_KEY":                                       {"custody", "internal/config/config.go", "Root key or key reference held by deployment custody; never shown in Settings.", 0},
	"BREWMDM_DEK_PREVIOUS_WRAPPING_KEY_VERSION":                               {"custody", "internal/config/config.go", "Root key or key reference held by deployment custody; never shown in Settings.", 0},
	"BREWMDM_DEK_WRAPPING_KEY":                                                {"custody", "internal/config/config.go", "Root key or key reference held by deployment custody; never shown in Settings.", 0},
	"BREWMDM_DEK_WRAPPING_KEY_VERSION":                                        {"custody", "internal/config/config.go", "Root key or key reference held by deployment custody; never shown in Settings.", 0},
	"BREWMDM_DEPLOYMENT_ENVIRONMENT":                                          {"startup", "internal/config/config.go", "Deployment posture that selects environment-specific checks before serving and supplies the default telemetry label.", 0},
	"BREWMDM_DEV_AUTH_CREDENTIAL_PATH":                                        {"historical-auth", "internal/config/config.go", "Historical fixture input; any presence stops the serving command.", 0},
	"BREWMDM_DEV_AUTH_ENABLED":                                                {"historical-auth", "internal/config/config.go", "Historical fixture input; any presence stops the serving command.", 0},
	"BREWMDM_DEV_AUTH_OWNER_USER_ID":                                          {"historical-auth", "internal/config/config.go", "Historical fixture input; any presence stops the serving command.", 0},
	"BREWMDM_EMAIL_ENABLED":                                                   {"retired", "internal/config/config.go", "Outbound delivery is configured in Settings.", 0},
	"BREWMDM_EMAIL_FROM_ADDRESS":                                              {"retired", "internal/config/config.go", "Outbound delivery is configured in Settings.", 0},
	"BREWMDM_EMAIL_FROM_NAME":                                                 {"retired", "internal/config/config.go", "Outbound delivery is configured in Settings.", 0},
	"BREWMDM_EMAIL_TRANSPORT":                                                 {"retired", "internal/config/config.go", "Outbound delivery is configured in Settings.", 0},
	"BREWMDM_ENDPOINT_STOPPED_REPORTING_THRESHOLD_SECONDS":                    {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_ENDPOINT_UPDATE_PACKAGE_ROOT":                                    {"startup", "internal/config/config.go", "Image-local storage or executable path; a deployment fact, not a product setting.", 0},
	"BREWMDM_EXTERNAL_DEVICE_METADATA_CLIENT_ID":                              {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_EXTERNAL_DEVICE_METADATA_CONFIGURATION_ID":                       {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_EXTERNAL_DEVICE_METADATA_ENABLED":                                {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_EXTERNAL_DEVICE_METADATA_SECRET_MATERIAL":                        {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_EXTERNAL_DEVICE_METADATA_SECRET_REFERENCE":                       {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_EXTERNAL_DEVICE_METADATA_SECRET_VERSION":                         {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_EXTERNAL_DEVICE_METADATA_SYNC_CADENCE_SECONDS":                   {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_EXTERNAL_DEVICE_METADATA_TENANT_ID":                              {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_FARO_COLLECTOR_URL":                                              {"telemetry", "internal/config/faro.go", "Hosted collector origin and public ingestion URL for the console.", 0},
	"BREWMDM_FARO_REPLAY_ENABLED":                                             {"telemetry", "internal/config/faro.go", "Deployment consent to export console replay to that collector.", 0},
	"BREWMDM_HTTP_ADDR":                                                       {"startup", "internal/config/config.go", "Listener address the daemon binds to serve requests.", 0},
	"BREWMDM_TRUSTED_PROXY_CIDRS":                                             {"startup", "internal/config/config.go", "Networks the deployment's proxies connect from; a deployment fact, not a product setting.", 0},
	"BREWMDM_CLIENT_ADDRESS_HEADER":                                           {"startup", "internal/config/config.go", "Header in which those proxies name the client; a deployment fact, not a product setting.", 0},
	"BREWMDM_INVITATION_BATCH_SIZE":                                           {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_INVITATION_CADENCE_SECONDS":                                      {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_JAVA_EXECUTABLE_PATH":                                            {"startup", "internal/config/config.go", "Image-local storage or executable path; a deployment fact, not a product setting.", 0},
	"BREWMDM_JENA_SHACL_PATH":                                                 {"startup", "internal/config/config.go", "Image-local storage or executable path; a deployment fact, not a product setting.", 0},
	"BREWMDM_LOG_LEVEL":                                                       {"telemetry", "internal/config/config.go", "Process logging level and trace sampling; telemetry may stay environment-configured.", 0},
	"BREWMDM_MAGIC_LINK_DELIVERY_DATABASE_URL":                                {"historical-auth", "internal/config/oidc_serving.go", "Former sign-in input; any presence stops the serving command.", 0},
	"BREWMDM_MAGIC_LINK_DELIVERY_KEY":                                         {"historical-auth", "internal/config/mail_quota.go", "Legacy key; preflight compares it with the carried mail quota key. Refused by the serving command.", 0},
	"BREWMDM_MAGIC_LINK_DELIVERY_KEY_VERSION":                                 {"historical-auth", "internal/config/mail_quota.go", "Legacy key version; preflight compares it with the carried mail quota key version. Refused by the serving command.", 0},
	"BREWMDM_MAGIC_LINK_KEY_VERSION":                                          {"historical-auth", "internal/config/oidc_serving.go", "Former sign-in input; any presence stops the serving command.", 0},
	"BREWMDM_MAGIC_LINK_ROOT_KEY":                                             {"historical-auth", "internal/config/oidc_serving.go", "Former sign-in input; any presence stops the serving command.", 0},
	"BREWMDM_MAIL_QUOTA_KEY":                                                  {"custody", "internal/config/mail_quota.go", "Root key or key reference held by deployment custody; never shown in Settings.", 0},
	"BREWMDM_MAIL_QUOTA_KEY_VERSION":                                          {"custody", "internal/config/mail_quota.go", "Root key or key reference held by deployment custody; never shown in Settings.", 0},
	"BREWMDM_MDM_ACTIVATION_LOCK_ESCROW_ENABLED":                              {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_MDM_ADE_AUTOMATIC_RELEASE":                                       {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_MDM_ADE_MACOS_MINIMUM_OS_VERSION":                                {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_MDM_ADE_PROFILE_UUID":                                            {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_MDM_ADE_SYNC_ENABLED":                                            {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_MDM_APPLE_BUSINESS_CREDENTIAL_REFERENCE":                         {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_MDM_APPLE_BUSINESS_CREDENTIAL_VERSION":                           {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_MDM_APPLE_BUSINESS_ENABLED":                                      {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_MDM_APPLE_BUSINESS_MDM_SERVER_ID":                                {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_MDM_APPS_BOOKS_SETUP_ENABLED":                                    {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_MDM_ASSET_ADDR":                                                  {"startup", "cmd/brewmdm-mdm-assets/main.go", "Asset sidecar listen address.", 0},
	"BREWMDM_MDM_ASSET_KEY_REFERENCE":                                         {"custody", "internal/config/config.go", "Read-only file path for the dedicated MDM asset keyring; never contains key material.", 0},
	"BREWMDM_MDM_ASSET_ORIGIN":                                                {"startup", "internal/config/config.go", "Public origin of the asset host; the sidecar and the server must agree before serving.", 0},
	"BREWMDM_MDM_CAPTURE_DIR":                                                 {"capture-build", "internal/mdm/capture/settings.go", "Stage evidence capture window; operative only in the lab capture build (#1694).", 0},
	"BREWMDM_MDM_CAPTURE_ENROLMENT_ID":                                        {"capture-build", "internal/mdm/capture/settings.go", "Stage evidence capture window; operative only in the lab capture build (#1694).", 0},
	"BREWMDM_MDM_CAPTURE_UNTIL":                                               {"capture-build", "internal/mdm/capture/settings.go", "Stage evidence capture window; operative only in the lab capture build (#1694).", 0},
	"BREWMDM_MDM_DDM_CUSTOM_PREDICATES_ENABLED":                               {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_MDM_DDM_STATUS_SUBSCRIPTIONS_ENABLED":                            {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_MDM_DENY_ADDR":                                                   {"startup", "cmd/brewmdm-mdm-deny/main.go", "Deny sidecar listen address.", 0},
	"BREWMDM_MDM_DEVICE_ORIGIN":                                               {"startup", "internal/config/config.go", "Device-facing origin selects which host answers device routes at start-up.", 0},
	"BREWMDM_MDM_ENABLED":                                                     {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_MDM_FILEVAULT_ESCROW_ENABLED":                                    {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_MDM_LOCATION_RETENTION_SECONDS":                                  {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_MDM_PROFILE_DECLARATIVE_ROUTE_ENABLED":                           {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_MDM_PROFILE_LAYERING_ENABLED":                                    {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_MDM_PUSH_SECRET_REFERENCE":                                       {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_MDM_PUSH_SECRET_VERSION":                                         {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_MDM_REMOTE_OPERATIONS_ENABLED":                                   {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_MDM_SCEP_CA_SECRET_REFERENCE":                                    {"custody", "internal/config/config.go", "Deployment reference for the SCEP CA in custody, read before MDM serves.", 0},
	"BREWMDM_MDM_SCEP_CA_SECRET_VERSION":                                      {"custody", "internal/config/config.go", "Deployment-selected version of the SCEP CA in custody, read before MDM serves.", 0},
	"BREWMDM_MDM_SETTINGS_COMMANDS_ENABLED":                                   {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_MDM_SIGNATURE_SKEW_SECONDS":                                      {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_MDM_SIGNING_BEARER_REFERENCE":                                    {"custody", "internal/config/config.go", "Path to the private signing bearer file; the value is a reference, never the credential.", 0},
	"BREWMDM_MDM_TOPIC":                                                       {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_MIGRATION_APPLY_TIMEOUT_SECONDS":                                 {"startup", "internal/config/config.go", "Migration budget, read once before the migration chain runs and so before Settings can be.", 0},
	"BREWMDM_MIGRATION_DATABASE_URL":                                          {"startup", "internal/config/config.go", "Separate schema authority used before serving against the database.", 0},
	"BREWMDM_MIGRATION_LOCK_TIMEOUT_SECONDS":                                  {"startup", "internal/config/config.go", "Migration budget, read once before the migration chain runs and so before Settings can be.", 0},
	"BREWMDM_MIGRATION_STATEMENT_TIMEOUT_SECONDS":                             {"startup", "internal/config/config.go", "Migration budget, read once before the migration chain runs and so before Settings can be.", 0},
	"BREWMDM_NONPRODUCTION_OIDC_SEED_CLIENT_ID":                               {"historical-auth", "internal/config/config.go", "Historical OIDC seed fixture; any presence stops the serving command.", 0},
	"BREWMDM_NONPRODUCTION_OIDC_SEED_ENABLED":                                 {"historical-auth", "internal/config/config.go", "Historical OIDC seed fixture; any presence stops the serving command.", 0},
	"BREWMDM_NONPRODUCTION_OIDC_SEED_ISSUER":                                  {"historical-auth", "internal/config/config.go", "Historical OIDC seed fixture; any presence stops the serving command.", 0},
	"BREWMDM_NONPRODUCTION_OIDC_SEED_OWNER_SUBJECT":                           {"historical-auth", "internal/config/config.go", "Historical OIDC seed fixture; any presence stops the serving command.", 0},
	"BREWMDM_NONPRODUCTION_OIDC_SEED_REDIRECT_URI":                            {"historical-auth", "internal/config/config.go", "Historical OIDC seed fixture; any presence stops the serving command.", 0},
	"BREWMDM_NOTIFICATION_EMAIL_RECIPIENT_PATH":                               {"retired", "internal/config/config.go", "Outbound delivery is configured in Settings.", 0},
	"BREWMDM_NOTIFICATION_SLACK_DESTINATION_PATH":                             {"retired", "internal/config/config.go", "Outbound delivery is configured in Settings.", 0},
	"BREWMDM_OIDC_ATTEMPT_KEY":                                                {"first-owner", "internal/config/config.go", "First Owner single sign-on custody: client secret and attempt key.", 0},
	"BREWMDM_OIDC_ATTEMPT_KEY_REFERENCE":                                      {"first-owner", "internal/config/config.go", "First Owner single sign-on custody: client secret and attempt key.", 0},
	"BREWMDM_OIDC_BREAK_GLASS_CLAIM":                                          {"first-owner", "internal/config/oidc_startup.go", "First Owner single sign-on: the issuer, client and redirect the bootstrap binds to.", 0},
	"BREWMDM_OIDC_BREAK_GLASS_CLAIM_VALUE":                                    {"first-owner", "internal/config/oidc_startup.go", "Optional exact value bound to the emergency Owner selector at startup.", 0},
	"BREWMDM_OIDC_BREAK_GLASS_SUBJECT":                                        {"first-owner", "internal/config/oidc_startup.go", "First Owner single sign-on: the issuer, client and redirect the bootstrap binds to.", 0},
	"BREWMDM_OIDC_CLIENT_ID":                                                  {"first-owner", "internal/config/oidc_startup.go", "First Owner single sign-on: the issuer, client and redirect the bootstrap binds to.", 0},
	"BREWMDM_OIDC_CLIENT_SECRET_MATERIAL":                                     {"first-owner", "internal/config/config.go", "First Owner single sign-on custody: client secret and attempt key.", 0},
	"BREWMDM_OIDC_CLIENT_SECRET_REFERENCE":                                    {"first-owner", "internal/config/config.go", "First Owner single sign-on custody: client secret and attempt key.", 0},
	"BREWMDM_OIDC_CLIENT_SECRET_VERSION_LOCATOR":                              {"first-owner", "internal/config/config.go", "First Owner single sign-on custody: client secret and attempt key.", 0},
	"BREWMDM_OIDC_FIRST_OWNER_EMAIL":                                          {"first-owner", "internal/config/oidc_startup.go", "Optional address assertion for the one-time everyday Owner assignment.", 0},
	"BREWMDM_OIDC_ISSUER":                                                     {"first-owner", "internal/config/oidc_startup.go", "First Owner single sign-on: the issuer, client and redirect the bootstrap binds to.", 0},
	"BREWMDM_OIDC_REDIRECT_URI":                                               {"first-owner", "internal/config/oidc_startup.go", "First Owner single sign-on: the issuer, client and redirect the bootstrap binds to.", 0},
	"BREWMDM_POLICY_WRAPPING_KEY":                                             {"custody", "internal/config/config.go", "Root key or key reference held by deployment custody; never shown in Settings.", 0},
	"BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY":                             {"custody", "internal/config/config.go", "Root key or key reference held by deployment custody; never shown in Settings.", 0},
	"BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY_VERSION":                     {"custody", "internal/config/config.go", "Root key or key reference held by deployment custody; never shown in Settings.", 0},
	"BREWMDM_PREAUTHORIZED_ENROLLMENT_PREVIOUS_LOOKUP_KEY":                    {"custody", "internal/config/config.go", "Root key or key reference held by deployment custody; never shown in Settings.", 0},
	"BREWMDM_PREAUTHORIZED_ENROLLMENT_PREVIOUS_LOOKUP_KEY_VERSION":            {"custody", "internal/config/config.go", "Root key or key reference held by deployment custody; never shown in Settings.", 0},
	"BREWMDM_PREAUTHORIZED_ENROLLMENT_RESPONSE_PREVIOUS_WRAPPING_KEY":         {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_PREAUTHORIZED_ENROLLMENT_RESPONSE_PREVIOUS_WRAPPING_KEY_VERSION": {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_PREAUTHORIZED_ENROLLMENT_RESPONSE_WRAPPING_KEY":                  {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_PREAUTHORIZED_ENROLLMENT_RESPONSE_WRAPPING_KEY_VERSION":          {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_PUBLIC_ORIGIN":                                                   {"startup", "internal/config/config.go", "Trusted browser origin and base of the registered first-Owner redirect, set before serving.", 0},
	"BREWMDM_QUOTA_BATCH_SIZE":                                                {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_QUOTA_CADENCE_SECONDS":                                           {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_RECEIPT_MAINTENANCE_DATABASE_URL":                                {"startup", "internal/config/config.go", "Required separate login for the supervised receipt-pruning job; the serving database login is not a fallback.", 0},
	"BREWMDM_RELEASE_VERSION":                                                 {"startup", "internal/config/config.go", "Release identity required by the daemon and asset sidecar before telemetry starts.", 0},
	"BREWMDM_SBOM_ATTESTATION_SOURCE_ID":                                      {"startup", "internal/config/config.go", "SBOM attestation source identity, fixed by the deployment.", 0},
	"BREWMDM_SBOM_ATTESTATION_WRAPPING_KEY":                                   {"custody", "internal/config/config.go", "Root key or key reference held by deployment custody; never shown in Settings.", 0},
	"BREWMDM_SBOM_ATTESTATION_WRAPPING_KEY_REFERENCE":                         {"custody", "internal/config/config.go", "Root key or key reference held by deployment custody; never shown in Settings.", 0},
	"BREWMDM_SMTP_HOST":                                                       {"retired", "internal/config/config.go", "Outbound delivery is configured in Settings.", 0},
	"BREWMDM_SMTP_PASSWORD":                                                   {"retired", "internal/config/config.go", "Outbound delivery is configured in Settings.", 0},
	"BREWMDM_SMTP_PORT":                                                       {"retired", "internal/config/config.go", "Outbound delivery is configured in Settings.", 0},
	"BREWMDM_SMTP_USERNAME":                                                   {"retired", "internal/config/config.go", "Outbound delivery is configured in Settings.", 0},
	"BREWMDM_SPDX_TOOLS_JAR_PATH":                                             {"startup", "internal/config/config.go", "Image-local storage or executable path; a deployment fact, not a product setting.", 0},
	"BREWMDM_TELEMETRY_ENVIRONMENT":                                           {"telemetry", "internal/config/config.go", "Startup-bound control-plane signal label independent of deployment posture.", 0},
	"BREWMDM_TRACE_SAMPLE_RATIO":                                              {"telemetry", "internal/config/config.go", "Process logging level and trace sampling; telemetry may stay environment-configured.", 0},
	"BREWMDM_TRANSIENT_BATCH_SIZE":                                            {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"BREWMDM_TRANSIENT_CADENCE_SECONDS":                                       {"retired", "internal/config/config.go", "Retired name kept only so startup can warn; never read as a value.", 0},
	"OTEL_EXPORTER_OTLP_ENDPOINT":                                             {"telemetry", "internal/obs/telemetry.go", "OpenTelemetry exporter destination.", 0},
	"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT":                                      {"telemetry", "internal/obs/telemetry.go", "OpenTelemetry exporter destination.", 0},
	"OTEL_RESOURCE_ATTRIBUTES":                                                {"telemetry", "internal/obs/resource.go", "OpenTelemetry resource identity.", 0},
	"OTEL_SERVICE_NAME":                                                       {"telemetry", "internal/obs/resource.go", "OpenTelemetry resource identity.", 0},
}

// environmentClassKeys pins the exact keys of every class, so a new key cannot
// pass by taking a class that fits: adding one is a second, reviewed edit here.
var environmentClassKeys = map[string][]string{
	"startup": {
		"BREWMDM_CLIENT_ADDRESS_HEADER",
		"BREWMDM_DATABASE_URL",
		"BREWMDM_DEPLOYMENT_ENVIRONMENT",
		"BREWMDM_ENDPOINT_UPDATE_PACKAGE_ROOT",
		"BREWMDM_HTTP_ADDR",
		"BREWMDM_JAVA_EXECUTABLE_PATH",
		"BREWMDM_JENA_SHACL_PATH",
		"BREWMDM_MDM_ASSET_ADDR",
		"BREWMDM_MDM_ASSET_ORIGIN",
		"BREWMDM_MDM_DENY_ADDR",
		"BREWMDM_MDM_DEVICE_ORIGIN",
		"BREWMDM_MIGRATION_APPLY_TIMEOUT_SECONDS",
		"BREWMDM_MIGRATION_DATABASE_URL",
		"BREWMDM_MIGRATION_LOCK_TIMEOUT_SECONDS",
		"BREWMDM_MIGRATION_STATEMENT_TIMEOUT_SECONDS",
		"BREWMDM_PUBLIC_ORIGIN",
		"BREWMDM_RECEIPT_MAINTENANCE_DATABASE_URL",
		"BREWMDM_RELEASE_VERSION",
		"BREWMDM_TRUSTED_PROXY_CIDRS",
		"BREWMDM_SBOM_ATTESTATION_SOURCE_ID",
		"BREWMDM_SPDX_TOOLS_JAR_PATH",
	},
	"custody": {
		"BREWMDM_APPLE_BUSINESS_CUSTODY_DIR",
		"BREWMDM_DEK_PREVIOUS_WRAPPING_KEY",
		"BREWMDM_DEK_PREVIOUS_WRAPPING_KEY_VERSION",
		"BREWMDM_DEK_WRAPPING_KEY",
		"BREWMDM_DEK_WRAPPING_KEY_VERSION",
		"BREWMDM_MAIL_QUOTA_KEY",
		"BREWMDM_MAIL_QUOTA_KEY_VERSION",
		"BREWMDM_MDM_ASSET_KEY_REFERENCE",
		"BREWMDM_MDM_SCEP_CA_SECRET_REFERENCE",
		"BREWMDM_MDM_SCEP_CA_SECRET_VERSION",
		"BREWMDM_MDM_SIGNING_BEARER_REFERENCE",
		"BREWMDM_POLICY_WRAPPING_KEY",
		"BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY",
		"BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY_VERSION",
		"BREWMDM_PREAUTHORIZED_ENROLLMENT_PREVIOUS_LOOKUP_KEY",
		"BREWMDM_PREAUTHORIZED_ENROLLMENT_PREVIOUS_LOOKUP_KEY_VERSION",
		"BREWMDM_SBOM_ATTESTATION_WRAPPING_KEY",
		"BREWMDM_SBOM_ATTESTATION_WRAPPING_KEY_REFERENCE",
	},
	"first-owner": {
		"BREWMDM_OIDC_ATTEMPT_KEY",
		"BREWMDM_OIDC_ATTEMPT_KEY_REFERENCE",
		"BREWMDM_OIDC_BREAK_GLASS_CLAIM",
		"BREWMDM_OIDC_BREAK_GLASS_CLAIM_VALUE",
		"BREWMDM_OIDC_BREAK_GLASS_SUBJECT",
		"BREWMDM_OIDC_CLIENT_ID",
		"BREWMDM_OIDC_CLIENT_SECRET_MATERIAL",
		"BREWMDM_OIDC_CLIENT_SECRET_REFERENCE",
		"BREWMDM_OIDC_CLIENT_SECRET_VERSION_LOCATOR",
		"BREWMDM_OIDC_FIRST_OWNER_EMAIL",
		"BREWMDM_OIDC_ISSUER",
		"BREWMDM_OIDC_REDIRECT_URI",
	},
	"telemetry": {
		"BREWMDM_FARO_COLLECTOR_URL",
		"BREWMDM_FARO_REPLAY_ENABLED",
		"BREWMDM_LOG_LEVEL",
		"BREWMDM_TELEMETRY_ENVIRONMENT",
		"BREWMDM_TRACE_SAMPLE_RATIO",
		"OTEL_EXPORTER_OTLP_ENDPOINT",
		"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
		"OTEL_RESOURCE_ATTRIBUTES",
		"OTEL_SERVICE_NAME",
	},
	"test-only": {
		"BREWMDM_ADE_FIXTURE_VERIFY_AT",
		"BREWMDM_ADVISORY_EPSS_BASE_URL",
		"BREWMDM_ADVISORY_KEV_BASE_URL",
		"BREWMDM_ADVISORY_NVD_BASE_URL",
		"BREWMDM_ADVISORY_OSV_BASE_URL",
	},
	"historical-auth": {
		"BREWMDM_DEV_AUTH_CREDENTIAL_PATH",
		"BREWMDM_DEV_AUTH_ENABLED",
		"BREWMDM_DEV_AUTH_OWNER_USER_ID",
		"BREWMDM_MAGIC_LINK_DELIVERY_DATABASE_URL",
		"BREWMDM_MAGIC_LINK_DELIVERY_KEY",
		"BREWMDM_MAGIC_LINK_DELIVERY_KEY_VERSION",
		"BREWMDM_MAGIC_LINK_KEY_VERSION",
		"BREWMDM_MAGIC_LINK_ROOT_KEY",
		"BREWMDM_NONPRODUCTION_OIDC_SEED_CLIENT_ID",
		"BREWMDM_NONPRODUCTION_OIDC_SEED_ENABLED",
		"BREWMDM_NONPRODUCTION_OIDC_SEED_ISSUER",
		"BREWMDM_NONPRODUCTION_OIDC_SEED_OWNER_SUBJECT",
		"BREWMDM_NONPRODUCTION_OIDC_SEED_REDIRECT_URI",
	},
	"capture-build": {
		"BREWMDM_MDM_CAPTURE_DIR",
		"BREWMDM_MDM_CAPTURE_ENROLMENT_ID",
		"BREWMDM_MDM_CAPTURE_UNTIL",
	},
	"file-field": {},
	"retired": {
		"BREWMDM_CF_ACCOUNT_ID",
		"BREWMDM_CF_EMAIL_API_TOKEN",
		"BREWMDM_CYCLONEDX_CLI_PATH",
		"BREWMDM_EMAIL_ENABLED",
		"BREWMDM_EMAIL_FROM_ADDRESS",
		"BREWMDM_EMAIL_FROM_NAME",
		"BREWMDM_EMAIL_TRANSPORT",
		"BREWMDM_NOTIFICATION_EMAIL_RECIPIENT_PATH",
		"BREWMDM_NOTIFICATION_SLACK_DESTINATION_PATH",
		"BREWMDM_SMTP_HOST",
		"BREWMDM_SMTP_PASSWORD",
		"BREWMDM_SMTP_PORT",
		"BREWMDM_SMTP_USERNAME",
		"BREWMDM_ADVISORY_PROVIDER_ENABLED",
		"BREWMDM_ENDPOINT_STOPPED_REPORTING_THRESHOLD_SECONDS",
		"BREWMDM_EXTERNAL_DEVICE_METADATA_CLIENT_ID",
		"BREWMDM_EXTERNAL_DEVICE_METADATA_CONFIGURATION_ID",
		"BREWMDM_EXTERNAL_DEVICE_METADATA_ENABLED",
		"BREWMDM_EXTERNAL_DEVICE_METADATA_SECRET_MATERIAL",
		"BREWMDM_EXTERNAL_DEVICE_METADATA_SECRET_REFERENCE",
		"BREWMDM_EXTERNAL_DEVICE_METADATA_SECRET_VERSION",
		"BREWMDM_EXTERNAL_DEVICE_METADATA_SYNC_CADENCE_SECONDS",
		"BREWMDM_EXTERNAL_DEVICE_METADATA_TENANT_ID",
		"BREWMDM_INVITATION_BATCH_SIZE",
		"BREWMDM_INVITATION_CADENCE_SECONDS",
		"BREWMDM_MDM_ACTIVATION_LOCK_ESCROW_ENABLED",
		"BREWMDM_MDM_ADE_AUTOMATIC_RELEASE",
		"BREWMDM_MDM_ADE_MACOS_MINIMUM_OS_VERSION",
		"BREWMDM_MDM_ADE_PROFILE_UUID",
		"BREWMDM_MDM_ADE_SYNC_ENABLED",
		"BREWMDM_MDM_APPLE_BUSINESS_CREDENTIAL_REFERENCE",
		"BREWMDM_MDM_APPLE_BUSINESS_CREDENTIAL_VERSION",
		"BREWMDM_MDM_APPLE_BUSINESS_ENABLED",
		"BREWMDM_MDM_APPLE_BUSINESS_MDM_SERVER_ID",
		"BREWMDM_MDM_APPS_BOOKS_SETUP_ENABLED",
		"BREWMDM_MDM_DDM_CUSTOM_PREDICATES_ENABLED",
		"BREWMDM_MDM_DDM_STATUS_SUBSCRIPTIONS_ENABLED",
		"BREWMDM_MDM_ENABLED",
		"BREWMDM_MDM_FILEVAULT_ESCROW_ENABLED",
		"BREWMDM_MDM_LOCATION_RETENTION_SECONDS",
		"BREWMDM_MDM_PROFILE_DECLARATIVE_ROUTE_ENABLED",
		"BREWMDM_MDM_PROFILE_LAYERING_ENABLED",
		"BREWMDM_MDM_PUSH_SECRET_REFERENCE",
		"BREWMDM_MDM_PUSH_SECRET_VERSION",
		"BREWMDM_MDM_REMOTE_OPERATIONS_ENABLED",
		"BREWMDM_MDM_SETTINGS_COMMANDS_ENABLED",
		"BREWMDM_MDM_SIGNATURE_SKEW_SECONDS",
		"BREWMDM_MDM_TOPIC",
		"BREWMDM_PREAUTHORIZED_ENROLLMENT_RESPONSE_PREVIOUS_WRAPPING_KEY",
		"BREWMDM_PREAUTHORIZED_ENROLLMENT_RESPONSE_PREVIOUS_WRAPPING_KEY_VERSION",
		"BREWMDM_PREAUTHORIZED_ENROLLMENT_RESPONSE_WRAPPING_KEY",
		"BREWMDM_PREAUTHORIZED_ENROLLMENT_RESPONSE_WRAPPING_KEY_VERSION",
		"BREWMDM_QUOTA_BATCH_SIZE",
		"BREWMDM_QUOTA_CADENCE_SECONDS",
		"BREWMDM_TRANSIENT_BATCH_SIZE",
		"BREWMDM_TRANSIENT_CADENCE_SECONDS",
	},
	"exception": {},
}

// environmentExceptionKeys pins the product values still read from the
// environment under the issue that moves each one.
var environmentExceptionKeys = map[int][]string{}

// environmentLibraryKeys are the names, and the NAME_ families, that imported
// modules and the Go runtime read for themselves. The repository cannot
// classify or refuse them, so the guide names them instead. The list is kept by
// hand: nothing detects a new one.
var environmentLibraryKeys = []string{
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
	"PGHOST", "PGPORT", "PGDATABASE", "PGUSER", "PGPASSWORD", "PGPASSFILE", "PGAPPNAME", "PGCONNECT_TIMEOUT",
	"PGSSLMODE", "PGSSLKEY", "PGSSLCERT", "PGSSLCERTMODE", "PGSSLSNI", "PGSSLROOTCERT", "PGSSLPASSWORD", "PGSSLNEGOTIATION",
	"PGTARGETSESSIONATTRS", "PGSERVICE", "PGSERVICEFILE", "PGTZ", "PGOPTIONS", "PGMINPROTOCOLVERSION", "PGMAXPROTOCOLVERSION",
	"PGCHANNELBINDING", "PGREQUIREAUTH",
	"OTEL_EXPORTER_OTLP_", "OTEL_TRACES_SAMPLER", "OTEL_TRACES_SAMPLER_ARG", "OTEL_BSP_", "OTEL_BLRP_", "OTEL_METRIC_EXPORT_",
	"OTEL_METRICS_EXEMPLAR_FILTER", "OTEL_ATTRIBUTE_", "OTEL_SPAN_", "OTEL_EVENT_", "OTEL_LINK_", "OTEL_LOGRECORD_", "OTEL_GO_X_",
	"CLOUDFLARE_BASE_URL", "CLOUDFLARE_API_TOKEN", "CLOUDFLARE_API_KEY", "CLOUDFLARE_EMAIL", "CLOUDFLARE_API_USER_SERVICE_KEY", "CLOUDFLARE_CUSTOM_HEADERS",
	"GRPC_", "GOLANG_PROTOBUF_REGISTRATION_CONFLICT", "GOPROTODEBUG", "DEBUG_HTTP2_GOROUTINES",
	"GODEBUG", "GOGC", "GOMEMLIMIT", "GOMAXPROCS", "GOTRACEBACK", "SSL_CERT_FILE", "SSL_CERT_DIR", "TZ", "ZONEINFO", "TMPDIR", "HOME", "PATH",
}

// retiredEnvironmentKeys are the keys whose presence may be reported and whose
// value may not be used: config.RetiredKeys, and the ADE profile key that warns
// separately.
func retiredEnvironmentKeys() []string {
	return append(slices.Clone(config.RetiredKeys), "BREWMDM_MDM_ADE_PROFILE_UUID")
}

// retiredReadSites pins the reads of a retired key: one, by the function that
// reports the keys a deployment still sets. The ADE profile key has its own
// presence-only warning in the MDM loader.
func retiredReadSites(key string) []string {
	if key == "BREWMDM_MDM_ADE_PROFILE_UUID" {
		return []string{"internal/config/config.go loadMDMConfiguration"}
	}
	return []string{"internal/config/config.go retiredKeysSet"}
}

// environmentInputProblems returns every way the reads of the shipped source,
// the names it spells (spelled, by file) and the inventory disagree.
func environmentInputProblems(repo fs.FS, inventory map[string]environmentInput, pinned map[string][]string, pinnedExceptions map[int][]string, reads environmentReads, spelled map[string][]string) []string {
	problems := slices.Clone(reads.problems)
	problem := func(format string, arguments ...any) {
		problems = append(problems, fmt.Sprintf(format, arguments...))
	}
	retired := retiredEnvironmentKeys()
	for key, files := range reads.files {
		if _, ok := inventory[key]; !ok {
			problem("%s is read by %s but has no classification: a new product setting belongs in Settings, not the environment", key, strings.Join(slices.Sorted(slices.Values(files)), ", "))
		}
	}
	for key, files := range spelled {
		if strings.HasSuffix(key, "_") {
			continue // a prefix in prose or a pattern, not a key
		}
		input, ok := inventory[key]
		if !ok {
			problem("%s is named by %s but has no classification", key, strings.Join(files, ", "))
			continue
		}
		if slices.Contains(config.RetiredKeys, key) {
			for _, file := range files {
				if file != "internal/config/config.go" && file != "internal/runtimesettings/shipped.go" && file != input.consumer {
					problem("%s is retired but %s names it", key, file)
				}
			}
		}
	}
	classes, exceptions := map[string][]string{}, map[int][]string{}
	for key, input := range inventory {
		classes[input.class] = append(classes[input.class], key)
		if input.class == "exception" {
			exceptions[input.issue] = append(exceptions[input.issue], key)
		}
		if input.reason == "" || input.consumer == "" {
			problem("%s needs a consumer and a reason", key)
		}
		if (input.class == "exception") != (input.issue > 0) {
			problem("%s: only exception rows carry an issue, and every exception row needs one", key)
		}
		files := reads.files[key]
		if input.class == "file-field" {
			if len(files) > 0 {
				problem("%s is a file field but %s reads it from the environment", key, strings.Join(files, ", "))
			}
			if text, err := fs.ReadFile(repo, input.consumer); err != nil || !strings.Contains(string(text), key) {
				problem("%s names consumer %s, which does not contain the key", key, input.consumer)
			}
		} else if len(files) == 0 {
			problem("%s is classified but nothing reads it: remove the row", key)
		} else if !slices.Contains(files, input.consumer) {
			problem("%s names consumer %s, which does not read the key", key, input.consumer)
		}
		if (input.class == "retired") != slices.Contains(retired, key) {
			problem("%s: retired class and the retirement list disagree", key)
		}
		if slices.Contains(retired, key) && len(reads.values[key]) > 0 {
			problem("%s is retired but %s uses its value", key, strings.Join(reads.values[key], ", "))
		}
		sites := slices.Sorted(maps.Values(reads.at[key]))
		if want := retiredReadSites(key); slices.Contains(retired, key) && !slices.Equal(sites, want) {
			problem("%s is retired but is read by %s, want only %s", key, strings.Join(sites, ", "), strings.Join(want, ", "))
		}
		const authRefusal = "internal/config/oidc_serving.go RefuseRetiredHumanAuthentication"
		if (input.class == "historical-auth") != slices.Contains(sites, authRefusal) {
			problem("%s: historical-auth class and the serving refusal disagree", key)
		}
	}
	for class, keys := range classes {
		if _, ok := pinned[class]; !ok {
			problem("unknown class %q of %s", class, strings.Join(keys, ", "))
		}
	}
	for class, want := range pinned {
		problems = append(problems, keySetProblems(class+" keys", classes[class], want)...)
	}
	for issue, keys := range exceptions {
		if _, ok := pinnedExceptions[issue]; !ok {
			problem("issue #%d is not a pinned migration issue (%s)", issue, strings.Join(keys, ", "))
		}
	}
	for issue, want := range pinnedExceptions {
		problems = append(problems, keySetProblems(fmt.Sprintf("exception keys of #%d", issue), exceptions[issue], want)...)
	}
	slices.Sort(problems)
	return problems
}

func keySetProblems(set string, got, want []string) []string {
	var problems []string
	for _, key := range got {
		if !slices.Contains(want, key) {
			problems = append(problems, fmt.Sprintf("%s: %s is not in the pinned set", set, key))
		}
	}
	for _, key := range want {
		if !slices.Contains(got, key) {
			problems = append(problems, fmt.Sprintf("%s: %s is pinned but not in the inventory", set, key))
		}
	}
	return problems
}

func TestEnvironmentInputsAreAccounted(t *testing.T) {
	t.Parallel()
	repo := openDocumentationRepository(t)
	reads, err := scanEnvironmentReads(repo)
	if err != nil {
		t.Fatal(err)
	}
	if problems := environmentInputProblems(repo, environmentInventory, environmentClassKeys, environmentExceptionKeys, reads, sourceConfigurationKeys(t, repo)); len(problems) > 0 {
		t.Fatalf("the environment inventory and the source disagree:\n%s", strings.Join(problems, "\n"))
	}
}

// Each change to the inventory or to the reads is reported exactly as listed,
// against a clean baseline, so a problem cannot be raised by an unrelated rule.
// TestEnvironmentReadsCheckSeesEveryRoute proves the scan itself.
func TestEnvironmentInputCheckRejectsAddedKnobsAndAcceptsSupportedInputs(t *testing.T) {
	t.Parallel()
	repo := openDocumentationRepository(t)
	reads, err := scanEnvironmentReads(repo)
	if err != nil {
		t.Fatal(err)
	}
	spelled := sourceConfigurationKeys(t, repo)
	if problems := environmentInputProblems(repo, environmentInventory, environmentClassKeys, environmentExceptionKeys, reads, spelled); len(problems) > 0 {
		t.Fatalf("baseline is not clean:\n%s", strings.Join(problems, "\n"))
	}
	// The repository only asks whether the OpenTelemetry endpoint is set; its
	// value is the exporter's, so that key has a reader but no value reader.
	for _, supported := range []struct {
		key, class string
		readers    map[string][]string
	}{
		{"BREWMDM_HTTP_ADDR", "startup", reads.values},
		{"BREWMDM_OIDC_ISSUER", "first-owner", reads.values},
		{"OTEL_EXPORTER_OTLP_ENDPOINT", "telemetry", reads.files},
	} {
		if len(supported.readers[supported.key]) == 0 || environmentInventory[supported.key].class != supported.class {
			t.Errorf("%s is class %q read by %v, want %q with a reader", supported.key, environmentInventory[supported.key].class, supported.readers[supported.key], supported.class)
		}
	}

	const (
		loader       = "internal/config/config.go"
		exceptionKey = "BREWMDM_EXAMPLE_EXISTING_EXCEPTION"
	)
	// Keep testing the exception rules against a synthetic pin now that no
	// shipped environment inputs are classified as exceptions.
	pinnedClasses := maps.Clone(environmentClassKeys)
	pinnedClasses["exception"] = []string{exceptionKey}
	pinnedExceptions := map[int][]string{1693: {exceptionKey}}
	type state struct {
		inventory map[string]environmentInput
		reads     environmentReads
		spelled   map[string][]string
	}
	newReader := func(key string, s *state) {
		s.reads.files[key] = []string{loader}
		s.reads.values[key] = []string{loader}
		s.spelled[key] = []string{loader}
	}
	change := func(key string, s *state, edit func(*environmentInput)) {
		input := s.inventory[key]
		edit(&input)
		s.inventory[key] = input
	}
	for _, tc := range []struct {
		name   string
		mutate func(*state)
		want   []string
	}{
		{"added worker cadence", func(s *state) { newReader("BREWMDM_AUDIT_EXAMPLE_PERIOD_SECONDS", s) }, []string{
			"BREWMDM_AUDIT_EXAMPLE_PERIOD_SECONDS is named by internal/config/config.go but has no classification",
			"BREWMDM_AUDIT_EXAMPLE_PERIOD_SECONDS is read by internal/config/config.go but has no classification: a new product setting belongs in Settings, not the environment",
		}},
		{"added name without a reader", func(s *state) { s.spelled["BREWMDM_EXAMPLE_BATCH_LIMIT"] = []string{loader} }, []string{
			"BREWMDM_EXAMPLE_BATCH_LIMIT is named by internal/config/config.go but has no classification",
		}},
		// The reader is real and the row is true: only the pinned set refuses it.
		{"added knob with a reader labelled startup", func(s *state) {
			newReader("BREWMDM_EXAMPLE_LIMIT", s)
			s.inventory["BREWMDM_EXAMPLE_LIMIT"] = environmentInput{"startup", loader, "x", 0}
		}, []string{"startup keys: BREWMDM_EXAMPLE_LIMIT is not in the pinned set"}},
		{"added knob labelled as an exception of an open issue", func(s *state) {
			newReader("BREWMDM_EXAMPLE_LIMIT", s)
			s.inventory["BREWMDM_EXAMPLE_LIMIT"] = environmentInput{"exception", loader, "x", 1693}
		}, []string{
			"exception keys of #1693: BREWMDM_EXAMPLE_LIMIT is not in the pinned set",
			"exception keys: BREWMDM_EXAMPLE_LIMIT is not in the pinned set",
		}},
		{"two keys swapping class", func(s *state) {
			change("BREWMDM_HTTP_ADDR", s, func(input *environmentInput) { input.class = "custody" })
			change("BREWMDM_POLICY_WRAPPING_KEY", s, func(input *environmentInput) { input.class = "startup" })
		}, []string{
			"custody keys: BREWMDM_HTTP_ADDR is not in the pinned set",
			"custody keys: BREWMDM_POLICY_WRAPPING_KEY is pinned but not in the inventory",
			"startup keys: BREWMDM_HTTP_ADDR is pinned but not in the inventory",
			"startup keys: BREWMDM_POLICY_WRAPPING_KEY is not in the pinned set",
		}},
		{"exception moved to another issue", func(s *state) {
			change(exceptionKey, s, func(input *environmentInput) { input.issue = 1692 })
		}, []string{
			"exception keys of #1693: " + exceptionKey + " is pinned but not in the inventory",
			"issue #1692 is not a pinned migration issue (" + exceptionKey + ")",
		}},
		{"historical authentication missing from serving refusal", func(s *state) {
			s.reads.at["BREWMDM_MAGIC_LINK_DELIVERY_KEY"] = readSites{"1": loader + " loadProcess"}
		}, []string{"BREWMDM_MAGIC_LINK_DELIVERY_KEY: historical-auth class and the serving refusal disagree"}},
		{"issue on a deployment key", func(s *state) {
			change("BREWMDM_HTTP_ADDR", s, func(input *environmentInput) { input.issue = 1689 })
		}, []string{"BREWMDM_HTTP_ADDR: only exception rows carry an issue, and every exception row needs one"}},
		{"retired key presented as live", func(s *state) {
			change("BREWMDM_QUOTA_CADENCE_SECONDS", s, func(input *environmentInput) { input.class = "startup" })
		}, []string{
			"BREWMDM_QUOTA_CADENCE_SECONDS: retired class and the retirement list disagree",
			"retired keys: BREWMDM_QUOTA_CADENCE_SECONDS is pinned but not in the inventory",
			"startup keys: BREWMDM_QUOTA_CADENCE_SECONDS is not in the pinned set",
		}},
		{"live key called retired in words", func(s *state) {
			change(exceptionKey, s, func(input *environmentInput) {
				*input = environmentInput{"retired", loader, "retired and ignored", 0}
			})
		}, []string{
			exceptionKey + ": retired class and the retirement list disagree",
			"exception keys of #1693: " + exceptionKey + " is pinned but not in the inventory",
			"exception keys: " + exceptionKey + " is pinned but not in the inventory",
			"retired keys: " + exceptionKey + " is not in the pinned set",
		}},
		{"retired key whose value is used", func(s *state) {
			s.reads.values["BREWMDM_QUOTA_CADENCE_SECONDS"] = []string{loader}
		}, []string{"BREWMDM_QUOTA_CADENCE_SECONDS is retired but internal/config/config.go uses its value"}},
		{"retired key whose presence is read elsewhere", func(s *state) {
			s.reads.at["BREWMDM_QUOTA_CADENCE_SECONDS"] = readSites{"1": loader + " retiredKeysSet", "2": "internal/obs/telemetry.go example"}
		}, []string{"BREWMDM_QUOTA_CADENCE_SECONDS is retired but is read by internal/config/config.go retiredKeysSet, internal/obs/telemetry.go example, want only internal/config/config.go retiredKeysSet"}},
		{"retired key read twice by the reporting function", func(s *state) {
			s.reads.at["BREWMDM_QUOTA_CADENCE_SECONDS"] = readSites{"1": loader + " retiredKeysSet", "2": loader + " retiredKeysSet"}
		}, []string{"BREWMDM_QUOTA_CADENCE_SECONDS is retired but is read by internal/config/config.go retiredKeysSet, internal/config/config.go retiredKeysSet, want only internal/config/config.go retiredKeysSet"}},
		{"retired key named by a handler", func(s *state) {
			s.spelled["BREWMDM_QUOTA_CADENCE_SECONDS"] = append(slices.Clone(s.spelled["BREWMDM_QUOTA_CADENCE_SECONDS"]), "internal/httpapi/example.go")
		}, []string{"BREWMDM_QUOTA_CADENCE_SECONDS is retired but internal/httpapi/example.go names it"}},
		{"file field read from the environment", func(s *state) {
			change("BREWMDM_HTTP_ADDR", s, func(input *environmentInput) { input.class = "file-field" })
		}, []string{
			"BREWMDM_HTTP_ADDR is a file field but internal/config/config.go reads it from the environment",
			"file-field keys: BREWMDM_HTTP_ADDR is not in the pinned set",
			"startup keys: BREWMDM_HTTP_ADDR is pinned but not in the inventory",
		}},
		{"reader removed", func(s *state) { delete(s.reads.files, "BREWMDM_HTTP_ADDR") }, []string{
			"BREWMDM_HTTP_ADDR is classified but nothing reads it: remove the row",
		}},
		{"consumer that does not read the key", func(s *state) {
			change("BREWMDM_HTTP_ADDR", s, func(input *environmentInput) { input.consumer = "cmd/brewmdm-mdm-deny/main.go" })
		}, []string{"BREWMDM_HTTP_ADDR names consumer cmd/brewmdm-mdm-deny/main.go, which does not read the key"}},
		{"unknown class", func(s *state) {
			change("BREWMDM_HTTP_ADDR", s, func(input *environmentInput) { input.class = "runtime" })
		}, []string{
			"startup keys: BREWMDM_HTTP_ADDR is pinned but not in the inventory",
			"unknown class \"runtime\" of BREWMDM_HTTP_ADDR",
		}},
		{"unreadable read", func(s *state) { s.reads.problem("example") }, []string{"example"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &state{
				inventory: maps.Clone(environmentInventory),
				reads:     environmentReads{files: maps.Clone(reads.files), values: maps.Clone(reads.values), at: maps.Clone(reads.at)},
				spelled:   maps.Clone(spelled),
			}
			newReader(exceptionKey, s)
			s.inventory[exceptionKey] = environmentInput{"exception", loader, "synthetic migration exception", 1693}
			tc.mutate(s)
			if problems := environmentInputProblems(repo, s.inventory, pinnedClasses, pinnedExceptions, s.reads, s.spelled); !slices.Equal(problems, tc.want) {
				t.Fatalf("problems:\n%s\nwant:\n%s", strings.Join(problems, "\n"), strings.Join(tc.want, "\n"))
			}
		})
	}
}

// environmentGuideSection returns one section of the operator guide's
// Configuration reference.
func environmentGuideSection(t *testing.T, heading string) string {
	t.Helper()
	guide, err := fs.ReadFile(openDocumentationRepository(t), "docs/operator-guide.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, found := strings.Cut(string(guide), "\n### "+heading+"\n")
	if !found {
		t.Fatalf("the Configuration reference has no %q section", heading)
	}
	section, _, _ = strings.Cut(section, "\n### ")
	return section
}

// The operator guide states each classification and the issue that retires
// every exception, so an operator can tell a deployment input from a value
// that is moving into Settings (#1688).
func TestOperatorGuideStatesTheEnvironmentClassification(t *testing.T) {
	t.Parallel()
	section := environmentGuideSection(t, "Environment classification")
	for class := range environmentClassKeys {
		if !strings.Contains(section, "| `"+class+"` |") {
			t.Errorf("the classification section does not define class %s", class)
		}
	}
	for issue, keys := range environmentExceptionKeys {
		row := ""
		for _, line := range strings.Split(section, "\n") {
			if strings.HasPrefix(line, fmt.Sprintf("| #%d (", issue)) {
				row = line
			}
		}
		listed := regexp.MustCompile("`([A-Z0-9_]+)`").FindAllStringSubmatch(row, -1)
		var got []string
		for _, match := range listed {
			got = append(got, match[1])
		}
		if problems := keySetProblems(fmt.Sprintf("guide row of #%d", issue), got, keys); len(problems) > 0 {
			t.Error(strings.Join(problems, "\n"))
		}
	}
}

// The guide names every input the libraries are known to read, and no other,
// so it does not claim the classification covers them.
func TestOperatorGuideNamesTheLibraryInputs(t *testing.T) {
	t.Parallel()
	var named []string
	for _, match := range regexp.MustCompile("`([A-Z][A-Z0-9_]+)\\*?`").FindAllStringSubmatch(environmentGuideSection(t, "Inputs read by libraries"), -1) {
		named = append(named, match[1])
	}
	if problems := keySetProblems("library inputs in the guide", named, environmentLibraryKeys); len(problems) > 0 {
		t.Fatal(strings.Join(problems, "\n"))
	}
}
