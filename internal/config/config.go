// Package config owns strict process configuration and keeps secret-bearing
// values out of formatting and diagnostic surfaces.
package config

import (
	"cmp"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/clientaddr"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/devauth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/capture"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiledelivery/deliveryorigin"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// Environment is the closed deployment classification used for startup security checks.
type Environment string

const (
	EnvironmentDevelopment Environment = "development"
	EnvironmentTest        Environment = "test"
	EnvironmentProduction  Environment = "production"
)

// Config is deliberately not a fmt.Stringer. Database authorities are secret
// material and must only be passed to pgx configuration.
type Config struct {
	HTTPAddr                  string
	PublicOrigin              string
	WebAuthnRPID              string
	DatabaseURL               string
	MigrationDatabaseURL      string
	MigrationLockTimeout      time.Duration
	MigrationStatementTimeout time.Duration
	MigrationApplyTimeout     time.Duration
	// ReceiptMaintenanceDatabaseURL authenticates only the receipt-pruning job.
	// It is required independently; the request-serving credential is no fallback.
	ReceiptMaintenanceDatabaseURL string
	// EndpointUpdatePackageRoot is the local filesystem root for staged
	// endpoint-update packages. It is not a credential, URL, or executable.
	EndpointUpdatePackageRoot string
	ReleaseVersion            string
	Environment               Environment
	// TelemetryEnvironment overrides the exported label only. Empty uses Environment.
	TelemetryEnvironment obs.Environment
	Faro                 Faro
	LogLevel             slog.Level
	// TraceSampleRatio is the fraction of request traces kept, from 0 to 1; default 1.
	TraceSampleRatio float64
	// TrustedProxies names the proxies that may say who the client is.
	TrustedProxies clientaddr.Proxies
	// DevAuth fields are inert unless explicit development authentication is
	// enabled. DevAuthOwnerUserID is a reserved, exact UUID for a pristine
	// database; it is never discovered from existing users.
	DevAuthEnabled                                  bool
	DevAuthCredentialPath                           string
	DevAuthOwnerUserID                              string
	NonProductionOIDCSeed                           *OIDCSeedConfig
	policyWrappingKey                               func() []byte
	DEKWrappingKeyVersion                           uint32
	dekWrappingKey                                  func() []byte
	dekPreviousWrappingKeyVersion                   uint32
	dekPreviousWrappingKey                          func() []byte
	SBOMAttestationSourceID                         string
	SBOMAttestationWrappingKeyReference             string
	sbomAttestationWrappingKey                      func() []byte
	JavaExecutablePath                              string
	JenaSHACLPath                                   string
	SPDXToolsJARPath                                string
	OIDCClientSecretReference                       string
	OIDCClientSecretVersionLocator                  string
	OIDCAttemptKeyReference                         string
	oidcCustodyConfigured                           bool
	PreauthorizedEnrollmentLookupKeyVersion         uint16
	PreauthorizedEnrollmentPreviousLookupKeyVersion uint16
	Advisory                                        AdvisoryConfig
	MDM                                             *MDMConfig
	// MDMAssetKeyReference names custody for the daemon and forward conversion.
	// It is independent of MDM host infrastructure and does not enable it.
	MDMAssetKeyReference string
	// RetiredKeysSet names, sorted, every retired key (retiredKeys) the
	// environment still sets. Their values are never read; startup warns once.
	RetiredKeysSet []string
	// AppleBusinessCustodyDir is the deployment directory for private versioned key files.
	AppleBusinessCustodyDir                  string
	oidcClientSecretMaterial                 func() []byte
	oidcAttemptKey                           func() []byte
	preauthorizedEnrollmentLookupKey         func() []byte
	preauthorizedEnrollmentPreviousLookupKey func() []byte
}

// OIDCSeedConfig is an explicit, non-production-only first-owner binding.
// It contains no secret material; secret custody remains the ordinary OIDC
// configuration in Config.
type OIDCSeedConfig struct {
	Issuer, ClientID, RedirectURI, OwnerSubject string
}

// DefaultEndpointStoppedReportingThreshold is the shipped default of the
// notifications.endpointStoppedReportingSeconds runtime setting.
const DefaultEndpointStoppedReportingThreshold = 7 * 24 * time.Hour

// retiredKeys are environment keys earlier releases read. Each feature they
// switched now ships on, its value moved to a runtime setting an Owner edits
// in Settings > Features (internal/runtimesettings), or its value is fixed at
// the protocol default. A deployment that still
// sets one starts normally: the value is never read and startup logs one
// warning naming the keys (#1566).
var retiredKeys = []string{
	"BREWMDM_ADVISORY_PROVIDER_ENABLED",
	"BREWMDM_CF_ACCOUNT_ID",
	"BREWMDM_CF_EMAIL_API_TOKEN",
	"BREWMDM_CYCLONEDX_CLI_PATH",
	"BREWMDM_EMAIL_ENABLED",
	"BREWMDM_EMAIL_FROM_ADDRESS",
	"BREWMDM_EMAIL_FROM_NAME",
	"BREWMDM_EMAIL_TRANSPORT",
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
	"BREWMDM_NOTIFICATION_EMAIL_RECIPIENT_PATH",
	"BREWMDM_NOTIFICATION_SLACK_DESTINATION_PATH",
	"BREWMDM_PREAUTHORIZED_ENROLLMENT_RESPONSE_PREVIOUS_WRAPPING_KEY",
	"BREWMDM_PREAUTHORIZED_ENROLLMENT_RESPONSE_PREVIOUS_WRAPPING_KEY_VERSION",
	"BREWMDM_PREAUTHORIZED_ENROLLMENT_RESPONSE_WRAPPING_KEY",
	"BREWMDM_PREAUTHORIZED_ENROLLMENT_RESPONSE_WRAPPING_KEY_VERSION",
	"BREWMDM_QUOTA_BATCH_SIZE",
	"BREWMDM_QUOTA_CADENCE_SECONDS",
	"BREWMDM_SMTP_HOST",
	"BREWMDM_SMTP_PASSWORD",
	"BREWMDM_SMTP_PORT",
	"BREWMDM_SMTP_USERNAME",
	"BREWMDM_TRANSIENT_BATCH_SIZE",
	"BREWMDM_TRANSIENT_CADENCE_SECONDS",
}

func retiredKeysSet(lookup LookupEnv) []string {
	var set []string
	for _, key := range retiredKeys {
		if _, present := lookup(key); present {
			set = append(set, key)
		}
	}
	return set
}

// Advisory provider base URLs default to the reviewed production services.
// They are optional deployment overrides for bounded non-production health
// tests; an omitted variable must retain these values.
const (
	DefaultAdvisoryOSVBaseURL  = "https://api.osv.dev"
	DefaultAdvisoryNVDBaseURL  = "https://services.nvd.nist.gov"
	DefaultAdvisoryEPSSBaseURL = "https://api.first.org/data/v1/epss"
	DefaultAdvisoryKEVBaseURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)

// AdvisoryConfig holds the advisory provider endpoints. Whether the
// providers are contacted at all is the advisory.providersEnabled runtime
// setting, read before every query. Base URLs retain their reviewed
// production defaults unless a test environment overrides them for a bounded
// health test.
type AdvisoryConfig struct {
	OSVBaseURL  string
	NVDBaseURL  string
	EPSSBaseURL string
	KEVBaseURL  string
}

// MDMConfig describes host-provisioned Apple device infrastructure. The push
// identity and its current credential are selected from instance custody.
type MDMConfig struct {
	// LegacyADEProfileUUIDSet records that the retired
	// BREWMDM_MDM_ADE_PROFILE_UUID key is present. Its value is ignored: ADE
	// enrolment admits every locally defined profile, so the runtime only
	// warns once at startup.
	LegacyADEProfileUUIDSet bool
	Capture                 capture.Settings
	SigningBearerReference  string
	// FileVaultEscrowEnabled is derived: configured MDM ships with escrow in
	// every environment. Redaction and raw profile refusal do not depend on it.
	FileVaultEscrowEnabled bool
	AssetOrigin            string
	// DeviceOrigin is the optional public origin for device-facing MDM URLs
	// (BREWMDM_MDM_DEVICE_ORIGIN). Empty leaves every device URL on
	// PublicOrigin. When set, its hostname is distinct from the public and
	// asset origins and the server answers only the device allowlist on it.
	DeviceOrigin string
	// SCEPCASecretReference identifies the instance's SCEP issuing-CA material
	// in its secret store. The certificate and key are never process
	// configuration and never appear in an environment value: this names where
	// composition fetches them from. A self-hosted instance points it at its own
	// store, which is why the seam is a reference.
	SCEPCASecretReference string
	SCEPCASecretVersion   string
}

// DefaultMDMSignatureSkew is the default certificate-validity tolerance for
// detached Mdm-Signature verification.
const DefaultMDMSignatureSkew = 300 * time.Second

// ProductMacOSMinimumOSVersion is the macOS product floor and the default ADE
// enrolment minimum. A configured minimum below it is refused.
const ProductMacOSMinimumOSVersion = "27.0"

// Lost Mode location retention bounds. They match the mdm_device_locations
// CHECK and the MDM command queue's own retention constants.
const (
	MinimumMDMLocationRetention = time.Hour
	MaximumMDMLocationRetention = 7 * 24 * time.Hour
	DefaultMDMLocationRetention = MaximumMDMLocationRetention
)

// MDMDeviceOrigin is the origin every device-facing MDM URL derives from: the
// configured device origin, else PublicOrigin. Identity seeds, browser origin
// checks, email and WebAuthn stay on PublicOrigin and never call this.
func (config Config) MDMDeviceOrigin() string {
	if config.MDM != nil && config.MDM.DeviceOrigin != "" {
		return config.MDM.DeviceOrigin
	}
	return config.PublicOrigin
}

// PolicyWrappingKey returns an owned copy of deployment key material. The
// closure keeps the bytes out of Config's printable field representation.
func (config Config) PolicyWrappingKey() []byte {
	if config.policyWrappingKey == nil {
		return nil
	}
	return config.policyWrappingKey()
}

// DEKWrappingKey returns an owned copy of the versioned deployment key used
// only to wrap the instance data-encryption key.
func (config Config) DEKWrappingKey() []byte {
	if config.dekWrappingKey == nil {
		return nil
	}
	return config.dekWrappingKey()
}

// PreviousDEKWrappingKey returns the single exact historical key permitted
// during a monotonic startup rewrap. No value means rotation is not staged.
func (config Config) PreviousDEKWrappingKey() (uint32, []byte, bool) {
	if config.dekPreviousWrappingKeyVersion == 0 || config.dekPreviousWrappingKey == nil {
		return 0, nil, false
	}
	return config.dekPreviousWrappingKeyVersion, config.dekPreviousWrappingKey(), true
}

// SBOMAttestationWrappingKey returns an owned copy of key material provisioned
// exclusively for the independent SBOM attestation custody domain.
func (config Config) SBOMAttestationWrappingKey() []byte {
	return ownedSecret(config.sbomAttestationWrappingKey)
}

func ownedSecret(accessor func() []byte) []byte {
	if accessor == nil {
		return nil
	}
	return accessor()
}

func (config Config) OIDCClientSecretMaterial() []byte {
	return ownedSecret(config.oidcClientSecretMaterial)
}

// OIDCCustodyConfigured reports whether the complete five-value custody set
// was present at load time. The loader is the only writer of this state.
func (config Config) OIDCCustodyConfigured() bool { return config.oidcCustodyConfigured }

func (config Config) OIDCAttemptKey() []byte { return ownedSecret(config.oidcAttemptKey) }

// PreauthorizedEnrollmentLookupKey returns an owned copy of the optional
// lookup HMAC key. A nil result means the paired feature is disabled.
func (config Config) PreauthorizedEnrollmentLookupKey() []byte {
	return ownedSecret(config.preauthorizedEnrollmentLookupKey)
}

func (config Config) PreauthorizedEnrollmentPreviousLookupKey() []byte {
	return ownedSecret(config.preauthorizedEnrollmentPreviousLookupKey)
}

// PreauthorizedEnrollmentConfigured reports whether the lookup-key pair was
// loaded and the Owner preauthorization surface may be composed.
func (config Config) PreauthorizedEnrollmentConfigured() bool {
	return config.PreauthorizedEnrollmentLookupKeyVersion > 0 && config.preauthorizedEnrollmentLookupKey != nil
}

// LookupEnv matches os.LookupEnv and makes validation deterministic in tests.
type LookupEnv func(string) (string, bool)

// Load validates the complete process configuration without returning secret
// values in any error.
func Load(lookup LookupEnv) (Config, error) {
	return loadForBuild(lookup, capture.LabBuild())
}

// loadForBuild is Load for a named build: labBuild is true only for the stage
// evidence build (capture.LabBuild).
func loadForBuild(lookup LookupEnv, labBuild bool) (Config, error) {
	return loadProcess(lookup, labBuild, true)
}

// LoadOperational loads the shared process inputs without the historical
// native sign-in configuration. Serving additionally requires OIDC trust and
// mail quota custody; operator commands can run without serving sign-in.
func LoadOperational(lookup LookupEnv) (Config, error) {
	return loadProcess(lookup, capture.LabBuild(), false)
}

func loadProcess(lookup LookupEnv, labBuild, historicalAuthentication bool) (Config, error) {
	if lookup == nil {
		return Config{}, invalid("lookup", obs.CauseConfigRequired, errors.New("configuration lookup is required"))
	}
	var devAuthEnabled bool
	var devAuthCredentialPath, devAuthOwnerUserID string
	var err error
	if historicalAuthentication {
		devAuthEnabled, devAuthCredentialPath, devAuthOwnerUserID, err = loadDevAuthConfiguration(lookup)
		if err != nil {
			return Config{}, err
		}
	}
	logLevel, err := loadLogLevel(lookup)
	if err != nil {
		return Config{}, err
	}
	trustedProxies, err := loadTrustedProxies(lookup)
	if err != nil {
		return Config{}, err
	}
	traceSampleRatio, err := loadTraceSampleRatio(lookup)
	if err != nil {
		return Config{}, err
	}
	migrationLockTimeout, err := migrationTimeout(lookup, "BREWMDM_MIGRATION_LOCK_TIMEOUT_SECONDS", 5*time.Second)
	if err != nil {
		return Config{}, err
	}
	migrationStatementTimeout, err := migrationTimeout(lookup, "BREWMDM_MIGRATION_STATEMENT_TIMEOUT_SECONDS", 60*time.Second)
	if err != nil {
		return Config{}, err
	}
	migrationApplyTimeout, err := migrationTimeout(lookup, "BREWMDM_MIGRATION_APPLY_TIMEOUT_SECONDS", 120*time.Second)
	if err != nil {
		return Config{}, err
	}
	preauthorizedLookupKeyVersion, preauthorizedLookupKey, preauthorizedPreviousLookupKeyVersion, preauthorizedPreviousLookupKey, err := loadPreauthorizedEnrollmentLookupKeyConfiguration(lookup)
	if err != nil {
		return Config{}, err
	}

	databaseURL, err := required(lookup, "BREWMDM_DATABASE_URL")
	if err != nil {
		return Config{}, err
	}
	migrationDatabaseURL, err := required(lookup, "BREWMDM_MIGRATION_DATABASE_URL")
	if err != nil {
		return Config{}, err
	}
	receiptMaintenanceDatabaseURL, err := required(lookup, "BREWMDM_RECEIPT_MAINTENANCE_DATABASE_URL")
	if err != nil {
		return Config{}, invalid("BREWMDM_RECEIPT_MAINTENANCE_DATABASE_URL", obs.CauseConfigRequired, ErrReceiptMaintenanceConfiguration)
	}
	endpointUpdatePackageRoot, err := required(lookup, "BREWMDM_ENDPOINT_UPDATE_PACKAGE_ROOT")
	if err != nil {
		return Config{}, err
	}
	httpAddr, err := required(lookup, "BREWMDM_HTTP_ADDR")
	if err != nil {
		return Config{}, err
	}
	publicOrigin, err := required(lookup, "BREWMDM_PUBLIC_ORIGIN")
	if err != nil {
		return Config{}, err
	}
	releaseVersion, err := required(lookup, "BREWMDM_RELEASE_VERSION")
	if err != nil {
		return Config{}, err
	}
	environmentValue, err := required(lookup, "BREWMDM_DEPLOYMENT_ENVIRONMENT")
	if err != nil {
		return Config{}, err
	}
	policyWrappingKeyValue, err := required(lookup, "BREWMDM_POLICY_WRAPPING_KEY")
	if err != nil {
		return Config{}, err
	}
	policyWrappingKey, err := base64.RawURLEncoding.Strict().DecodeString(policyWrappingKeyValue)
	if err != nil || len(policyWrappingKey) != sha256.Size || base64.RawURLEncoding.EncodeToString(policyWrappingKey) != policyWrappingKeyValue {
		return Config{}, invalid("BREWMDM_POLICY_WRAPPING_KEY", obs.CauseConfigSecret, errors.New("BREWMDM_POLICY_WRAPPING_KEY must be canonical base64url deployment key material"))
	}
	if secretsOverlap([][]byte{policyWrappingKey}, [][]byte{preauthorizedLookupKey, preauthorizedPreviousLookupKey}) {
		clearSecrets(policyWrappingKey, preauthorizedLookupKey, preauthorizedPreviousLookupKey)
		return Config{}, invalid("BREWMDM_POLICY_WRAPPING_KEY", obs.CauseConfigDistinct, errors.New("preauthorized enrollment custody must be distinct from policy custody"))
	}
	dekWrappingKeyVersion, err := requiredUint32(lookup, "BREWMDM_DEK_WRAPPING_KEY_VERSION", math.MaxInt32)
	if err != nil {
		return Config{}, err
	}
	dekWrappingKey, err := requiredCanonicalSecret(lookup, "BREWMDM_DEK_WRAPPING_KEY", sha256.Size)
	if err != nil {
		return Config{}, err
	}
	dekPreviousWrappingKeyVersion, dekPreviousWrappingKey, err := optionalPreviousDEKWrappingKey(lookup, dekWrappingKeyVersion)
	if err != nil {
		return Config{}, err
	}
	sbomAttestationSourceID, err := required(lookup, "BREWMDM_SBOM_ATTESTATION_SOURCE_ID")
	if err != nil {
		return Config{}, err
	}
	if !canonicalid.Valid(sbomAttestationSourceID) {
		return Config{}, invalid("BREWMDM_SBOM_ATTESTATION_SOURCE_ID", obs.CauseConfigUUID, errors.New("BREWMDM_SBOM_ATTESTATION_SOURCE_ID must be a canonical UUID, not all zero"))
	}
	sbomAttestationWrappingKeyReference, err := required(lookup, "BREWMDM_SBOM_ATTESTATION_WRAPPING_KEY_REFERENCE")
	if err != nil {
		return Config{}, err
	}
	const sbomAttestationReferencePrefix = "brewmdm.sbom-attestation/1/"
	if !strings.HasPrefix(sbomAttestationWrappingKeyReference, sbomAttestationReferencePrefix) || len(sbomAttestationWrappingKeyReference) <= len(sbomAttestationReferencePrefix) || len(sbomAttestationWrappingKeyReference) > 255 || strings.ContainsAny(sbomAttestationWrappingKeyReference, "\r\n\t") {
		return Config{}, invalid("BREWMDM_SBOM_ATTESTATION_WRAPPING_KEY_REFERENCE", obs.CauseConfigNamespace, errors.New("BREWMDM_SBOM_ATTESTATION_WRAPPING_KEY_REFERENCE must identify the independent SBOM attestation namespace"))
	}
	sbomAttestationWrappingKey, err := requiredCanonicalSecret(lookup, "BREWMDM_SBOM_ATTESTATION_WRAPPING_KEY", sha256.Size)
	if err != nil {
		return Config{}, err
	}
	if string(sbomAttestationWrappingKey) == string(policyWrappingKey) || string(sbomAttestationWrappingKey) == string(dekWrappingKey) {
		return Config{}, invalid("BREWMDM_SBOM_ATTESTATION_WRAPPING_KEY", obs.CauseConfigDistinct, errors.New("BREWMDM_SBOM_ATTESTATION_WRAPPING_KEY must be independent from policy and data-encryption custody"))
	}
	validatorPaths := make(map[string]string, 4)
	for _, key := range []string{"BREWMDM_JAVA_EXECUTABLE_PATH", "BREWMDM_JENA_SHACL_PATH", "BREWMDM_SPDX_TOOLS_JAR_PATH"} {
		validatorPaths[key], err = requiredCanonicalNonRootAbsolutePath(lookup, key)
		if err != nil {
			return Config{}, err
		}
	}
	oidcCustody, err := loadOIDCCustodyConfiguration(lookup)
	if err != nil {
		return Config{}, err
	}
	environment := Environment(environmentValue)
	switch environment {
	case EnvironmentDevelopment, EnvironmentTest, EnvironmentProduction:
	default:
		return Config{}, invalid("BREWMDM_DEPLOYMENT_ENVIRONMENT", obs.CauseConfigChoice, errors.New("BREWMDM_DEPLOYMENT_ENVIRONMENT is invalid"))
	}
	if labBuild && environment == EnvironmentProduction {
		return Config{}, invalid("BREWMDM_DEPLOYMENT_ENVIRONMENT", obs.CauseConfigProduction, errors.New("BREWMDM_DEPLOYMENT_ENVIRONMENT must not be production in a lab capture build"))
	}
	const telemetryEnvironmentKey = "BREWMDM_TELEMETRY_ENVIRONMENT"
	var telemetryEnvironment obs.Environment
	if value, set := lookup(telemetryEnvironmentKey); set {
		telemetryEnvironment = obs.Environment(value)
		if !telemetryEnvironment.Valid() {
			return Config{}, invalid(telemetryEnvironmentKey, obs.CauseConfigChoice, errors.New(telemetryEnvironmentKey+" is invalid"))
		}
	}
	faro, err := LoadFaro(lookup, cmp.Or(telemetryEnvironment, obs.Environment(environment)))
	if err != nil {
		return Config{}, err
	}
	if faro.CollectorURL() != "" {
		faro.ReleaseVersion = releaseVersion
	}
	// A non-production posture alone does not make the console origin private.
	// Use the same local or tailnet origin boundary as development authentication.
	if labBuild && !devauth.PermittedOrigin(publicOrigin) {
		return Config{}, invalid("BREWMDM_PUBLIC_ORIGIN", obs.CauseConfigProduction, errors.New("BREWMDM_PUBLIC_ORIGIN must be local or tailnet in a lab capture build"))
	}
	advisoryConfig, err := loadAdvisoryConfiguration(lookup, environment)
	if err != nil {
		return Config{}, err
	}
	appleBusinessCustodyDir, err := loadAppleBusinessCustody(lookup)
	if err != nil {
		return Config{}, err
	}
	mdmConfig, err := loadMDMConfiguration(lookup, labBuild)
	if err != nil {
		return Config{}, err
	}
	const assetKeyReferenceEnv = "BREWMDM_MDM_ASSET_KEY_REFERENCE"
	assetKeyReference, assetKeySet := lookup(assetKeyReferenceEnv)
	if assetKeySet && assetKeyReference != brewcrypto.MDMAssetKeyPath {
		return Config{}, invalid(assetKeyReferenceEnv, obs.CauseConfigPath, errors.New(assetKeyReferenceEnv+" must name the mounted asset key file"))
	}
	if mdmConfig != nil {
		mdmConfig.FileVaultEscrowEnabled = true
	}

	if devAuthEnabled && environment == EnvironmentProduction {
		return Config{}, invalid("BREWMDM_DEV_AUTH_ENABLED", obs.CauseConfigProduction, errors.New("development authentication conflicts with production configuration"))
	}
	var seed *OIDCSeedConfig
	if historicalAuthentication {
		seed, err = loadNonProductionOIDCSeed(lookup)
		if err != nil {
			return Config{}, err
		}
	}
	if seed != nil && environment == EnvironmentProduction {
		return Config{}, invalid("BREWMDM_NONPRODUCTION_OIDC_SEED_ENABLED", obs.CauseConfigProduction, errors.New("non-production OIDC seed conflicts with production configuration"))
	}
	oidcClientSecretMaterial := optionalSecretAccessor(oidcCustody.oidcSecretMaterial)
	oidcAttemptKey := optionalSecretAccessor(oidcCustody.oidcAttemptKey)
	oidcConfigured := oidcCustodyConfigured(oidcCustody.oidcSecretReference, oidcCustody.oidcSecretVersion, oidcCustody.oidcAttemptReference, oidcClientSecretMaterial, oidcAttemptKey)
	if seed != nil && !oidcConfigured {
		return Config{}, invalid("BREWMDM_NONPRODUCTION_OIDC_SEED_ENABLED", obs.CauseConfigConfigured, errors.New("non-production OIDC seed requires ordinary OIDC custody configuration"))
	}

	if rule := databaseAuthorityRule(databaseURL, environment); rule != "" {
		return Config{}, invalid("BREWMDM_DATABASE_URL", rule, errors.New("BREWMDM_DATABASE_URL is invalid or cannot verify the PostgreSQL server identity"))
	}
	if rule := databaseAuthorityRule(migrationDatabaseURL, environment); rule != "" {
		return Config{}, invalid("BREWMDM_MIGRATION_DATABASE_URL", rule, errors.New("BREWMDM_MIGRATION_DATABASE_URL is invalid or cannot verify the PostgreSQL server identity"))
	}
	if !ValidReceiptMaintenanceAuthority(receiptMaintenanceDatabaseURL, environment) {
		rule := databaseAuthorityRule(receiptMaintenanceDatabaseURL, environment)
		if rule == "" {
			rule = obs.CauseConfigReceiptAuthority
		}
		return Config{}, invalid("BREWMDM_RECEIPT_MAINTENANCE_DATABASE_URL", rule, ErrReceiptMaintenanceConfiguration)
	}
	if !filepath.IsAbs(endpointUpdatePackageRoot) || filepath.Clean(endpointUpdatePackageRoot) != endpointUpdatePackageRoot || endpointUpdatePackageRoot == string(filepath.Separator) || strings.ContainsRune(endpointUpdatePackageRoot, '\x00') {
		return Config{}, invalid("BREWMDM_ENDPOINT_UPDATE_PACKAGE_ROOT", obs.CauseConfigPath, errors.New("BREWMDM_ENDPOINT_UPDATE_PACKAGE_ROOT must be a canonical non-root absolute path"))
	}
	if _, _, err := net.SplitHostPort(httpAddr); err != nil {
		return Config{}, invalid("BREWMDM_HTTP_ADDR", obs.CauseConfigExact, errors.New("BREWMDM_HTTP_ADDR must be an explicit host and port"))
	}
	canonicalOrigin, relyingPartyID, err := validatePublicOrigin(publicOrigin)
	if err != nil {
		return Config{}, invalid("BREWMDM_PUBLIC_ORIGIN", obs.CauseConfigOrigin, errors.New("BREWMDM_PUBLIC_ORIGIN must be an exact canonical HTTPS origin"))
	}
	if devAuthEnabled && !devauth.PermittedOrigin(canonicalOrigin) {
		return Config{}, invalid("BREWMDM_DEV_AUTH_ENABLED", obs.CauseConfigOrigin, errors.New("development authentication conflicts with public origin"))
	}
	if mdmConfig != nil {
		_, assetHost, assetErr := validatePublicOrigin(mdmConfig.AssetOrigin)
		if mdmConfig.AssetOrigin != "" && (assetErr != nil || assetHost == relyingPartyID) {
			return Config{}, invalid("BREWMDM_MDM_ASSET_ORIGIN", obs.CauseConfigHostnames, errors.New("BREWMDM_MDM_ASSET_ORIGIN must be a canonical HTTPS origin with a hostname distinct from BREWMDM_PUBLIC_ORIGIN"))
		}
		if mdmConfig.DeviceOrigin != "" {
			_, deviceHost, deviceErr := validatePublicOrigin(mdmConfig.DeviceOrigin)
			// The device host gate treats any Host containing the device
			// hostname as the device host (D-L200-42), so neither hostname
			// may contain the other.
			if deviceErr != nil || net.ParseIP(deviceHost) != nil || !ldhHostname(deviceHost) || strings.ContainsAny(mdmConfig.DeviceOrigin, "[]%") || hostnamesOverlap(deviceHost, relyingPartyID) || (assetHost != "" && hostnamesOverlap(deviceHost, assetHost)) {
				return Config{}, invalid("BREWMDM_MDM_DEVICE_ORIGIN", obs.CauseConfigHostnames, errors.New("BREWMDM_MDM_DEVICE_ORIGIN must be a canonical HTTPS DNS origin whose hostname neither contains nor is contained in the BREWMDM_PUBLIC_ORIGIN or BREWMDM_MDM_ASSET_ORIGIN hostname"))
			}
		}
	}
	if strings.ContainsAny(releaseVersion, "\r\n\t") || strings.TrimSpace(releaseVersion) != releaseVersion {
		return Config{}, invalid("BREWMDM_RELEASE_VERSION", obs.CauseConfigExact, errors.New("BREWMDM_RELEASE_VERSION is invalid"))
	}

	ownedPolicyWrappingKey := append([]byte(nil), policyWrappingKey...)
	return Config{
		HTTPAddr:                                httpAddr,
		PublicOrigin:                            canonicalOrigin,
		WebAuthnRPID:                            relyingPartyID,
		DatabaseURL:                             databaseURL,
		MigrationDatabaseURL:                    migrationDatabaseURL,
		ReceiptMaintenanceDatabaseURL:           receiptMaintenanceDatabaseURL,
		EndpointUpdatePackageRoot:               endpointUpdatePackageRoot,
		ReleaseVersion:                          releaseVersion,
		Environment:                             environment,
		TelemetryEnvironment:                    telemetryEnvironment,
		Faro:                                    faro,
		LogLevel:                                logLevel,
		TraceSampleRatio:                        traceSampleRatio,
		TrustedProxies:                          trustedProxies,
		DevAuthEnabled:                          devAuthEnabled,
		DevAuthCredentialPath:                   devAuthCredentialPath,
		DevAuthOwnerUserID:                      devAuthOwnerUserID,
		NonProductionOIDCSeed:                   seed,
		DEKWrappingKeyVersion:                   dekWrappingKeyVersion,
		SBOMAttestationSourceID:                 sbomAttestationSourceID,
		SBOMAttestationWrappingKeyReference:     sbomAttestationWrappingKeyReference,
		JavaExecutablePath:                      validatorPaths["BREWMDM_JAVA_EXECUTABLE_PATH"],
		JenaSHACLPath:                           validatorPaths["BREWMDM_JENA_SHACL_PATH"],
		SPDXToolsJARPath:                        validatorPaths["BREWMDM_SPDX_TOOLS_JAR_PATH"],
		OIDCClientSecretReference:               oidcCustody.oidcSecretReference,
		OIDCClientSecretVersionLocator:          oidcCustody.oidcSecretVersion,
		OIDCAttemptKeyReference:                 oidcCustody.oidcAttemptReference,
		oidcCustodyConfigured:                   oidcConfigured,
		PreauthorizedEnrollmentLookupKeyVersion: preauthorizedLookupKeyVersion,
		PreauthorizedEnrollmentPreviousLookupKeyVersion: preauthorizedPreviousLookupKeyVersion,
		MigrationLockTimeout:                            migrationLockTimeout,
		MigrationStatementTimeout:                       migrationStatementTimeout,
		MigrationApplyTimeout:                           migrationApplyTimeout,
		Advisory:                                        advisoryConfig,
		RetiredKeysSet:                                  retiredKeysSet(lookup),
		MDM:                                             mdmConfig,
		MDMAssetKeyReference:                            assetKeyReference,
		AppleBusinessCustodyDir:                         appleBusinessCustodyDir,
		policyWrappingKey: func() []byte {
			return append([]byte(nil), ownedPolicyWrappingKey...)
		},
		dekWrappingKey:                           secretAccessor(dekWrappingKey),
		dekPreviousWrappingKeyVersion:            dekPreviousWrappingKeyVersion,
		dekPreviousWrappingKey:                   optionalSecretAccessor(dekPreviousWrappingKey),
		sbomAttestationWrappingKey:               secretAccessor(sbomAttestationWrappingKey),
		oidcClientSecretMaterial:                 oidcClientSecretMaterial,
		oidcAttemptKey:                           oidcAttemptKey,
		preauthorizedEnrollmentLookupKey:         optionalSecretAccessor(preauthorizedLookupKey),
		preauthorizedEnrollmentPreviousLookupKey: optionalSecretAccessor(preauthorizedPreviousLookupKey),
	}, nil
}

func loadPreauthorizedEnrollmentLookupKeyConfiguration(lookup LookupEnv) (uint16, []byte, uint16, []byte, error) {
	const versionKey = "BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY_VERSION"
	const keyKey = "BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY"
	const previousVersionKey = "BREWMDM_PREAUTHORIZED_ENROLLMENT_PREVIOUS_LOOKUP_KEY_VERSION"
	const previousKeyKey = "BREWMDM_PREAUTHORIZED_ENROLLMENT_PREVIOUS_LOOKUP_KEY"
	versionValue, versionSet := lookup(versionKey)
	keyValue, keySet := lookup(keyKey)
	previousVersionValue, previousVersionSet := lookup(previousVersionKey)
	previousKeyValue, previousKeySet := lookup(previousKeyKey)
	if !versionSet && !keySet && !previousVersionSet && !previousKeySet {
		return 0, nil, 0, nil, nil
	}
	if !versionSet || !keySet || previousVersionSet != previousKeySet {
		var missingKey string
		switch {
		case !versionSet:
			missingKey = versionKey
		case !keySet:
			missingKey = keyKey
		case !previousVersionSet:
			missingKey = previousVersionKey
		default:
			missingKey = previousKeyKey
		}
		return 0, nil, 0, nil, invalid(missingKey, obs.CauseConfigTogether, errors.New("preauthorized enrollment lookup key configuration must use complete custody pairs"))
	}
	version, err := strconv.ParseUint(versionValue, 10, 16)
	if err != nil || version == 0 || version > 1<<15-1 || strconv.FormatUint(version, 10) != versionValue {
		return 0, nil, 0, nil, invalid(versionKey, obs.CauseConfigInteger, errors.New("BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY_VERSION is invalid"))
	}
	key, err := canonicalSecretMaterial(keyValue, keyKey, sha256.Size)
	if err != nil {
		return 0, nil, 0, nil, err
	}
	if !previousVersionSet {
		return uint16(version), key, 0, nil, nil
	}
	previousVersion, err := strconv.ParseUint(previousVersionValue, 10, 16)
	if err != nil || previousVersion == 0 || previousVersion >= version || previousVersion > 1<<15-1 || strconv.FormatUint(previousVersion, 10) != previousVersionValue {
		clear(key)
		return 0, nil, 0, nil, invalid(previousVersionKey, obs.CauseConfigKeyOrder, errors.New("BREWMDM_PREAUTHORIZED_ENROLLMENT_PREVIOUS_LOOKUP_KEY_VERSION is invalid"))
	}
	previousKey, err := canonicalSecretMaterial(previousKeyValue, previousKeyKey, sha256.Size)
	if err != nil {
		clear(key)
		return 0, nil, 0, nil, err
	}
	if secretsOverlap([][]byte{key}, [][]byte{previousKey}) {
		clearSecrets(key, previousKey)
		return 0, nil, 0, nil, invalid(previousKeyKey, obs.CauseConfigDistinct, errors.New("current and previous preauthorized enrollment lookup keys must be distinct"))
	}
	return uint16(version), key, uint16(previousVersion), previousKey, nil
}

func loadMDMConfiguration(lookup LookupEnv, labBuild bool) (*MDMConfig, error) {
	const (
		adeProfileKey   = "BREWMDM_MDM_ADE_PROFILE_UUID"
		scepKey         = "BREWMDM_MDM_SCEP_CA_SECRET_REFERENCE" // #nosec G101 -- environment key name, not credential material.
		scepVersionKey  = "BREWMDM_MDM_SCEP_CA_SECRET_VERSION"   // #nosec G101 -- environment key name, not credential material.
		assetOriginKey  = "BREWMDM_MDM_ASSET_ORIGIN"
		deviceOriginKey = "BREWMDM_MDM_DEVICE_ORIGIN"
	)
	// The stage evidence capture keys are operative only in the lab capture
	// build (#1694). The ordinary build refuses them by name instead of
	// ignoring them, so a renderer that still sets one cannot believe a
	// capture is armed. This comes before the enablement rule, because turning
	// MDM on would not help. The value never appears in the diagnostic.
	if !labBuild {
		for _, key := range []string{"BREWMDM_MDM_CAPTURE_UNTIL", "BREWMDM_MDM_CAPTURE_DIR", "BREWMDM_MDM_CAPTURE_ENROLMENT_ID"} {
			if _, present := lookup(key); present {
				return nil, invalid(key, obs.CauseConfigEnablement, errors.New(key+" is operative only in a lab capture build"))
			}
		}
	}
	// Retired: the value is never validated or used.
	_, adeSet := lookup(adeProfileKey)
	scepReference, scepSet := lookup(scepKey)
	if scepSet && (scepReference == "" || strings.TrimSpace(scepReference) != scepReference || strings.ContainsAny(scepReference, "\r\n\t")) {
		return nil, invalid(scepKey, obs.CauseConfigReference, errors.New(scepKey+" must be an exact non-empty reference"))
	}
	scepVersion, versionSet := lookup(scepVersionKey)
	if versionSet && (scepVersion == "" || strings.TrimSpace(scepVersion) != scepVersion || strings.ContainsAny(scepVersion, "\r\n\t")) {
		return nil, invalid(scepVersionKey, obs.CauseConfigVersion, errors.New(scepVersionKey+" must be an exact non-empty version"))
	}
	signingReference, signingSet := lookup("BREWMDM_MDM_SIGNING_BEARER_REFERENCE")
	if signingSet && (signingReference == "" || !filepath.IsAbs(signingReference) || filepath.Clean(signingReference) != signingReference || strings.ContainsAny(signingReference, "\r\n\t\x00")) {
		return nil, invalid("BREWMDM_MDM_SIGNING_BEARER_REFERENCE", obs.CauseConfigPath, errors.New("BREWMDM_MDM_SIGNING_BEARER_REFERENCE must name a canonical absolute file"))
	}
	assetOrigin, assetSet := lookup(assetOriginKey)
	if assetSet {
		if _, _, err := validatePublicOrigin(assetOrigin); err != nil {
			return nil, invalid(assetOriginKey, obs.CauseConfigOrigin, errors.New(assetOriginKey+" must be an exact canonical HTTPS origin"))
		}
	}
	deviceOrigin, deviceSet := lookup(deviceOriginKey)
	if deviceSet {
		if _, _, err := validatePublicOrigin(deviceOrigin); err != nil {
			return nil, invalid(deviceOriginKey, obs.CauseConfigOrigin, errors.New(deviceOriginKey+" must be an exact canonical HTTPS origin"))
		}
	}
	var captureSettings capture.Settings
	if labBuild {
		if !scepSet || !versionSet || !assetSet {
			for _, key := range []string{"BREWMDM_MDM_CAPTURE_UNTIL", "BREWMDM_MDM_CAPTURE_DIR", "BREWMDM_MDM_CAPTURE_ENROLMENT_ID"} {
				if _, present := lookup(key); present {
					return nil, invalid(key, obs.CauseConfigEnablement, errors.New(key+" requires MDM host infrastructure"))
				}
			}
		}
		settings, err := capture.LoadSettings(lookup, time.Now())
		if err != nil {
			return nil, invalidCaptureConfiguration(err)
		}
		captureSettings = settings
	}
	if !adeSet && !scepSet && !versionSet && !assetSet && !deviceSet && !signingSet {
		return nil, nil
	}
	return &MDMConfig{
		LegacyADEProfileUUIDSet: adeSet,
		Capture:                 captureSettings,
		SigningBearerReference:  signingReference,
		SCEPCASecretReference:   scepReference,
		SCEPCASecretVersion:     scepVersion,
		AssetOrigin:             assetOrigin,
		DeviceOrigin:            deviceOrigin,
	}, nil
}

func loadNonProductionOIDCSeed(lookup LookupEnv) (*OIDCSeedConfig, error) {
	const enabledKey = "BREWMDM_NONPRODUCTION_OIDC_SEED_ENABLED"
	keys := []string{enabledKey, "BREWMDM_NONPRODUCTION_OIDC_SEED_ISSUER", "BREWMDM_NONPRODUCTION_OIDC_SEED_CLIENT_ID", "BREWMDM_NONPRODUCTION_OIDC_SEED_REDIRECT_URI", "BREWMDM_NONPRODUCTION_OIDC_SEED_OWNER_SUBJECT"}
	enabled, enabledSet := lookup(enabledKey)
	if !enabledSet {
		for _, key := range keys[1:] {
			if _, set := lookup(key); set {
				return nil, invalid(key, obs.CauseConfigEnablement, errors.New(key+" requires explicit non-production OIDC seed enablement"))
			}
		}
		return nil, nil
	}
	if enabled != "true" {
		return nil, invalid(enabledKey, obs.CauseConfigBoolean, errors.New(enabledKey+" must be omitted or exactly true"))
	}
	seed := &OIDCSeedConfig{}
	var err error
	if seed.Issuer, err = required(lookup, keys[1]); err != nil {
		return nil, err
	}
	if seed.ClientID, err = required(lookup, keys[2]); err != nil {
		return nil, err
	}
	if seed.RedirectURI, err = required(lookup, keys[3]); err != nil {
		return nil, err
	}
	if seed.OwnerSubject, err = required(lookup, keys[4]); err != nil {
		return nil, err
	}
	issuer, err := url.Parse(seed.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil || issuer.RawQuery != "" || issuer.Fragment != "" || issuer.Port() == "443" || issuer.String() != seed.Issuer || strings.TrimSpace(seed.Issuer) != seed.Issuer {
		return nil, invalid(keys[1], obs.CauseConfigOrigin, errors.New(keys[1]+" must be an exact HTTPS issuer"))
	}
	redirect, err := url.Parse(seed.RedirectURI)
	if err != nil || redirect.Scheme != "https" || redirect.Host == "" || redirect.User != nil || redirect.Fragment != "" || redirect.String() != seed.RedirectURI || strings.TrimSpace(seed.RedirectURI) != seed.RedirectURI {
		return nil, invalid(keys[3], obs.CauseConfigOrigin, errors.New(keys[3]+" must be an exact HTTPS URI"))
	}
	// Cache the existing exactness checks once. IndexAny >= 0 is precisely
	// the old combined ContainsAny predicate, and its offset identifies the
	// offending member without another validation pass. Client wins if both fail.
	clientNotExact := strings.TrimSpace(seed.ClientID) != seed.ClientID
	ownerNotExact := strings.TrimSpace(seed.OwnerSubject) != seed.OwnerSubject
	controlIndex := strings.IndexAny(seed.ClientID+seed.OwnerSubject, "\r\n\t")
	if clientNotExact || ownerNotExact || controlIndex >= 0 {
		key := keys[4]
		if clientNotExact || (controlIndex >= 0 && controlIndex < len(seed.ClientID)) {
			key = keys[2]
		}
		return nil, invalid(key, obs.CauseConfigExact, errors.New("non-production OIDC seed client ID and Owner subject must be exact named values"))
	}
	return seed, nil
}

func migrationTimeout(lookup LookupEnv, key string, fallback time.Duration) (time.Duration, error) {
	seconds, ok, err := optionalUint64(lookup, key)
	maximum := uint64(time.Duration(1<<63-1) / time.Second)
	if key != "BREWMDM_MIGRATION_APPLY_TIMEOUT_SECONDS" {
		maximum = 2147483 // PostgreSQL timeouts are signed 32-bit milliseconds.
	}
	if err != nil || (ok && (seconds == 0 || seconds > maximum)) {
		return 0, invalid(key, obs.CauseConfigSeconds, errors.New(key+" must be canonical positive seconds within the supported timeout range"))
	}
	if !ok {
		return fallback, nil
	}
	// #nosec G115 -- the bound above proves seconds fits in time.Duration.
	return time.Duration(seconds) * time.Second, nil
}

func requiredCanonicalNonRootAbsolutePath(lookup LookupEnv, key string) (string, error) {
	value, err := required(lookup, key)
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(value) || filepath.Clean(value) != value || value == string(filepath.Separator) || strings.ContainsRune(value, '\x00') || strings.ContainsAny(value, "\r\n\t") {
		return "", invalid(key, obs.CauseConfigPath, errors.New(key+" must be a canonical non-root absolute path"))
	}
	return value, nil
}

func loadAdvisoryConfiguration(lookup LookupEnv, environment Environment) (AdvisoryConfig, error) {
	result := AdvisoryConfig{
		OSVBaseURL:  DefaultAdvisoryOSVBaseURL,
		NVDBaseURL:  DefaultAdvisoryNVDBaseURL,
		EPSSBaseURL: DefaultAdvisoryEPSSBaseURL,
		KEVBaseURL:  DefaultAdvisoryKEVBaseURL,
	}
	overrides := []struct {
		key    string
		target *string
		def    string
	}{
		{"BREWMDM_ADVISORY_OSV_BASE_URL", &result.OSVBaseURL, DefaultAdvisoryOSVBaseURL},
		{"BREWMDM_ADVISORY_NVD_BASE_URL", &result.NVDBaseURL, DefaultAdvisoryNVDBaseURL},
		{"BREWMDM_ADVISORY_EPSS_BASE_URL", &result.EPSSBaseURL, DefaultAdvisoryEPSSBaseURL},
		{"BREWMDM_ADVISORY_KEV_BASE_URL", &result.KEVBaseURL, DefaultAdvisoryKEVBaseURL},
	}
	for _, override := range overrides {
		if _, present := lookup(override.key); present && environment != EnvironmentTest {
			return AdvisoryConfig{}, invalid(override.key, obs.CauseConfigProduction, errors.New(override.key+" is permitted only in the staging environment"))
		}
		parsed, err := optionalAdvisoryBaseURL(lookup, override.key, override.def)
		if err != nil {
			return AdvisoryConfig{}, err
		}
		*override.target = parsed
	}
	return result, nil
}

func optionalAdvisoryBaseURL(lookup LookupEnv, key, defaultValue string) (string, error) {
	value, set := lookup(key)
	if !set {
		return defaultValue, nil
	}
	parsed, err := url.Parse(value)
	if err != nil || value == "" || strings.TrimSpace(value) != value || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", invalid(key, obs.CauseConfigProviderURL, errors.New(key+" must be an exact provider base URL"))
	}
	return value, nil
}

func loadLogLevel(lookup LookupEnv) (slog.Level, error) {
	value, set := lookup("BREWMDM_LOG_LEVEL")
	if !set {
		return slog.LevelInfo, nil
	}
	switch value {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, invalid("BREWMDM_LOG_LEVEL", obs.CauseConfigChoice, errors.New("BREWMDM_LOG_LEVEL must be debug, info, warn, or error"))
	}
}

// loadTrustedProxies reads the two halves of the trusted-proxy contract. An
// unset or empty pair trusts no proxy.
func loadTrustedProxies(lookup LookupEnv) (clientaddr.Proxies, error) {
	networks, _ := lookup("BREWMDM_TRUSTED_PROXY_CIDRS")
	header, _ := lookup("BREWMDM_CLIENT_ADDRESS_HEADER")
	proxies, err := clientaddr.Parse(networks, header)
	if err != nil {
		return clientaddr.Proxies{}, invalid("BREWMDM_TRUSTED_PROXY_CIDRS", obs.CauseConfigExact, fmt.Errorf("BREWMDM_TRUSTED_PROXY_CIDRS and BREWMDM_CLIENT_ADDRESS_HEADER: %w", err))
	}
	return proxies, nil
}

// loadTraceSampleRatio reads the in-process root-trace sampling ratio: a plain
// decimal from 0 to 1 inclusive, one digit before any fractional part. Anything
// else, including an empty value, a sign, an exponent, NaN or Inf, is refused.
func loadTraceSampleRatio(lookup LookupEnv) (float64, error) {
	const key = "BREWMDM_TRACE_SAMPLE_RATIO"
	value, set := lookup(key)
	if !set {
		return 1, nil
	}
	if !traceSampleRatioSyntax.MatchString(value) {
		return 0, invalid(key, obs.CauseConfigUnitInterval, errors.New(key+" must be a decimal from 0 to 1"))
	}
	ratio, err := strconv.ParseFloat(value, 64)
	if err != nil || !(ratio >= 0 && ratio <= 1) {
		return 0, invalid(key, obs.CauseConfigUnitInterval, errors.New(key+" must be a decimal from 0 to 1"))
	}
	return ratio, nil
}

var traceSampleRatioSyntax = regexp.MustCompile(`^[0-9](\.[0-9]+)?$`)

func loadDevAuthConfiguration(lookup LookupEnv) (bool, string, string, error) {
	value, set := lookup("BREWMDM_DEV_AUTH_ENABLED")
	if !set {
		if _, pathSet := lookup("BREWMDM_DEV_AUTH_CREDENTIAL_PATH"); pathSet {
			return false, "", "", invalid("BREWMDM_DEV_AUTH_CREDENTIAL_PATH", obs.CauseConfigEnablement, errors.New("BREWMDM_DEV_AUTH_CREDENTIAL_PATH requires development authentication"))
		}
		if _, ownerSet := lookup("BREWMDM_DEV_AUTH_OWNER_USER_ID"); ownerSet {
			return false, "", "", invalid("BREWMDM_DEV_AUTH_OWNER_USER_ID", obs.CauseConfigEnablement, errors.New("BREWMDM_DEV_AUTH_OWNER_USER_ID requires development authentication"))
		}
		return false, "", "", nil
	}
	if value != "true" {
		return false, "", "", invalid("BREWMDM_DEV_AUTH_ENABLED", obs.CauseConfigBoolean, errors.New("BREWMDM_DEV_AUTH_ENABLED must be omitted or exactly true"))
	}
	credentialPath, err := required(lookup, "BREWMDM_DEV_AUTH_CREDENTIAL_PATH")
	if err != nil {
		return false, "", "", err
	}
	if !filepath.IsAbs(credentialPath) || filepath.Clean(credentialPath) != credentialPath {
		return false, "", "", invalid("BREWMDM_DEV_AUTH_CREDENTIAL_PATH", obs.CauseConfigPath, errors.New("BREWMDM_DEV_AUTH_CREDENTIAL_PATH must be canonical and absolute"))
	}
	ownerUserID, err := required(lookup, "BREWMDM_DEV_AUTH_OWNER_USER_ID")
	if err != nil {
		return false, "", "", err
	}
	if !canonicalid.Valid(ownerUserID) {
		return false, "", "", invalid("BREWMDM_DEV_AUTH_OWNER_USER_ID", obs.CauseConfigUUID, errors.New("BREWMDM_DEV_AUTH_OWNER_USER_ID must be a canonical UUID"))
	}
	return true, credentialPath, ownerUserID, nil
}

func optionalPreviousDEKWrappingKey(lookup LookupEnv, currentVersion uint32) (uint32, []byte, error) {
	versionValue, versionSet := lookup("BREWMDM_DEK_PREVIOUS_WRAPPING_KEY_VERSION")
	keyValue, keySet := lookup("BREWMDM_DEK_PREVIOUS_WRAPPING_KEY")
	versionPresent := versionSet && versionValue != ""
	keyPresent := keySet && keyValue != ""
	if !versionPresent && !keyPresent {
		return 0, nil, nil
	}
	if versionPresent != keyPresent {
		missingKey := "BREWMDM_DEK_PREVIOUS_WRAPPING_KEY"
		if !versionPresent {
			missingKey = "BREWMDM_DEK_PREVIOUS_WRAPPING_KEY_VERSION"
		}
		return 0, nil, invalid(missingKey, obs.CauseConfigTogether, errors.New("previous DEK wrapping key version and material must be provided together"))
	}
	version, err := requiredUint32(lookup, "BREWMDM_DEK_PREVIOUS_WRAPPING_KEY_VERSION", math.MaxInt32)
	if err != nil || version >= currentVersion {
		return 0, nil, invalid("BREWMDM_DEK_PREVIOUS_WRAPPING_KEY_VERSION", obs.CauseConfigKeyOrder, errors.New("BREWMDM_DEK_PREVIOUS_WRAPPING_KEY_VERSION must precede the current version"))
	}
	material, err := requiredCanonicalSecret(lookup, "BREWMDM_DEK_PREVIOUS_WRAPPING_KEY", sha256.Size)
	if err != nil {
		return 0, nil, err
	}
	return version, material, nil
}

const oidcCustodyCompleteMask = (1 << 5) - 1

var oidcCustodyEnvironmentKeys = [...]string{
	"BREWMDM_OIDC_CLIENT_SECRET_REFERENCE",
	"BREWMDM_OIDC_CLIENT_SECRET_VERSION_LOCATOR",
	"BREWMDM_OIDC_ATTEMPT_KEY_REFERENCE",
	"BREWMDM_OIDC_CLIENT_SECRET_MATERIAL",
	"BREWMDM_OIDC_ATTEMPT_KEY",
}

type oidcCustodyConfiguration struct {
	oidcSecretReference, oidcSecretVersion, oidcAttemptReference string
	oidcSecretMaterial, oidcAttemptKey                           []byte
}

func loadOIDCCustodyConfiguration(lookup LookupEnv) (oidcCustodyConfiguration, error) {
	values := make(map[string]struct {
		value   string
		present bool
	}, len(oidcCustodyEnvironmentKeys))
	mask := 0
	for index, key := range oidcCustodyEnvironmentKeys {
		value, present := lookup(key)
		values[key] = struct {
			value   string
			present bool
		}{value: value, present: present}
		if present {
			mask |= 1 << index
		}
	}
	if mask == 0 {
		return oidcCustodyConfiguration{}, nil
	}
	if mask != oidcCustodyCompleteMask {
		var missingKey string
		for _, key := range oidcCustodyEnvironmentKeys {
			if !values[key].present {
				missingKey = key
				break
			}
		}
		return oidcCustodyConfiguration{}, invalid(missingKey, obs.CauseConfigTogether, errors.New("OIDC custody configuration must provide all five variables together"))
	}
	for _, key := range oidcCustodyEnvironmentKeys {
		if values[key].value == "" {
			return oidcCustodyConfiguration{}, invalid(key, obs.CauseConfigRequired, fmt.Errorf("%s must not be empty", key))
		}
	}
	secretMaterial, err := canonicalSecretMaterial(values["BREWMDM_OIDC_CLIENT_SECRET_MATERIAL"].value, "BREWMDM_OIDC_CLIENT_SECRET_MATERIAL", 0)
	if err != nil {
		return oidcCustodyConfiguration{}, err
	}
	attemptKey, err := canonicalSecretMaterial(values["BREWMDM_OIDC_ATTEMPT_KEY"].value, "BREWMDM_OIDC_ATTEMPT_KEY", sha256.Size)
	if err != nil {
		return oidcCustodyConfiguration{}, err
	}
	return oidcCustodyConfiguration{
		oidcSecretReference:  values["BREWMDM_OIDC_CLIENT_SECRET_REFERENCE"].value,
		oidcSecretVersion:    values["BREWMDM_OIDC_CLIENT_SECRET_VERSION_LOCATOR"].value,
		oidcAttemptReference: values["BREWMDM_OIDC_ATTEMPT_KEY_REFERENCE"].value,
		oidcSecretMaterial:   secretMaterial,
		oidcAttemptKey:       attemptKey,
	}, nil
}

func oidcCustodyConfigured(secretReference, secretVersion, attemptReference string, secretMaterial, attemptKey func() []byte) bool {
	return secretReference != "" && secretVersion != "" && attemptReference != "" && secretMaterial != nil && attemptKey != nil
}

func requiredCanonicalSecret(lookup LookupEnv, key string, exactBytes int) ([]byte, error) {
	encoded, err := required(lookup, key)
	if err != nil {
		return nil, err
	}
	return canonicalSecretMaterial(encoded, key, exactBytes)
}

func canonicalSecretMaterial(encoded, key string, exactBytes int) ([]byte, error) {
	decoded, decodeErr := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if decodeErr != nil || len(decoded) == 0 || exactBytes > 0 && len(decoded) != exactBytes || base64.RawURLEncoding.EncodeToString(decoded) != encoded {
		return nil, invalid(key, obs.CauseConfigSecret, fmt.Errorf("%s must be canonical base64url secret material", key))
	}
	return decoded, nil
}

func requiredUint32(lookup LookupEnv, key string, maximum uint32) (uint32, error) {
	value, err := required(lookup, key)
	if err != nil {
		return 0, err
	}
	parsed, parseErr := strconv.ParseUint(value, 10, 32)
	if parseErr != nil || parsed == 0 || parsed > uint64(maximum) || strconv.FormatUint(parsed, 10) != value {
		return 0, invalid(key, obs.CauseConfigInteger, fmt.Errorf("%s is invalid", key))
	}
	return uint32(parsed), nil
}

func optionalUint64(lookup LookupEnv, key string) (uint64, bool, error) {
	value, ok := lookup(key)
	if !ok {
		return 0, false, nil
	}
	parsed, err := strconv.ParseUint(value, 10, 64)
	if err != nil || strconv.FormatUint(parsed, 10) != value {
		return 0, true, invalid(key, obs.CauseConfigInteger, errors.New("invalid unsigned value"))
	}
	return parsed, true, nil
}

func secretAccessor(material []byte) func() []byte {
	owned := append([]byte(nil), material...)
	return func() []byte { return append([]byte(nil), owned...) }
}

func optionalSecretAccessor(material []byte) func() []byte {
	if len(material) == 0 {
		return nil
	}
	return secretAccessor(material)
}

func secretsOverlap(left, right [][]byte) bool {
	for _, leftSecret := range left {
		if len(leftSecret) == 0 {
			continue
		}
		for _, rightSecret := range right {
			if len(leftSecret) == len(rightSecret) && subtle.ConstantTimeCompare(leftSecret, rightSecret) == 1 {
				return true
			}
		}
	}
	return false
}

func clearSecrets(secrets ...[]byte) {
	for _, secret := range secrets {
		clear(secret)
	}
}

// ldhHostname reports whether hostname is a non-empty ASCII DNS name of
// lower-case letters, digits, dots and hyphens, the only spelling the device
// host gate can match against what clients send.
func ldhHostname(hostname string) bool {
	if hostname == "" {
		return false
	}
	for index := 0; index < len(hostname); index++ {
		character := hostname[index]
		if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '.' && character != '-' {
			return false
		}
	}
	return true
}

func hostnamesOverlap(first, second string) bool {
	return strings.Contains(first, second) || strings.Contains(second, first)
}

func validatePublicOrigin(value string) (string, string, error) {
	return deliveryorigin.Validate(value)
}

func required(lookup LookupEnv, key string) (string, error) {
	value, ok := lookup(key)
	if !ok || value == "" {
		return "", invalid(key, obs.CauseConfigRequired, fmt.Errorf("%s is required", key))
	}
	return value, nil
}

func validateDatabaseAuthority(value string, environment Environment) error {
	if rule := databaseAuthorityRule(value, environment); rule != "" {
		return invalid("BREWMDM_DATABASE_URL", rule, errors.New("database authority is invalid"))
	}
	return nil
}

func databaseAuthorityRule(value string, environment Environment) obs.Cause {
	parsed, err := url.Parse(value)
	if err != nil {
		return obs.CauseConfigDatabaseSyntax
	}
	if parsed.Scheme != "postgres" && parsed.Scheme != "postgresql" {
		return obs.CauseConfigDatabaseScheme
	}
	if parsed.Hostname() == "" || parsed.User == nil {
		return obs.CauseConfigDatabaseIdentity
	}
	sslMode := parsed.Query().Get("sslmode")
	if sslMode == "verify-full" {
		return ""
	}
	localDevelopmentHost := parsed.Hostname() == "postgres" || parsed.Hostname() == "localhost" || parsed.Hostname() == "127.0.0.1"
	if environment != EnvironmentDevelopment || sslMode != "disable" || !localDevelopmentHost {
		return obs.CauseConfigDatabaseTLS
	}
	return ""
}
