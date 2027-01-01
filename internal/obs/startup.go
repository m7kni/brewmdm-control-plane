package obs

import "context"

const (
	SurfaceStartup                 Surface = "startup"
	StepConfiguration              Step    = "configuration"
	StepPool                       Step    = "pool"
	StepSupervision                Step    = "supervision"
	StepSchema                     Step    = "schema"
	StepOIDCBinding                Step    = "oidc-binding"
	StepPackageStorage             Step    = "package-storage"
	CauseOIDCBindingMismatch       Cause   = "oidc.binding-mismatch"
	CauseConfigRequired            Cause   = "config.required"
	CauseConfigSecret              Cause   = "config.canonical-secret" // #nosec G101 -- closed rule identifier, not secret material.
	CauseConfigInteger             Cause   = "config.canonical-integer"
	CauseConfigUUID                Cause   = "config.canonical-uuid"
	CauseConfigPath                Cause   = "config.canonical-path"
	CauseConfigOrigin              Cause   = "config.canonical-origin"
	CauseConfigDatabaseSyntax      Cause   = "config.database-syntax"
	CauseConfigDatabaseScheme      Cause   = "config.database-scheme"
	CauseConfigDatabaseIdentity    Cause   = "config.database-identity"
	CauseConfigDatabaseTLS         Cause   = "config.database-verified-tls"
	CauseConfigTogether            Cause   = "config.required-together"
	CauseConfigDistinct            Cause   = "config.distinct-material"
	CauseConfigEnablement          Cause   = "config.enablement-required"
	CauseConfigBoolean             Cause   = "config.boolean"
	CauseConfigReference           Cause   = "config.exact-reference"
	CauseConfigVersion             Cause   = "config.exact-version"
	CauseConfigSeconds             Cause   = "config.bounded-seconds"
	CauseConfigProduction          Cause   = "config.production-refused"
	CauseConfigConfigured          Cause   = "config.configuration-required"
	CauseConfigHostnames           Cause   = "config.distinct-hostnames"
	CauseConfigChoice              Cause   = "config.choice"
	CauseConfigUnitInterval        Cause   = "config.unit-interval"
	CauseConfigExact               Cause   = "config.exact-value"
	CauseConfigProviderURL         Cause   = "config.provider-url"
	CauseConfigNamespace           Cause   = "config.custody-namespace"
	CauseConfigCaptureActiveWindow Cause   = "config.capture-active-window"
	CauseConfigCaptureTimestamp    Cause   = "config.capture-rfc3339"
	CauseConfigCaptureWindow       Cause   = "config.capture-max-window"
	CauseConfigBuildSource         Cause   = "config.build-source-sha"
	CauseConfigCaptureDirectory    Cause   = "config.capture-private-directory"
	CauseConfigKeyOrder            Cause   = "config.key-version-order"
	CauseConfigReceiptAuthority    Cause   = "config.receipt-authority"
	CauseConfigStoredKey           Cause   = "config.stored-key-mismatch"
	CausePoolParse                 Cause   = "pool.authority-invalid"
	CausePoolStart                 Cause   = "pool.start-unavailable"
	CauseSupervisionDependencies   Cause   = "supervision.dependencies-unavailable"
	CauseSupervisionHTTP           Cause   = "supervision.http-failed"
	CauseSupervisionMaintenance    Cause   = "supervision.maintenance-failed"
	CauseSupervisionDelivery       Cause   = "supervision.delivery-failed"
	CauseSupervisionOutbox         Cause   = "supervision.outbox-failed"
	CauseSupervisionCatalogue      Cause   = "supervision.catalogue-failed"
	CauseSupervisionStopped        Cause   = "supervision.unexpected-stop"
	CauseSupervisionShutdown       Cause   = "supervision.shutdown-timeout"
	CauseSupervisionDrain          Cause   = "supervision.http-drain-failed"
	CauseSupervisionSuperseded     Cause   = "supervision.superseded"
	CauseSchemaAdvanced            Cause   = "schema.advanced"
	CauseSchemaIncompatible        Cause   = "schema.incompatible"
	CauseSchemaDiskFull            Cause   = "schema.disk-full"
	CauseSchemaApply               Cause   = "schema.apply-unavailable"
	CauseSchemaLockUnavailable     Cause   = "schema.lock-unavailable"
	CauseSchemaQueryCancelled      Cause   = "schema.query-cancelled"
	CauseSchemaDeadline            Cause   = "schema.deadline"
	CauseSchemaUpgradeRequired     Cause   = "schema.upgrade-required"
	CausePackageStorageNotShared   Cause   = "package-storage.not-shared"
	CausePackageStorageUnavailable Cause   = "package-storage.unavailable"
)

// SchemaAction gives the next step for a closed migration failure. Keep it
// independent of database error text and out of span and metric attributes.
func SchemaAction(rule Cause) string {
	switch rule {
	case CauseSchemaAdvanced:
		return "another server advanced the schema while this server waited. Restart this image to plan from the committed migration"
	case CauseSchemaIncompatible:
		return "the database schema or migration history does not match this release. Use a compatible image and keep the database intact"
	case CauseSchemaDiskFull:
		return "PostgreSQL ran out of disk space. Free space and restart the server"
	case CauseSchemaLockUnavailable:
		return "Check for another upgrade or a long transaction holding a lock. Once it finishes, restart the same image."
	case CauseSchemaQueryCancelled:
		return "Check the PostgreSQL log for the cancellation reason and review the statement timeout before restarting the same image."
	case CauseSchemaDeadline:
		return "Check the last committed schema digest and the whole migration time budget before restarting the same image."
	case CauseSchemaApply:
		return "Check database connectivity, the PostgreSQL log and the migration prerequisites for this image. Keep the database intact."
	default:
		return ""
	}
}

func configurationCause(cause Cause) bool {
	switch cause {
	case CauseConfigRequired, CauseConfigSecret, CauseConfigInteger, CauseConfigUUID, CauseConfigPath, CauseConfigOrigin,
		CauseConfigDatabaseSyntax, CauseConfigDatabaseScheme, CauseConfigDatabaseIdentity, CauseConfigDatabaseTLS,
		CauseConfigTogether, CauseConfigDistinct, CauseConfigEnablement, CauseConfigBoolean,
		CauseConfigReference, CauseConfigVersion, CauseConfigSeconds, CauseConfigProduction,
		CauseConfigConfigured, CauseConfigHostnames, CauseConfigChoice, CauseConfigUnitInterval, CauseConfigExact, CauseConfigProviderURL,
		CauseConfigNamespace,
		CauseConfigCaptureActiveWindow, CauseConfigCaptureTimestamp, CauseConfigCaptureWindow, CauseConfigBuildSource, CauseConfigCaptureDirectory,
		CauseConfigKeyOrder, CauseConfigReceiptAuthority, CauseConfigStoredKey:
		return true
	}
	return false
}

func startupCause(step Step, cause Cause) bool {
	switch step {
	case StepConfiguration:
		return configurationCause(cause)
	case StepPool:
		return cause == CausePoolParse || cause == CausePoolStart
	case StepSupervision:
		switch cause {
		case CauseSupervisionDependencies, CauseSupervisionHTTP, CauseSupervisionMaintenance, CauseSupervisionDelivery, CauseSupervisionOutbox, CauseSupervisionCatalogue, CauseSupervisionStopped, CauseSupervisionShutdown, CauseSupervisionDrain, CauseSupervisionSuperseded:
			return true
		}
	case StepSchema:
		return cause == CauseSchemaAdvanced || cause == CauseSchemaIncompatible || cause == CauseSchemaDiskFull || cause == CauseSchemaApply || cause == CauseSchemaLockUnavailable || cause == CauseSchemaQueryCancelled || cause == CauseSchemaDeadline || cause == CauseSchemaUpgradeRequired
	case StepOIDCBinding:
		return cause == CauseOIDCBindingMismatch
	case StepPackageStorage:
		return cause == CausePackageStorageNotShared || cause == CausePackageStorageUnavailable
	}
	return false
}

// ConfigurationKey is a process key, never a looked-up value. The adapter
// validates it against the closed source vocabulary even for direct callers.
type ConfigurationKey string

func validConfigurationKey(key ConfigurationKey) bool {
	switch key {
	case "lookup", "BREWMDM_DATABASE_URL", "BREWMDM_MIGRATION_DATABASE_URL", "BREWMDM_MAGIC_LINK_DELIVERY_DATABASE_URL", "BREWMDM_RECEIPT_MAINTENANCE_DATABASE_URL",
		"BREWMDM_FARO_COLLECTOR_URL", "BREWMDM_FARO_REPLAY_ENABLED",
		"BREWMDM_HTTP_ADDR", "BREWMDM_TRUSTED_PROXY_CIDRS", "BREWMDM_PUBLIC_ORIGIN", "BREWMDM_RELEASE_VERSION", "BREWMDM_DEPLOYMENT_ENVIRONMENT", "BREWMDM_LOG_LEVEL", "BREWMDM_TELEMETRY_ENVIRONMENT", "BREWMDM_TRACE_SAMPLE_RATIO", "BREWMDM_ENDPOINT_UPDATE_PACKAGE_ROOT",
		"BREWMDM_POLICY_WRAPPING_KEY", "BREWMDM_DEK_WRAPPING_KEY", "BREWMDM_DEK_WRAPPING_KEY_VERSION", "BREWMDM_DEK_PREVIOUS_WRAPPING_KEY", "BREWMDM_DEK_PREVIOUS_WRAPPING_KEY_VERSION",
		"BREWMDM_SBOM_ATTESTATION_SOURCE_ID", "BREWMDM_SBOM_ATTESTATION_WRAPPING_KEY_REFERENCE", "BREWMDM_SBOM_ATTESTATION_WRAPPING_KEY",
		"BREWMDM_JAVA_EXECUTABLE_PATH", "BREWMDM_JENA_SHACL_PATH", "BREWMDM_SPDX_TOOLS_JAR_PATH",
		"BREWMDM_DEV_AUTH_ENABLED", "BREWMDM_DEV_AUTH_CREDENTIAL_PATH", "BREWMDM_DEV_AUTH_OWNER_USER_ID",
		"BREWMDM_NONPRODUCTION_OIDC_SEED_ENABLED", "BREWMDM_NONPRODUCTION_OIDC_SEED_ISSUER", "BREWMDM_NONPRODUCTION_OIDC_SEED_CLIENT_ID", "BREWMDM_NONPRODUCTION_OIDC_SEED_OWNER_SUBJECT", "BREWMDM_NONPRODUCTION_OIDC_SEED_REDIRECT_URI",
		"BREWMDM_OIDC_CLIENT_SECRET_REFERENCE", "BREWMDM_OIDC_CLIENT_SECRET_VERSION_LOCATOR", "BREWMDM_OIDC_CLIENT_SECRET_MATERIAL", "BREWMDM_OIDC_ATTEMPT_KEY_REFERENCE", "BREWMDM_OIDC_ATTEMPT_KEY",
		"BREWMDM_OIDC_ISSUER", "BREWMDM_OIDC_CLIENT_ID", "BREWMDM_OIDC_REDIRECT_URI", "BREWMDM_OIDC_BREAK_GLASS_SUBJECT", "BREWMDM_OIDC_BREAK_GLASS_CLAIM", "BREWMDM_OIDC_BREAK_GLASS_CLAIM_VALUE", "BREWMDM_OIDC_FIRST_OWNER_EMAIL",
		"BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY", "BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY_VERSION", "BREWMDM_PREAUTHORIZED_ENROLLMENT_PREVIOUS_LOOKUP_KEY", "BREWMDM_PREAUTHORIZED_ENROLLMENT_PREVIOUS_LOOKUP_KEY_VERSION",
		"BREWMDM_MAGIC_LINK_ROOT_KEY", "BREWMDM_MAGIC_LINK_KEY_VERSION", "BREWMDM_MAGIC_LINK_DELIVERY_KEY", "BREWMDM_MAGIC_LINK_DELIVERY_KEY_VERSION", "BREWMDM_MAIL_QUOTA_KEY", "BREWMDM_MAIL_QUOTA_KEY_VERSION",
		"BREWMDM_MIGRATION_LOCK_TIMEOUT_SECONDS", "BREWMDM_MIGRATION_STATEMENT_TIMEOUT_SECONDS", "BREWMDM_MIGRATION_APPLY_TIMEOUT_SECONDS",
		"BREWMDM_ADVISORY_NVD_BASE_URL", "BREWMDM_ADVISORY_OSV_BASE_URL", "BREWMDM_ADVISORY_KEV_BASE_URL", "BREWMDM_ADVISORY_EPSS_BASE_URL",
		"BREWMDM_MDM_SCEP_CA_SECRET_REFERENCE", "BREWMDM_MDM_SCEP_CA_SECRET_VERSION", "BREWMDM_MDM_ADE_PROFILE_UUID", "BREWMDM_MDM_ASSET_KEY_REFERENCE", "BREWMDM_MDM_ASSET_ORIGIN", "BREWMDM_MDM_DEVICE_ORIGIN", "BREWMDM_MDM_SIGNING_BEARER_REFERENCE",
		"BREWMDM_MDM_CAPTURE_DIR", "BREWMDM_MDM_CAPTURE_UNTIL", "BREWMDM_MDM_CAPTURE_ENROLMENT_ID", "BuildSourceSHA":
		return true
	}
	return false
}

// RecordConfigurationRefusal accepts only closed key/rule data. It cannot take
// an error or configuration value. Key is deliberately absent from metric labels.
func RecordConfigurationRefusal(ctx context.Context, key ConfigurationKey, cause Cause) bool {
	if ctx == nil || !validConfigurationKey(key) || !configurationCause(cause) {
		return false
	}
	logger := loggerFromContext(ctx)
	if logger == nil {
		return false
	}
	refusal := Refusal{Surface: SurfaceStartup, Step: StepConfiguration, Cause: cause}
	ctx, end := beginRefusal(ctx, refusal)
	defer end()
	LoggerWithRequestID(ctx, logger).WarnContext(ctx, "brewmdm.refusal", "event.kind", "refusal", "brewmdm.surface", string(refusal.Surface), "brewmdm.step", string(refusal.Step), "error.type", string(cause), "config.key", string(key))
	return true
}
