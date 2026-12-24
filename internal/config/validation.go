package config

import (
	"errors"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/capture"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// validationFailure retains established caller diagnostics and errors.Is/As
// identity. Observers read only the closed key/rule, never Error or Unwrap text.
// Only configuration validators can construct it.
type validationFailure struct {
	key    obs.ConfigurationKey
	rule   obs.Cause
	detail error
}

func (failure *validationFailure) Error() string { return failure.detail.Error() }
func (failure *validationFailure) Unwrap() error { return failure.detail }
func invalid(key string, rule obs.Cause, detail error) error {
	return &validationFailure{key: obs.ConfigurationKey(key), rule: rule, detail: detail}
}

// InvalidOIDCCustody names only settings whose reference syntax the OIDC
// package validates against protocol limits. Keep the binding error for callers.
func InvalidOIDCCustody(key string, detail error) error {
	switch key {
	case "BREWMDM_OIDC_CLIENT_SECRET_REFERENCE", "BREWMDM_OIDC_ATTEMPT_KEY_REFERENCE":
		return invalid(key, obs.CauseConfigReference, detail)
	case "BREWMDM_OIDC_CLIENT_SECRET_VERSION_LOCATOR":
		return invalid(key, obs.CauseConfigVersion, detail)
	default:
		return detail
	}
}

// StoredKeyMismatch reports only which setting failed a stored key check.
func StoredKeyMismatch(key string, detail error) error {
	return invalid(key, obs.CauseConfigStoredKey, detail)
}

// FailureDetails exposes no value or parser error to the telemetry boundary.
// The recorder independently validates both closed fields before emission.
func FailureDetails(err error) (obs.ConfigurationKey, obs.Cause, bool) {
	var failure *validationFailure
	if !errors.As(err, &failure) {
		return "", "", false
	}
	return failure.key, failure.rule, true
}

// Map only metadata supplied by the actual delegated validator. Unknown
// metadata is not reclassified by examining its message or setting values.
func invalidCaptureConfiguration(err error) error {
	key, rule, ok := capture.ConfigurationFailure(err)
	if !ok {
		return err
	}
	switch key {
	case capture.KeyEnrolmentID, capture.KeyUntil, capture.KeyDirectory, capture.KeyBuildSourceSHA:
	default:
		return err
	}
	var cause obs.Cause
	switch rule {
	case capture.RuleCanonicalUUID:
		cause = obs.CauseConfigUUID
	case capture.RuleActiveWindow:
		cause = obs.CauseConfigCaptureActiveWindow
	case capture.RuleRFC3339:
		cause = obs.CauseConfigCaptureTimestamp
	case capture.RuleMaximumWindow:
		cause = obs.CauseConfigCaptureWindow
	case capture.RuleFullBuildSourceSHA:
		cause = obs.CauseConfigBuildSource
	case capture.RuleDirectoryPath:
		cause = obs.CauseConfigPath
	case capture.RulePrivateDirectory:
		cause = obs.CauseConfigCaptureDirectory
	default:
		return err
	}
	return invalid(string(key), cause, err)
}
