// Package capture implements the default-off, single-pair MDM evidence window.
// It never retains or writes an unredacted message and never logs input values.
package capture

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

// BuildSourceSHA is set only by the image build's existing revision argument.
// Unknown local builds remain usable while capture is off.
var BuildSourceSHA = "unknown"

var sourceSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

// Validation metadata is assigned at the existing branch, never inferred from
// an error message or a supplied setting. It does not change capture policy.
type ConfigurationKey string
type ConfigurationRule uint8

const (
	KeyEnrolmentID    ConfigurationKey = "BREWMDM_MDM_CAPTURE_ENROLMENT_ID"
	KeyUntil          ConfigurationKey = "BREWMDM_MDM_CAPTURE_UNTIL"
	KeyDirectory      ConfigurationKey = "BREWMDM_MDM_CAPTURE_DIR"
	KeyBuildSourceSHA ConfigurationKey = "BuildSourceSHA"
)
const (
	RuleCanonicalUUID ConfigurationRule = iota + 1
	RuleActiveWindow
	RuleRFC3339
	RuleMaximumWindow
	RuleFullBuildSourceSHA
	RuleDirectoryPath
	RulePrivateDirectory
)

type ConfigurationError struct {
	key    ConfigurationKey
	rule   ConfigurationRule
	detail error
}

func (failure *ConfigurationError) Error() string { return failure.detail.Error() }
func (failure *ConfigurationError) Unwrap() error { return failure.detail }
func configurationFailure(key ConfigurationKey, rule ConfigurationRule, detail error) error {
	return &ConfigurationError{key: key, rule: rule, detail: detail}
}
func ConfigurationFailure(err error) (ConfigurationKey, ConfigurationRule, bool) {
	var failure *ConfigurationError
	if !errors.As(err, &failure) {
		return "", 0, false
	}
	return failure.key, failure.rule, true
}

type Settings struct {
	Until       time.Time
	Directory   string
	EnrolmentID uuid.UUID
}

func LoadSettings(lookup func(string) (string, bool), now time.Time) (Settings, error) {
	selector, selected := lookup("BREWMDM_MDM_CAPTURE_ENROLMENT_ID")
	var target uuid.UUID
	if selected {
		parsed, err := canonicalid.Read(selector)
		if err != nil {
			return Settings{}, configurationFailure(KeyEnrolmentID, RuleCanonicalUUID, errors.New("MDM capture target must be a canonical enrolment UUID"))
		}
		target = parsed
	}
	value, present := lookup("BREWMDM_MDM_CAPTURE_UNTIL")
	if !present {
		if selected {
			return Settings{}, configurationFailure(KeyUntil, RuleActiveWindow, errors.New("MDM capture target requires an active bounded window"))
		}
		return Settings{}, nil
	}
	until, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return Settings{}, configurationFailure(KeyUntil, RuleRFC3339, errors.New("BREWMDM_MDM_CAPTURE_UNTIL must be RFC3339"))
	}
	if until.After(now.Add(time.Hour)) {
		return Settings{}, configurationFailure(KeyUntil, RuleMaximumWindow, errors.New("BREWMDM_MDM_CAPTURE_UNTIL exceeds the 60-minute window"))
	}
	if !until.After(now) {
		if selected {
			return Settings{}, configurationFailure(KeyUntil, RuleActiveWindow, errors.New("MDM capture target requires an active bounded window"))
		}
		return Settings{}, nil
	}
	directory, _ := lookup("BREWMDM_MDM_CAPTURE_DIR")
	settings := Settings{Until: until, Directory: directory, EnrolmentID: target}
	if err := settings.validate(now); err != nil {
		return Settings{}, err
	}
	return settings, nil
}

func (settings Settings) validate(now time.Time) error {
	if !settings.Until.After(now) {
		if settings.EnrolmentID != uuid.Nil {
			return configurationFailure(KeyUntil, RuleActiveWindow, errors.New("MDM capture target requires an active bounded window"))
		}
		return nil
	}
	if settings.Until.After(now.Add(time.Hour)) {
		return configurationFailure(KeyUntil, RuleMaximumWindow, errors.New("MDM capture exceeds the 60-minute window"))
	}
	if !sourceSHA.MatchString(BuildSourceSHA) || BuildSourceSHA == "0000000000000000000000000000000000000000" {
		return configurationFailure(KeyBuildSourceSHA, RuleFullBuildSourceSHA, errors.New("MDM capture requires a full build source SHA"))
	}
	if !filepath.IsAbs(settings.Directory) || filepath.Clean(settings.Directory) != settings.Directory {
		return configurationFailure(KeyDirectory, RuleDirectoryPath, errors.New("BREWMDM_MDM_CAPTURE_DIR must be an absolute existing private directory"))
	}
	info, err := os.Lstat(settings.Directory)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return configurationFailure(KeyDirectory, RulePrivateDirectory, errors.New("BREWMDM_MDM_CAPTURE_DIR must be an absolute existing private directory"))
	}
	return nil
}
