package main

import (
	"log/slog"
	"net/url"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
)

// mdmADEProfileConfig fixes deployment-owned URLs, not the push identity.
// Admission follows each device's synced readback and the current custody row.
func mdmADEProfileConfig(process config.Config) (enrol.Config, bool, error) {
	if process.MDM == nil || process.MDMDeviceOrigin() == "" {
		return enrol.Config{}, false, nil
	}
	origin, err := url.Parse(process.MDMDeviceOrigin())
	if err != nil || origin.Scheme != "https" || origin.Host == "" || origin.Opaque != "" || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" {
		return enrol.Config{}, false, enrol.ErrIdentityRefused
	}
	endpoint := func(path string) *url.URL { u := *origin; u.Path = path; return &u }
	return enrol.Config{Variant: enrol.Variant{Mode: enrol.ModeADE, Platform: enrol.PlatformMacOS}, CheckInURL: endpoint("/mdm/v1/checkin"), ServerURL: endpoint("/mdm/v1/connect"), SCEPURL: endpoint("/mdm/v1/scep"), Identifier: enrol.ProfileIdentifier}, true, nil
}

// warnRetiredConfigurationKeys logs once at startup when the environment still
// sets keys earlier releases read (#1566). Only the key names are logged; the
// values are never read.
func warnRetiredConfigurationKeys(process config.Config, logger *slog.Logger) {
	if len(process.RetiredKeysSet) == 0 {
		return
	}
	if logger == nil {
		logger = slog.Default()
	}
	logger.Warn("retired configuration keys are set and ignored; every finished feature ships on and runtime settings live in Settings > Features", "config.retired_keys", process.RetiredKeysSet)
}

// warnLegacyADEProfileUUID logs once at startup when the retired single-profile
// key is still rendered. The value is never read or logged.
func warnLegacyADEProfileUUID(process config.Config, logger *slog.Logger) {
	if process.MDM == nil || !process.MDM.LegacyADEProfileUUIDSet {
		return
	}
	if logger == nil {
		logger = slog.Default()
	}
	logger.Warn("BREWMDM_MDM_ADE_PROFILE_UUID is retired and ignored; ADE enrolment admits every locally defined profile", "mdm.ade.legacy_profile_key", true)
}
