package main

import "log/slog"

// warnLabBuild logs once at startup when this binary is the stage evidence
// build, so an operator can tell it from the shipped server (#1694).
// Configuration has already refused that build in production.
func warnLabBuild(lab bool, logger *slog.Logger) {
	if !lab {
		return
	}
	if logger == nil {
		logger = slog.Default()
	}
	logger.Warn("lab capture build: this image can arm MDM evidence capture and is refused in production", "build.lab_capture", true)
}
