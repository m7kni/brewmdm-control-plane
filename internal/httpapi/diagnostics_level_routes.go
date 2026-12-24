package httpapi

import "github.com/go-chi/chi/v5"

type DiagnosticsLevelRoutesConfig struct{}

func MountDiagnosticsLevelRoutes(_ chi.Router, _ *DiagnosticsLevelRoutesConfig) error { return nil }
