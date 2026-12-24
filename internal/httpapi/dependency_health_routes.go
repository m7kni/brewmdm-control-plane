package httpapi

import (
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
)

// MountDependencyHealthRoutes exposes closed, individually addressable
// readiness without leaking driver or topology details. Additional product
// domains, including future MDM services, attach by adding a named dependency
// here rather than changing the response contract.
func MountDependencyHealthRoutes(router chi.Router, database Readiness) error {
	if router == nil || database == nil {
		return errors.New("dependency health routes require complete dependencies")
	}
	router.Get("/readyz/database", dependencyReadinessHandler(database))
	return nil
}

func dependencyReadinessHandler(dependency Readiness) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Cache-Control", "no-store")
		if err := dependency.Ready(request.Context()); err != nil {
			writeJSON(writer, http.StatusServiceUnavailable, map[string]string{"dependency": "database", "status": "not-ready"})
			return
		}
		writeJSON(writer, http.StatusOK, map[string]string{"dependency": "database", "status": "ready"})
	}
}
