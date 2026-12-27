package httpapi

import (
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/versionlock"
)

const versionLockAuthorPath = "/api/v1/version-locks/brewfiles/{brewfileId}/revisions/{configurationRevision}"

// VersionLockAuthor creates an advisory manifest without changing policy.
type VersionLockAuthor interface {
	Author(context.Context, auth.Session, string, int64, []byte) (versionlock.ManifestVisibility, error)
}

func (routes versionLockRoutes) author(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "brewfileId")
	revision, valid := strictPositiveInt64([]byte(chi.URLParam(r, "configurationRevision")))
	if !valid || !canonicalid.Valid(id) || r.URL.RawQuery != "" || r.URL.ForceQuery || !routes.browser.validSchemaRequest(r) || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	if r.Body == nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, adminapi.VersionLockSignedDocumentBytes()))
	if err != nil || len(raw) == 0 {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	result, err := routes.config.Author.Author(r.Context(), session, id, revision, raw)
	switch {
	case err == nil:
		writeNoStoreJSON(w, http.StatusOK, result)
	case errors.Is(err, versionlock.ErrForbidden):
		writeFailure(w, FailureSet{Authorization: err})
	case errors.Is(err, versionlock.ErrNotFound):
		writeFailure(w, FailureSet{Resource: err})
	case errors.Is(err, versionlock.ErrConflict):
		writeFailure(w, FailureSet{State: err})
	case errors.Is(err, versionlock.ErrInvalidContract):
		writeNoStoreJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "version-lock-input-refused", "cause": "Use a signed Homebrew Apple silicon snapshot and a formula-only Brewfile without options; all formulae and their runtime dependencies must have compatible bottles."})
	default:
		writeFailure(w, FailureSet{Dependency: err})
	}
}
