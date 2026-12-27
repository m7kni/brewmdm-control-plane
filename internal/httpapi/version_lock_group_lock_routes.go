package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/versionlock"
)

const versionLockGroupLockPath = "/api/v1/version-locks/group-locks/{groupId}"

// versionLockGroupLockBodyBytes bounds the closed request body: one digest,
// one revision and their names.
const versionLockGroupLockBodyBytes = 512

// VersionLockGroupLocks sets or withdraws a device group's advisory version
// lock. It must repeat the actor's authority inside its own transaction.
type VersionLockGroupLocks interface {
	SetGroupLock(ctx context.Context, session auth.Session, groupID string, manifestDigest *string, expectedRevision uint64) (versionlock.GroupLockChange, error)
}

// setGroupLock is PUT {"manifestDigest": hex | null, "expectedRevision": n}.
// The request is naturally idempotent: asking for the lock the group already
// has succeeds without a change, so it takes no Idempotency-Key.
func (routes versionLockRoutes) setGroupLock(w http.ResponseWriter, r *http.Request) {
	groupID := chi.URLParam(r, "groupId")
	if !canonicalid.Valid(groupID) || r.URL.RawQuery != "" || r.URL.ForceQuery || r.Body == nil || !routes.browser.validSchemaRequest(r) || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, versionLockGroupLockBodyBytes))
	if err != nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	var body struct {
		ManifestDigest   *string         `json:"manifestDigest"`
		ExpectedRevision json.RawMessage `json:"expectedRevision"`
	}
	if !decodeExact(raw, &body, "manifestDigest", "expectedRevision") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	expected, valid := strictNonNegativeRevision(body.ExpectedRevision)
	if !valid || body.ManifestDigest != nil && !validCompareSelector([]string{*body.ManifestDigest}) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	result, err := routes.config.GroupLocks.SetGroupLock(r.Context(), session, groupID, body.ManifestDigest, expected)
	switch {
	case err == nil:
		writeNoStoreJSON(w, http.StatusOK, result)
	case errors.Is(err, versionlock.ErrForbidden):
		writeFailure(w, FailureSet{Authorization: err})
	case errors.Is(err, versionlock.ErrNotFound):
		writeFailure(w, FailureSet{Resource: err})
	case errors.Is(err, versionlock.ErrStaleSource):
		writeNoStoreJSON(w, http.StatusConflict, map[string]string{"error": "stale-source", "cause": "The manifest's Brewfile has changed since it was generated. Generate a new manifest from the current Brewfile."})
	case errors.Is(err, versionlock.ErrGroupLockChanged):
		writeNoStoreJSON(w, http.StatusConflict, map[string]string{"error": "group-lock-changed", "cause": "The group's lock changed after it was read. Reload and try again."})
	case errors.Is(err, versionlock.ErrInvalidContract):
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
	default:
		writeFailure(w, FailureSet{Dependency: err})
	}
}

// strictNonNegativeRevision accepts a JSON integer from 0 to the largest
// signed 64-bit value, written without sign, exponent, fraction or leading zero.
func strictNonNegativeRevision(value json.RawMessage) (uint64, bool) {
	if string(value) == "0" {
		return 0, true
	}
	revision, ok := strictPositiveInt64(value)
	return uint64(revision), ok // #nosec G115 -- strictPositiveInt64 admits only positive values.
}
