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
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

const (
	mdmPPPCBackupRestorePath    = "/api/v1/mdm/profile-editors/pppc/restore/{enrolmentId}"
	mdmProfileBackupRestorePath = "/api/v1/mdm/profiles/restore/{enrolmentId}"
)

// mdmProfileBackupMaskedCause tells the operator to enter the masked values
// again: upload the completed profile through the ordinary upload route.
const mdmProfileBackupMaskedCause = "profile-backup-masked"

// validMDMBackupRestoreKey bounds a restore Idempotency-Key by the MDM limits
// authority that the other MDM owner routes read.
func validMDMBackupRestoreKey(key string) bool {
	return adminapi.MDMIdempotencyKeyLengthOK(len(key))
}

type mdmProfileBackupService interface {
	RestoreUploadBackup(context.Context, auth.Session, string, []byte, string) (profiles.Delivery, error)
}

func (routes mdmProfileRoutes) restorePPPCBackup(w http.ResponseWriter, r *http.Request) {
	enrolmentID := chi.URLParam(r, "enrolmentId")
	key, validKey := exactNonEmptyVisibleHeader(r, "Idempotency-Key")
	if !routes.validMutation(r) || r.URL.ForceQuery || !canonicalid.Valid(enrolmentID) || !validKey || !validMDMBackupRestoreKey(key) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	limits, err := adminapi.FleetConfigLimitsV1()
	if err != nil {
		writeFailure(w, FailureSet{Dependency: err})
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(limits.ResourceBytes))) // #nosec G115 -- limits authority bounds ResourceBytes.
	if err != nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	input, err := fleetconfig.DecodePPPCBackup(raw, enrolmentID)
	if err != nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	result, err := routes.config.Service.(mdmProfileEditorService).SavePPPCEditor(r.Context(), session, input, key)
	if err != nil {
		routes.writeFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusAccepted, result)
}

// restoreProfileBackup uploads one exported MDMProfile resource to the
// enrolment in the path. A profile with masked values is refused before any
// write: its secrets must be entered again through an ordinary upload.
func (routes mdmProfileRoutes) restoreProfileBackup(w http.ResponseWriter, r *http.Request) {
	enrolmentID := chi.URLParam(r, "enrolmentId")
	key, validKey := exactNonEmptyVisibleHeader(r, "Idempotency-Key")
	if !routes.validMutation(r) || r.URL.ForceQuery || !canonicalid.Valid(enrolmentID) || !validKey || !validMDMBackupRestoreKey(key) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	service, ok := routes.config.Service.(mdmProfileBackupService)
	if !ok {
		writeFailure(w, FailureSet{Dependency: errors.New("profile backup restore unavailable")})
		return
	}
	limits, err := adminapi.FleetConfigLimitsV1()
	if err != nil {
		writeFailure(w, FailureSet{Dependency: err})
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(limits.ResourceBytes))) // #nosec G115 -- limits authority bounds ResourceBytes.
	if err != nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	profile, err := fleetconfig.DecodeUploadedProfileBackup(raw)
	if errors.Is(err, fleetconfig.ErrMaskedProfileBackup) {
		writeFailure(w, FailureSet{State: err})
		return
	}
	if err != nil || uint64(len(profile)) > routes.config.UploadBytes {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	result, err := service.RestoreUploadBackup(r.Context(), session, enrolmentID, profile, key)
	if err != nil {
		routes.writeFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusAccepted, result)
}
