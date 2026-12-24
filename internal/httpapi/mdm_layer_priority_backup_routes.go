package httpapi

import (
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
)

const mdmLayerPriorityBackupRestorePath = "/api/v1/mdm/device-groups/{groupId}/layer-priority/restore"

func (r mdmLayerRoutes) restorePriorityBackup(w http.ResponseWriter, request *http.Request) {
	key, ok := r.mutationRequest(request)
	target := chi.URLParam(request, "groupId")
	groupID, err := canonicalid.Read(target)
	if !ok || err != nil || request.Body == nil {
		layerBadRequest(w)
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	if fleetRouteBoundsErr != nil {
		writeFailure(w, FailureSet{Dependency: fleetRouteBoundsErr})
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, request.Body, int64(fleetRouteBounds.ResourceBytes))) // #nosec G115 -- limits authority bounds ResourceBytes.
	if err != nil {
		layerBadRequest(w)
		return
	}
	priority, err := fleetconfig.DecodeLayerPriorityBackup(raw)
	if err != nil {
		layerBadRequest(w)
		return
	}
	result, err := r.config.Authoring.RestoreGroupPriority(request.Context(), session, groupID, int(priority), key)
	if err != nil {
		layerFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusAccepted, struct {
		layercompose.PriorityRevision
		State string `json:"state"`
	}{result, "evaluation_pending"})
}
