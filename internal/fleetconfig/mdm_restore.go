package fleetconfig

import (
	"encoding/json"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

// DecodeLayerPriorityBackup validates one fleet-v2 priority record and returns
// its value. The caller supplies the destination group separately: the source
// group reference, name and resource key never select a destination.
func DecodeLayerPriorityBackup(raw []byte) (int32, error) {
	if !boundsAvailable() || uint64(len(raw)) > fleetBounds.ResourceBytes {
		return 0, invalid()
	}
	resource, err := resourceFromBytes(raw)
	if err != nil || resource.APIVersion != APIVersion || resource.Kind != "MDMLayerPriority" || resource.DesiredState != "present" || !validKey(resource.Key) {
		return 0, invalid()
	}
	v, err := parseJSON(resource.Spec)
	if err != nil {
		return 0, err
	}
	spec, err := canonicalLayerPrioritySpec(v)
	return spec.Priority, err
}

// DecodePPPCBackup projects a single fleet-v2 editor resource into the existing
// PPPC authoring request. The operator must choose the new enrolment; the
// source UUID and fleet key are never used as destination authority.
func DecodePPPCBackup(raw []byte, enrolmentID string) (profiles.PPPCEditorSaveRequest, error) {
	if !boundsAvailable() || uint64(len(raw)) > fleetBounds.ResourceBytes || !canonicalid.Valid(enrolmentID) {
		return profiles.PPPCEditorSaveRequest{}, invalid()
	}
	resource, err := resourceFromBytes(raw)
	if err != nil || resource.APIVersion != APIVersion || resource.Kind != "MDMEditorProfile" || resource.DesiredState != "present" || !validKey(resource.Key) {
		return profiles.PPPCEditorSaveRequest{}, invalid()
	}
	v, err := parseJSONWithShape(resource.Spec, jsonEditorSpec)
	if err != nil {
		return profiles.PPPCEditorSaveRequest{}, err
	}
	value, err := canonicalMDMExportSpec(resource.Kind, resource.Key, v)
	if err != nil {
		return profiles.PPPCEditorSaveRequest{}, err
	}
	spec, ok := value.(editorProfileSpec)
	if !ok || spec.EnrolmentID == "" || len(spec.PPPC) == 0 {
		return profiles.PPPCEditorSaveRequest{}, invalid()
	}
	services := make(map[string][]pppcEntry, len(spec.PPPC))
	for _, service := range spec.PPPC {
		services[service.Name] = service.Entries
	}
	payload, err := json.Marshal(struct {
		Services map[string][]pppcEntry `json:"Services"`
	}{Services: services})
	if err != nil {
		return profiles.PPPCEditorSaveRequest{}, failure("unavailable")
	}
	return profiles.PPPCEditorSaveRequest{EnrolmentID: enrolmentID, DisplayName: spec.Name, ProfileIdentifier: spec.ProfileIdentifier, Payload: payload, RestoreBackup: true}, nil
}
