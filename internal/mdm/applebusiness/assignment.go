package applebusiness

import "encoding/json"

// AssignmentRequest encodes Apple's ASSIGN_DEVICES activity. This package has
// no submission method. The typed IDs do not establish server ownership or
// enrolment authority; later wiring must prove both independently.
type AssignmentRequest struct {
	ServerID  MDMServerID
	DeviceIDs []OrgDeviceID
}

// MarshalJSON builds the assignment document for fixture use. It cannot
// express release, unassign or migration deadline activities.
func (r AssignmentRequest) MarshalJSON() ([]byte, error) {
	if !safeSegment(string(r.ServerID)) || len(r.DeviceIDs) == 0 {
		return nil, ErrInvalidInput
	}
	type linkage struct {
		Type string `json:"type"`
		ID   string `json:"id"`
	}
	devices := make([]linkage, 0, len(r.DeviceIDs))
	seen := make(map[OrgDeviceID]struct{}, len(r.DeviceIDs))
	for _, id := range r.DeviceIDs {
		if _, duplicate := seen[id]; duplicate || !safeSegment(string(id)) {
			return nil, ErrInvalidInput
		}
		seen[id] = struct{}{}
		devices = append(devices, linkage{Type: "orgDevices", ID: string(id)})
	}
	var request struct {
		Data struct {
			Type       string `json:"type"`
			Attributes struct {
				ActivityType string `json:"activityType"`
			} `json:"attributes"`
			Relationships struct {
				MDMServer struct {
					Data linkage `json:"data"`
				} `json:"mdmServer"`
				Devices struct {
					Data []linkage `json:"data"`
				} `json:"devices"`
			} `json:"relationships"`
		} `json:"data"`
	}
	request.Data.Type = "orgDeviceActivities"
	request.Data.Attributes.ActivityType = "ASSIGN_DEVICES"
	request.Data.Relationships.MDMServer.Data = linkage{Type: "mdmServers", ID: string(r.ServerID)}
	request.Data.Relationships.Devices.Data = devices
	return json.Marshal(request)
}
