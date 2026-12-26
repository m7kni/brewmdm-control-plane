package httpapi

import "github.com/m7kni/brewmdm-control-plane/internal/mdm/agentrollout"

// addDeviceGroupAgentRolloutOpenAPI describes a device group's automatic agent
// rollout setting.
func addDeviceGroupAgentRolloutOpenAPI(document map[string]any) {
	paths := make(map[string]any)
	_, schemas := openAPIComponents(document)
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	nullableUUID := map[string]any{"type": []string{"string", "null"}, "format": "uuid"}
	properties := func() map[string]any {
		return map[string]any{
			"groupId":         map[string]any{"type": "string", "format": "uuid"},
			"enabled":         map[string]any{"type": "boolean", "description": "Macs in this group get the agent installed and enrolled without a person handling a token."},
			"targetGroupId":   nullableUUID,
			"targetGroupName": map[string]any{"type": []string{"string", "null"}},
			"revision":        map[string]any{"type": "integer", "minimum": 0, "description": "0 until the setting is first saved; send it back as expectedRevision to change the setting."},
			"updatedAt":       map[string]any{"type": []string{"string", "null"}, "format": "date-time"},
			"install": closedOpenAPIObject([]string{"homebrewInstallerApproved"}, map[string]any{
				"homebrewInstallerApproved": map[string]any{"type": "boolean", "description": "An Owner or Admin has approved a Homebrew installer in Settings, which the server needs before it installs the agent on a Mac that lacks it."},
			}),
		}
	}
	required := []string{"groupId", "enabled", "targetGroupId", "targetGroupName", "revision", "updatedAt", "install"}
	schemas["DeviceGroupAgentRolloutV1"] = closedOpenAPIObject(required, properties())
	changed := properties()
	changed["changed"] = map[string]any{"type": "boolean"}
	schemas["DeviceGroupAgentRolloutChangeV1"] = closedOpenAPIObject(append(append([]string(nil), required...), "changed"), changed)
	schemas["DeviceGroupAgentRolloutMutationV1"] = closedOpenAPIObject([]string{"enabled", "targetGroupId", "expectedRevision"}, map[string]any{
		"enabled":          map[string]any{"type": "boolean"},
		"targetGroupId":    map[string]any{"type": []string{"string", "null"}, "format": "uuid", "description": "The static group new agents join. Required when enabled is true and null when it is false."},
		"expectedRevision": map[string]any{"type": "integer", "minimum": 0},
	})
	groupID := map[string]any{"name": "groupId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}
	read := waveSixBrowserOperation("Read a device group's automatic agent rollout setting. A group that never saved one is off at revision 0.", nil, ref("DeviceGroupAgentRolloutV1"), "200")
	read["parameters"] = []map[string]any{groupID}
	read["responses"].(map[string]any)["404"] = map[string]any{"description": "Group not found"}
	save := waveSixBrowserOperation("Turn a device group's automatic agent rollout on with a target group, change its target, or turn it off. A person must be an Owner or Admin and confirms their sign-in in place when the server asks for it; an agent credential needs its issuer's enrolment approval and group management authority. Asking for the setting the group already has succeeds with changed false whatever expectedRevision says. Any other change must name the current revision (0 for a setting never saved).", ref("DeviceGroupAgentRolloutMutationV1"), ref("DeviceGroupAgentRolloutChangeV1"), "200")
	save["parameters"] = []map[string]any{groupID}
	responses := save["responses"].(map[string]any)
	responses["403"] = map[string]any{"description": "Forbidden; confirm in place if step-up is required"}
	responses["404"] = map[string]any{"description": "Group or target group not found"}
	responses["409"] = map[string]any{"description": "agent-rollout-changed: the setting changed after it was read"}
	responses["422"] = map[string]any{"description": "agent-rollout-target-unavailable: the target is a dynamic group or a group a secret is delivered to"}
	paths[deviceGroupAgentRolloutPath] = map[string]any{"get": read, "put": save}
	addAgentRolloutDeliveriesOpenAPI(document, groupID)
	addBrowserSessionPaths(document, paths)
}

// addAgentRolloutDeliveriesOpenAPI describes the automatic agent enrolments a
// rollout setting started, and starting another.
func addAgentRolloutDeliveriesOpenAPI(document, groupID map[string]any) {
	paths := make(map[string]any)
	_, schemas := openAPIComponents(document)
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	uuidSchema := map[string]any{"type": "string", "format": "uuid"}
	timestamp := map[string]any{"type": "string", "format": "date-time"}
	nullableTimestamp := map[string]any{"type": []string{"string", "null"}, "format": "date-time"}
	reasons := []any{nil}
	for _, reason := range agentrollout.CloseReasons() {
		reasons = append(reasons, reason)
	}
	schemas["AgentRolloutDeliveryV1"] = closedOpenAPIObject([]string{"id", "enrolmentId", "deviceName", "attempt", "ownerRequested", "state", "closeReason", "contested", "waitingRequest", "retryAvailable", "endpointId", "createdAt", "deliveredAt", "settledAt"}, map[string]any{
		"id": uuidSchema, "enrolmentId": uuidSchema,
		"deviceName":     map[string]any{"type": []string{"string", "null"}, "description": "The name the Mac last reported. Null when it reported none, or the reader does not hold fleet.read."},
		"attempt":        map[string]any{"type": "integer", "minimum": 1, "description": "Counts from 1 each time the Mac enrols in MDM."},
		"ownerRequested": map[string]any{"type": "boolean"},
		"state":          map[string]any{"type": "string", "enum": agentrollout.States(), "description": "queued waits for the Mac to check in; delivered means a one-time token was sent and the agent has not finished enrolling; enrolled and closed are final."},
		"closeReason":    map[string]any{"type": []string{"string", "null"}, "enum": reasons, "description": "Set only when state is closed."},
		"contested":      map[string]any{"type": "boolean", "description": "A second device key presented this delivery's token after the first had used it."},
		"waitingRequest": map[string]any{"type": []string{"string", "null"}, "enum": []any{agentrollout.WaitingBySerialNumber, agentrollout.WaitingByDeviceName, nil}, "description": "The likely cause of an unused token: a request to approve an agent that names this Mac, by serial number or by device name, waits for a person. Null when there is none, the token was used, or the reader does not hold fleet.read."},
		"retryAvailable": map[string]any{"type": "boolean", "description": "This is the Mac's last delivery, and it closed without an enrolment or the agent it enrolled is no longer active."},
		"endpointId":     map[string]any{"type": []string{"string", "null"}, "format": "uuid"},
		"createdAt":      timestamp, "deliveredAt": nullableTimestamp, "settledAt": nullableTimestamp,
	})
	schemas["AgentRolloutDeliveryPageV1"] = closedOpenAPIObject([]string{"items", "nextCursor"}, map[string]any{
		"items": map[string]any{"type": "array", "items": ref("AgentRolloutDeliveryV1")}, "nextCursor": map[string]any{"type": []string{"string", "null"}, "format": "uuid"},
	})
	list := waveSixBrowserOperation("List the automatic agent enrolments a device group's rollout setting started, newest first. No enrolment token is ever returned.", nil, ref("AgentRolloutDeliveryPageV1"), "200")
	list["parameters"] = []map[string]any{groupID, {"name": "cursor", "in": "query", "required": false, "schema": uuidSchema, "description": "nextCursor of the previous page."}}
	list["responses"].(map[string]any)["404"] = map[string]any{"description": "Group not found"}
	paths[deviceGroupAgentRolloutDeliveriesPath] = map[string]any{"get": list}
	retry := waveSixBrowserOperation("Start another automatic agent enrolment on one Mac now. It needs the same authority as changing the rollout setting: a person must be an Owner or Admin and confirms their sign-in in place when the server asks for it. The Mac must still qualify.", nil, ref("AgentRolloutDeliveryV1"), "202")
	retry["parameters"] = []map[string]any{{"name": "enrolmentId", "in": "path", "required": true, "schema": uuidSchema}}
	responses := retry["responses"].(map[string]any)
	responses["403"] = map[string]any{"description": "Forbidden; confirm in place if step-up is required"}
	responses["404"] = map[string]any{"description": "MDM enrolment not found"}
	responses["409"] = map[string]any{"description": "agent-rollout-in-progress: one is already running on this Mac. agent-rollout-not-eligible: the Mac does not qualify now"}
	paths[mdmAgentRolloutRetryPath] = map[string]any{"post": retry}
	addBrowserSessionPaths(document, paths)
}
