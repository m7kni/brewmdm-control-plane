package httpapi

import (
	"fmt"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/setupprogress"
)

// addMDMSetupProgressOpenAPI documents the setup progress reads from the
// service's own closed vocabularies.
func addMDMSetupProgressOpenAPI(document map[string]any) {
	limits, err := setupprogress.LimitsV1()
	if err != nil {
		panic(err)
	}
	_, schemas := openAPIComponents(document)
	paths := document["paths"].(map[string]any)
	text := map[string]any{"type": "string"}
	identifier := map[string]any{"type": "string", "format": "uuid"}
	timestamp := map[string]any{"type": "string", "format": "date-time"}
	count := map[string]any{"type": "integer", "minimum": 0, "maximum": limits.RequiredItems}
	boolean := map[string]any{"type": "boolean"}
	codes := func(values []string) map[string]any { return map[string]any{"type": "string", "enum": values} }
	nullable := func(schema map[string]any) map[string]any {
		return map[string]any{"oneOf": []map[string]any{schema, {"type": "null"}}}
	}
	software := closedOpenAPIObject([]string{"name", "bundleIdentifier", "expectedVersion", "observedVersion", "required", "observed", "truncated"}, map[string]any{
		"name": text, "bundleIdentifier": text, "expectedVersion": nullable(text), "observedVersion": nullable(text), "required": count, "observed": count, "truncated": boolean,
	})
	task := closedOpenAPIObject([]string{"task", "state", "reason", "nextStep", "evidencedAt", "source", "software"}, map[string]any{
		"task": codes(setupprogress.TaskNames()), "state": codes(setupprogress.States()), "reason": codes(setupprogress.Reasons()), "nextStep": codes(setupprogress.NextSteps()),
		"evidencedAt": nullable(timestamp), "source": nullable(codes(setupprogress.Sources())), "software": nullable(software),
	})
	tasks := len(setupprogress.TaskNames())
	steps := len(appinstall.SequenceSteps())
	sequenceStep := closedOpenAPIObject([]string{"step", "state", "reason", "requestedVersion", "installedVersion", "requestedAt", "observedAt"}, map[string]any{
		"step": codes(appinstall.SequenceSteps()), "state": codes(appinstall.SequenceStates()), "reason": nullable(codes(appinstall.SequenceReasons())),
		"requestedVersion": nullable(text), "installedVersion": nullable(text), "requestedAt": nullable(timestamp), "observedAt": nullable(timestamp),
	})
	schemas["MDMSetupProgress"] = closedOpenAPIObject([]string{"enrolmentId", "generation", "generationStartedAt", "readAt", "lastContactAt", "agentLastContactAt", "agentRequired", "tasks", "homebrewSequence"}, map[string]any{
		"enrolmentId": identifier, "generation": nullable(identifier), "generationStartedAt": nullable(timestamp), "readAt": timestamp, "lastContactAt": timestamp,
		"agentLastContactAt": nullable(timestamp), "agentRequired": boolean, "tasks": map[string]any{"type": "array", "minItems": tasks, "maxItems": tasks, "items": task},
		"homebrewSequence": nullable(map[string]any{"type": "array", "minItems": steps, "maxItems": steps, "items": sequenceStep, "description": "The fresh-Mac sequence in this generation, in order: the preparation package, Homebrew, then the agent. A later step is held until the Mac reports the step before it installed; reason says what it waits for. Null when neither the preparation package nor Homebrew was asked for in this generation."}),
	})
	description := fmt.Sprintf("Requires fleet.read reauthorized in the read snapshot. Always lists four tasks in order: enrolment, agent, policy and software. Nothing is stored for this read: each state comes from evidence of the device channel's current authentication generation, so a wiped Mac starts again and evidence from before the wipe completes nothing. There is no overall verdict, and enrolment alone completes no other task. The agent task is not-required unless the Mac is matched with an agent or an agent package was requested for it. The policy task on an MDM-only Mac uses the first profile install the Mac acknowledged or declaration it reported valid. A match, endpoint liveness and package delivery do not establish authenticated agent contact for this enrolment and generation. Unproven contact is unknown without a time or source. Agent policy acknowledgement requires its own generation-bound evidence; otherwise it is unknown. The software task reports the least advanced required item: a catalogue item assigned to the Mac, or, where none is assigned, a one-off signed package delivered to it (source delivery). Self-service packages are never required. A queued, sent or acknowledged install is waiting; only an observed version is done, and that is the expected version or, for a catalogue item, a newer one. failed means the Mac or the server refused it, expired means its time ran out, and no-contact means the task has waited %d seconds on a device that has not been in contact in that time. evidencedAt is when the reported evidence was made, null when there is none. required and observed count the evaluated items, at most %d, and truncated says more are required. Query, body, Content-Type, Content-Encoding and Idempotency-Key are refused.", int64(limits.NoContact.Seconds()), limits.RequiredItems)
	for _, route := range []struct{ path, parameter, summary string }{
		{mdmEnrolmentSetupPath, "enrolmentId", "Read the setup tasks of a Mac's device enrolment"},
		{mdmDeviceSetupPath, "deviceId", "Read the setup tasks of the Mac enrolment an agent device is matched with"},
	} {
		operation := map[string]any{
			"summary":     route.summary,
			"description": description,
			"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
			"parameters": []map[string]any{
				{"name": route.parameter, "in": "path", "required": true, "schema": identifier},
				{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": text},
				{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
				{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
			},
			"responses": map[string]any{
				"200": map[string]any{"description": "The four setup tasks", "headers": map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}}, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/MDMSetupProgress"}}}},
				"400": map[string]any{"description": "Invalid request"}, "401": map[string]any{"description": "Unauthenticated"}, "403": map[string]any{"description": "Forbidden"},
				"404": map[string]any{"description": "No such Mac enrolment or no unique agent-to-Mac match"}, "503": map[string]any{"description": "Unavailable or over budget"},
			},
		}
		addOpenAPIErrorSchemas(operation, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "404": "not-found", "503": "unavailable"})
		paths[route.path] = map[string]any{"get": operation}
	}
}
