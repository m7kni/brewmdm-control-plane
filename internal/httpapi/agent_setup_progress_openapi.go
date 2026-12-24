package httpapi

import "github.com/m7kni/brewmdm-control-plane/internal/mdm/setupprogress"

func addAgentSetupProgressOpenAPI(document map[string]any) {
	security, _ := openAPIComponents(document)
	security["DeviceSessionBearer"] = map[string]any{"type": "http", "scheme": "bearer"}
	text := map[string]any{"type": "string"}
	timestamp := map[string]any{"type": "string", "format": "date-time"}
	codes := func(values []string) map[string]any { return map[string]any{"type": "string", "enum": values} }
	nullable := func(schema map[string]any) map[string]any {
		return map[string]any{"oneOf": []map[string]any{schema, {"type": "null"}}}
	}
	software := closedOpenAPIObject([]string{"name", "expectedVersion", "observedVersion"}, map[string]any{
		"name": text, "expectedVersion": nullable(text), "observedVersion": nullable(text),
	})
	task := closedOpenAPIObject([]string{"task", "state", "nextStep", "evidencedAt", "software"}, map[string]any{
		"task": codes(setupprogress.TaskNames()), "state": codes(setupprogress.States()), "nextStep": codes(setupprogress.NextSteps()),
		"evidencedAt": nullable(timestamp), "software": nullable(software),
	})
	tasks := len(setupprogress.TaskNames())
	projection := closedOpenAPIObject([]string{"readAt", "tasks"}, map[string]any{
		"readAt": timestamp, "tasks": map[string]any{"type": "array", "minItems": tasks, "maxItems": tasks, "items": task},
	})
	operation := map[string]any{
		"summary":     "Read setup progress for the Mac behind the device session",
		"description": "Requires one verified match to a current Mac enrolment. A session issued before the current Authenticate is refused. Accepts no device selector, query or body. Lists enrolment, agent, policy and software in that order, without console identifiers or reason codes.",
		"security":    []map[string]any{{"DeviceSessionBearer": []string{}}},
		"responses": map[string]any{
			"200": map[string]any{"description": "The four setup tasks", "headers": map[string]any{"Cache-Control": map[string]any{"schema": map[string]any{"const": "no-store"}}}, "content": map[string]any{"application/json": map[string]any{"schema": projection}}},
		},
	}
	addOpenAPIErrorSchemas(operation, map[string]string{"400": "invalid-request", "401": "unauthorized", "404": "not-found", "503": "unavailable"})
	document["paths"].(map[string]any)[agentSetupProgressPath] = map[string]any{"get": operation}
}
