package httpapi

import (
	"fmt"
	"maps"
	"net/http"
	"slices"

	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
)

func addManagedScriptOpenAPI(document map[string]any, owner *ManagedScriptRoutesConfig, agent *AgentManagedScriptRoutesConfig) {
	response := func(summary string, codes ...string) map[string]any {
		responses := map[string]any{}
		for _, code := range codes {
			responses[code] = map[string]any{"description": http.StatusText(statusCodeFromOpenAPIKey(code))}
		}
		return map[string]any{"summary": summary, "responses": responses}
	}
	body := func(operation map[string]any, required ...string) map[string]any {
		schema := map[string]any{"type": "object", "additionalProperties": false}
		if len(required) > 0 {
			schema["required"] = required
		}
		operation["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
		return operation
	}
	if owner != nil {
		paths := make(map[string]any)
		limits := managedscript.Limits()
		library, requests, history, scheduled := scriptResultSchemas(document)
		ownerOperation := func(summary, code string, schema map[string]any, errors ...string) map[string]any {
			op := response(summary, append([]string{code, "400", "401", "403", "409", "503"}, errors...)...)
			op["responses"].(map[string]any)["429"] = apiTokenRateLimitResponse()
			if schema != nil {
				success := op["responses"].(map[string]any)[code].(map[string]any)
				success["content"] = map[string]any{"application/json": map[string]any{"schema": schema}}
			}
			return op
		}
		pathID := func(name string) map[string]any {
			return map[string]any{"in": "path", "name": name, "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}
		}
		byScript := func(op map[string]any) map[string]any {
			op["parameters"] = []any{pathID("scriptId")}
			return op
		}
		draftBody := func(operation map[string]any, create bool) map[string]any {
			required := []string{"interpreter", "executionContext", "body", "timeoutMilliseconds", "outputBytesPerStream"}
			properties := map[string]any{
				"interpreter":          map[string]any{"type": "string", "enum": []string{"zsh", "bash", "python3"}},
				"executionContext":     map[string]any{"type": "string", "enum": []string{managedscript.ContextRoot, managedscript.ContextSignedInUser}, "description": "Who the script runs as. Root can change anything on the Mac. A script for signed-in-user waits until someone is signed in, and that person cannot change it but can stop it or alter its output, so its result is not proof. It is part of the revision, and each revision needs its own approval, for a group or for one Run now. A revision that names a retired context stays readable and runs nowhere."},
				"body":                 map[string]any{"type": "string", "minLength": 1, "description": fmt.Sprintf("At most %d bytes of UTF-8, with no byte order mark.", limits.Protocol.BodyBytes)},
				"timeoutMilliseconds":  map[string]any{"type": "integer", "minimum": 1, "maximum": limits.Protocol.TimeoutMillisecondsMaximum},
				"outputBytesPerStream": map[string]any{"type": "integer", "minimum": 1, "maximum": limits.Protocol.OutputBytesPerStreamMaximum},
				"parameters": map[string]any{"type": "array", "maxItems": limits.Parameters, "description": "Non-secret values the script reads as environment variables. The server never edits the body, so the script must quote each variable it uses. A name starts PARAM_, and a name that looks secret is refused.", "items": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"name"}, "properties": map[string]any{
					"name":   map[string]any{"type": "string"},
					"value":  map[string]any{"type": "string", "description": "The typed value. Leave it out when source is set."},
					"source": map[string]any{"type": "string", "enum": managedscript.ParameterSources(), "description": "Takes the value from the Mac instead: its name, its serial number or its assigned user's email address. The server fills it in when it signs the script for that Mac, and history keeps the source, not the value. The variable is empty on a Mac without the value, or with one that is too long or has control characters, and the script still runs."},
				}}},
			}
			if create {
				required = append([]string{"name"}, required...)
				properties["name"] = map[string]any{"type": "string"}
				properties["description"] = map[string]any{"type": "string"}
			}
			schema := map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
			operation["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
			return operation
		}
		paths["/api/v1/scripts"] = map[string]any{
			"get":  ownerOperation("List the script library with each script's latest revision, assignment count and whether that revision is approved (latestRevisionApproved)", "200", library),
			"post": draftBody(ownerOperation("Create a script and its first immutable revision, up to the request bound in the managed script limits", "201", nil), true),
		}
		paths["/api/v1/scripts/{scriptId}"] = map[string]any{"get": byScript(ownerOperation("Read a script with its revisions, live assignments and any most recent publish-ended assignments (previousAssignments)", "200", nil, "404"))}
		paths["/api/v1/scripts/{scriptId}/revisions"] = map[string]any{"post": draftBody(byScript(ownerOperation("Add an immutable revision and clear the script's assignments, because approval never carries over; previousAssignments holds the ended batch for review", "201", nil, "404")), false)}
		paths["/api/v1/scripts/{scriptId}/archive"] = map[string]any{"post": body(byScript(ownerOperation("Archive a script so that it is no longer delivered", "204", nil, "404")))}
		assignments := byScript(ownerOperation("Replace group assignments. Set approvedRevision to the current revision on each one. Any other revision is refused.", "200", nil, "404"))
		assignments["x-maxItems"] = limits.AssignmentGroups
		assignments["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{
			"type": "object", "additionalProperties": false, "required": []string{"assignments"}, "properties": map[string]any{
				"assignments": map[string]any{"type": "array", "maxItems": limits.AssignmentGroups, "items": map[string]any{
					"type": "object", "additionalProperties": false, "required": []string{"groupId", "frequency", "approvedRevision"}, "properties": map[string]any{
						"groupId": map[string]any{"type": "string", "format": "uuid"}, "frequency": map[string]any{"type": "string", "enum": []string{"once", "recurring", "on-demand"}},
						"intervalSeconds": map[string]any{"type": "integer", "minimum": 0, "maximum": limits.Protocol.IntervalSecondsMaximum}, "retryCount": map[string]any{"type": "integer", "minimum": 0, "maximum": limits.RetryCountMaximum},
						"approvedRevision": map[string]any{"type": "integer", "minimum": 1},
					},
				}},
			},
		}}}}
		paths["/api/v1/scripts/{scriptId}/assignments"] = map[string]any{"put": assignments}
		runNow := byScript(ownerOperation("Run now or schedule a future one-off run on one device or a selection of devices. Set approvedRevision to the current revision. "+
			"For each target device, you need one role assignment that covers it and grants both fleet.read and scripts.run. "+
			"A live script assignment approving this revision counts even if it targets a different group. "+
			"Without a live approval, you need one fleet-wide role assignment granting fleet.read, scripts.run and scripts.manage to approve the revision for this request alone. "+
			"When startsAt is set to a future timestamp, the Mac cannot receive the run before startsAt, expiry is counted from startsAt, and the request never joins another run. "+
			"The request returns 403 if you lack the required rights. A request with agentUpdateNeeded reaches a Mac only once its agent is updated.", "201", requests, "404"))
		runNow["x-maxItems"] = limits.RunNowDevices
		runNow["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{
			"type": "object", "additionalProperties": false, "required": []string{"deviceIds", "approvedRevision"}, "properties": map[string]any{
				"deviceIds":        map[string]any{"type": "array", "minItems": 1, "maxItems": limits.RunNowDevices, "uniqueItems": true, "items": map[string]any{"type": "string", "format": "uuid"}},
				"approvedRevision": map[string]any{"type": "integer", "minimum": 1},
				"startsAt":         map[string]any{"type": []string{"string", "null"}, "format": "date-time", "description": "Optional future start time. Leave out or set null to queue an immediate run."},
			},
		}}}}
		queryParameter := func(name, description string, schema map[string]any) map[string]any {
			return map[string]any{"name": name, "in": "query", "description": description, "schema": schema}
		}
		runHistory := func(name, summary string, errors ...string) map[string]any {
			operation := ownerOperation(summary, "200", history, errors...)
			operation["parameters"] = []any{
				pathID(name),
				queryParameter("failed", "Keep only failed runs when true", map[string]any{"type": "boolean"}),
				queryParameter("limit", "Maximum rows in this page", map[string]any{"type": "integer", "minimum": 1, "maximum": limits.PageSize, "default": limits.PageSize}),
				queryParameter("before", "Exclusive receivedAt cutoff alone; with both boundary IDs, continue after that row in receivedAt descending, runId ascending, deviceId ascending order", map[string]any{"type": "string", "format": "date-time"}),
				queryParameter("beforeRunId", "Run ID of the last row; requires before and beforeDeviceId", map[string]any{"type": "string", "format": "uuid"}),
				queryParameter("beforeDeviceId", "Device ID of the last row; requires before and beforeRunId, and must match the path device when listing by device", map[string]any{"type": "string", "format": "uuid"}),
			}
			return operation
		}
		paths["/api/v1/scripts/{scriptId}/runs"] = map[string]any{
			"get":  runHistory("scriptId", "Read a script's recorded runs. The first unfiltered page includes Macs waiting for sign-in (waitingForUser) and recent Run now withdrawals (closedRequests). Set failed=true to keep only failures", "404"),
			"post": runNow,
		}
		scheduledList := ownerOperation("List pending scheduled one-off runs for a script, ordered by startsAt ascending, id ascending, excluding runs already handed out, completed or expired", "200", scheduled, "404")
		scheduledList["parameters"] = []any{
			pathID("scriptId"),
			queryParameter("limit", "Maximum rows in this page", map[string]any{"type": "integer", "minimum": 1, "maximum": limits.PageSize, "default": limits.PageSize}),
			queryParameter("after", "Start time of the last row; requires afterId", map[string]any{"type": "string", "format": "date-time"}),
			queryParameter("afterId", "Request ID of the last row; requires after", map[string]any{"type": "string", "format": "uuid"}),
		}
		paths["/api/v1/scripts/{scriptId}/scheduled-runs"] = map[string]any{"get": scheduledList}
		cancelScheduled := body(ownerOperation("Cancel one pending scheduled one-off run before handoff. Returns 409 if already handed out, completed or expired.", "204", nil, "404"))
		cancelScheduled["parameters"] = []any{pathID("scriptId"), pathID("requestId")}
		paths["/api/v1/scripts/{scriptId}/scheduled-runs/{requestId}/cancel"] = map[string]any{"post": cancelScheduled}
		paths["/api/v1/devices/{deviceId}/script-runs"] = map[string]any{"get": runHistory("deviceId", "Read a device's recorded script runs. The first unfiltered page includes scripts waiting for sign-in (waitingForUser) and recent Run now withdrawals (closedRequests). Set failed=true to keep only failures", "404")}
		addBrowserSessionPaths(document, paths)
	}
	if agent != nil {
		paths := document["paths"].(map[string]any)
		paths[agentManagedScriptResultsPath] = map[string]any{"post": body(response("Accept one bounded script run record matched to an issued policy entry", "200", "400", "401", "405", "409", "413", "503"))}
	}
}

func scriptResultSchemas(document map[string]any) (library, requests, history, scheduled map[string]any) {
	_, schemas := openAPIComponents(document)
	text := map[string]any{"type": "string"}
	id := map[string]any{"type": "string", "format": "uuid"}
	when := map[string]any{"type": "string", "format": "date-time"}
	optionalWhen := map[string]any{"type": []string{"string", "null"}, "format": "date-time"}
	number := map[string]any{"type": "integer"}
	flag := map[string]any{"type": "boolean"}
	list := func(item any) map[string]any { return map[string]any{"type": "array", "items": item} }
	// These projections always include every field, even when a value is null.
	record := func(fields map[string]any) map[string]any {
		return closedOpenAPIObject(slices.Sorted(maps.Keys(fields)), fields)
	}
	summary := map[string]any{
		"id": id, "name": text, "description": text, "latestRevision": number, "latestRevisionApproved": flag,
		"interpreter": text, "executionContext": text, "createdAt": when,
		"archivedAt":  optionalWhen,
		"assignments": number, "runs": number, "failedRuns": number,
	}
	library = record(map[string]any{"items": list(record(summary))})
	requests = record(map[string]any{"requests": list(record(map[string]any{
		"id": id, "deviceId": id, "scriptRevision": number, "startsAt": optionalWhen, "expiresAt": when, "agentUpdateNeeded": flag,
	}))})
	scheduled = record(map[string]any{"items": list(record(map[string]any{
		"id": id, "deviceId": id, "deviceName": text, "scriptId": id, "scriptName": text, "scriptRevision": number,
		"requestedAt": when, "startsAt": when, "expiresAt": when,
	}))})
	stream := record(map[string]any{"text": text, "truncated": flag})
	stream["type"] = []string{"object", "null"}
	optionalNumber := map[string]any{"type": []string{"integer", "null"}}
	optionalText := map[string]any{"type": []string{"string", "null"}}
	run := record(map[string]any{
		"runId": id, "deviceId": id, "deviceName": text, "scriptId": id, "scriptName": text, "scriptRevision": number,
		"trigger": text, "runAs": optionalText, "startedAt": when, "endedAt": when, "durationMilliseconds": number,
		"outcome": text, "exitCode": optionalNumber, "signal": optionalNumber, "refusalReason": optionalText,
		"failed": flag, "mayStillBeRunning": flag, "stdout": stream, "stderr": stream, "receivedAt": when,
	})
	waiting := list(record(map[string]any{
		"deviceId": id, "deviceName": text, "scriptId": id, "scriptName": text, "scriptRevision": number, "trigger": text, "reportedAt": when,
	}))
	closed := list(record(map[string]any{
		"id": id, "deviceId": id, "deviceName": text, "scriptId": id, "scriptName": text, "scriptRevision": number, "closedAt": when, "closedReason": text,
	}))
	closed["type"] = []string{"array", "null"}
	schemas["ManagedScriptHistory"] = record(map[string]any{"items": list(run), "waitingForUser": waiting, "closedRequests": closed})
	history = map[string]any{"$ref": "#/components/schemas/ManagedScriptHistory"}
	return library, requests, history, scheduled
}
