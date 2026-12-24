package httpapi

func addNotificationOpenAPI(document map[string]any, config *NotificationRoutesConfig) {
	if config == nil {
		return
	}
	paths := make(map[string]any)
	paths["/api/v1/notifications/events"] = map[string]any{"get": map[string]any{"summary": "List the closed notification event catalogue", "responses": map[string]any{"200": map[string]any{"description": "OK"}, "403": map[string]any{"description": "Forbidden"}}}}
	paths["/api/v1/notifications/sinks"] = map[string]any{
		"get":  map[string]any{"summary": "List notification sinks with delivery health", "responses": map[string]any{"200": map[string]any{"description": "OK"}}},
		"post": map[string]any{"summary": "Create a sealed notification sink (with one or more recipients for email)", "responses": map[string]any{"201": map[string]any{"description": "Created"}, "400": map[string]any{"description": "Bad Request"}}},
	}
	paths["/api/v1/notifications/sinks/{sinkId}"] = withUUIDPath(map[string]any{
		"put":    map[string]any{"summary": "Replace a notification sink destination", "responses": map[string]any{"200": map[string]any{"description": "Updated"}}},
		"delete": map[string]any{"summary": "Delete a notification sink and its subscriptions", "responses": map[string]any{"204": map[string]any{"description": "Deleted"}}},
	}, "sinkId")
	paths["/api/v1/notifications/sinks/{sinkId}/test"] = withUUIDPath(map[string]any{"post": map[string]any{"summary": "Send a test delivery to a notification sink", "responses": map[string]any{"200": map[string]any{"description": "Delivery result"}}}}, "sinkId")
	paths["/api/v1/notifications/sinks/{sinkId}/resume"] = withUUIDPath(map[string]any{"post": map[string]any{"summary": "Resume a paused notification sink", "responses": map[string]any{"200": map[string]any{"description": "Resumed"}, "400": map[string]any{"description": "Bad Request"}, "403": map[string]any{"description": "Forbidden"}}}}, "sinkId")
	paths["/api/v1/notifications/event-records/{recordId}"] = withUUIDPath(map[string]any{"get": map[string]any{"summary": "Read what one published notification event is about", "responses": map[string]any{"200": map[string]any{"description": "OK"}, "400": map[string]any{"description": "Unknown record"}, "403": map[string]any{"description": "Forbidden"}}}}, "recordId")
	paths["/api/v1/notifications/subscriptions"] = map[string]any{
		"get":  map[string]any{"summary": "List notification subscriptions", "responses": map[string]any{"200": map[string]any{"description": "OK"}}},
		"post": map[string]any{"summary": "Subscribe a sink to one closed event, optionally limited to device groups", "responses": map[string]any{"201": map[string]any{"description": "Created"}, "400": map[string]any{"description": "Bad Request"}}},
	}
	paths["/api/v1/notifications/subscriptions/batch"] = map[string]any{
		"post": map[string]any{"summary": "Subscribe a sink to several closed events in one transaction, optionally limited to device groups", "responses": map[string]any{"201": map[string]any{"description": "Created"}, "400": map[string]any{"description": "Bad Request"}}},
	}
	paths["/api/v1/notifications/subscriptions/{subscriptionId}"] = withUUIDPath(map[string]any{"delete": map[string]any{"summary": "Delete a notification subscription", "responses": map[string]any{"204": map[string]any{"description": "Deleted"}}}}, "subscriptionId")
	addBrowserSessionPaths(document, paths)
}
