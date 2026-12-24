package httpapi

import "testing"

func TestNotificationOpenAPIOmitsDisabledRoutes(t *testing.T) {
	t.Parallel()
	document := map[string]any{"paths": map[string]any{}}
	addNotificationOpenAPI(document, nil)
	if paths := document["paths"].(map[string]any); len(paths) != 0 {
		t.Fatalf("disabled notification routes published OpenAPI paths: %#v", paths)
	}

	addNotificationOpenAPI(document, &NotificationRoutesConfig{})
	if paths := document["paths"].(map[string]any); len(paths) != 9 {
		t.Fatalf("enabled notification routes published %d paths, want 9", len(paths))
	}
}
