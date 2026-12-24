package httpapi

import "testing"

func TestRuntimeSurfaceStatusOpenAPIAssembles(t *testing.T) {
	t.Parallel()
	document := newOpenAPITestDocument()
	addRuntimeSurfaceStatusOpenAPI(document)

	paths := document["paths"].(map[string]any)
	methods, ok := paths["/agent/v1/runtime-surface-status"].(map[string]any)
	if !ok || methods["post"] == nil {
		t.Fatal("runtime-surface status POST must be published")
	}
	_, schemas := openAPIComponents(document)
	if schemas["RuntimeSurfaceStatusV1"] == nil {
		t.Fatal("runtime-surface status request schema must be published")
	}
}
