package httpapi

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

// An administrator reads why a package request conflicts. The Mac's own answer
// keeps the general cause, which names nothing about another person's request.
func TestPackageConflictNamesItsReasonToAdministratorsOnly(t *testing.T) {
	t.Parallel()
	conflict := &pkgcatalogue.ConflictError{Reason: "The Mac already has a newer version of this app."}
	admin, device := httptest.NewRecorder(), httptest.NewRecorder()
	mdmPackageCatalogueRoutes{}.failure(admin, conflict)
	writeAgentManagedItemsFailure(device, conflict)
	if admin.Code != 409 || !strings.Contains(admin.Body.String(), `"cause":"`+conflict.Reason+`"`) || !strings.Contains(admin.Body.String(), `"error":"invalid-state"`) {
		t.Fatalf("administrator answer = %d %s", admin.Code, admin.Body)
	}
	if device.Code != 409 || !strings.Contains(device.Body.String(), `"cause":"The request conflicts with current state."`) {
		t.Fatalf("device answer = %d %s", device.Code, device.Body)
	}
}
