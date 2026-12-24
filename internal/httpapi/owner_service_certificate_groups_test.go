package httpapi

import (
	"net/http"
	"strings"
	"testing"
)

func TestOwnerServiceCertificateSaveAcceptsGroupScope(t *testing.T) {
	t.Parallel()
	fake := &serviceCertificateFake{}
	router := mountServiceCertificates(t, fake)
	base := strings.TrimSuffix(serviceCertificateBody(), "}")
	for _, tc := range []struct {
		value  string
		status int
	}{
		{`["23456789-1234-4234-8234-234567891234","34567890-1234-4234-8234-234567891234"]`, http.StatusOK},
		{`[]`, http.StatusOK},
		{`null`, http.StatusBadRequest},
		{`[null]`, http.StatusBadRequest},
		{`{}`, http.StatusBadRequest},
	} {
		resp := serveBaseline(router, serviceCertificateRequest(http.MethodPut, "/api/v1/mdm/service-certificates/lab-network", base+`,"groupIds":`+tc.value+`}`))
		if resp.Code != tc.status {
			t.Fatalf("group scope %s: status %d, want %d", tc.value, resp.Code, tc.status)
		}
		assertNoServiceCertificateCanary(t, "group scope response", resp.Body.String())
	}
	if len(fake.saved) != 2 {
		t.Fatalf("group saves reached service %d times, want 2", len(fake.saved))
	}
}
