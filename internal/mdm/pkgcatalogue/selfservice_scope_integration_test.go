package pkgcatalogue_test

import (
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

// A device record reads only its own Mac's requests, by the agent device or
// the MDM enrolment (#1573).
func TestSelfServiceRequestsReadForOneMac(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	first, second := f.mac(t, 8191), f.mac(t, 8191)
	firstToken, firstDevice := f.agentMac(t, first)
	secondToken, _ := f.agentMac(t, second)
	offer := f.offer(t, f.groupOf(t, first, second), pkgcatalogue.ApprovalRequired)
	mine, _ := f.submit(t, firstToken, offer, "first")
	theirs, _ := f.submit(t, secondToken, offer, "second")

	for _, tc := range []struct {
		name  string
		scope pkgcatalogue.SelfServiceRequestScope
		want  []string
	}{
		{"every Mac", pkgcatalogue.SelfServiceRequestScope{}, []string{theirs.ID, mine.ID}},
		{"one agent device", pkgcatalogue.SelfServiceRequestScope{DeviceID: firstDevice}, []string{mine.ID}},
		{"one enrolment", pkgcatalogue.SelfServiceRequestScope{EnrolmentID: second}, []string{theirs.ID}},
		{"an unknown Mac", pkgcatalogue.SelfServiceRequestScope{DeviceID: uuid.New()}, nil},
	} {
		page, err := f.service.ReadSelfServiceRequests(f.ctx, f.auditor, tc.scope, "")
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		var got []string
		for _, request := range page.Items {
			got = append(got, request.ID)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s = %v, want %v", tc.name, got, tc.want)
		}
	}
}
