package pkgcatalogue_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher"
)

func (f rolloutFixture) deviceStatus(t *testing.T, e uuid.UUID) thirdpartypatcher.DeviceStatus {
	t.Helper()
	var status thirdpartypatcher.DeviceStatus
	f.consoleRead(t, "/api/v1/mdm/enrolments/"+e.String()+"/app-auto-patch", http.StatusOK, &status)
	if status.EnrolmentID != e.String() || status.Titles == nil {
		t.Fatalf("status = %+v, want the Mac's own with a title list", status)
	}
	return status
}

// The device record follows a title from its start to its withdrawal. A Mac the
// rollout has not visited says nothing of what is installed.
func TestDeviceRecordFollowsAppAutoPatch(t *testing.T) {
	t.Parallel()
	// newTitleReport dates the reporting scope to before the title's claim. Here
	// the server's own times count: a report belongs to the claim it follows.
	m := newTitleMac(t, "2.0")
	m.activate(t)
	r := &titleReport{titleMac: m, agent: m.appReportingRouter(t, reportingOrigin)}
	r.scope = getAppScopes(t, r.agent, m.device, 1)[0]
	r.now = uint64(r.scope.IssuedAt) // #nosec G115 -- the server's own Unix second.
	want := func(when, title string, reported *time.Time) thirdpartypatcher.DeviceStatus {
		t.Helper()
		got := r.deviceStatus(t, r.e)
		var state string
		if len(got.Titles) == 1 && got.Titles[0].DisplayName == "Fixture Title" && got.Titles[0].ItemID == r.scope.ItemID.String() {
			state = got.Titles[0].State
		}
		same := reported == nil && got.LastReportAt == nil || reported != nil && got.LastReportAt != nil && got.LastReportAt.Equal(*reported)
		if len(got.Titles) > 1 || state != title || !same {
			t.Fatalf("%s: titles %+v, last report %v; want %q and %v", when, got.Titles, got.LastReportAt, title, reported)
		}
		return got
	}
	started := want("before any report", "active", nil)
	if started.ObservedInstallation != "managed" || started.InstalledBuild != "160" || started.InstalledRelease != "4.1.0" || started.RolloutState != "eligible" {
		t.Fatalf("a started title's Mac = %+v", started)
	}
	r.send(t, 0, r.detected(0), http.StatusNoContent)
	reported := time.Unix(int64(r.now), 0) // #nosec G115 -- the server's own Unix second.
	want("after a report", "active", &reported)
	// An old report still says when the Mac last reported.
	r.exec(t, `UPDATE mdm_app_reporting SET sampled_at=sampled_at-interval '2 hours',observed_at=observed_at-interval '2 hours' WHERE scope_id=$1`, r.scope.ScopeID)
	old := reported.Add(-2 * time.Hour)
	want("once the report is old", "active", &old)

	r.withdraw(t, r.assignment)
	r.tick(t)
	if got := want("while the title stops", "stopping", &old); got.State != "unassigned" || got.RolloutState != "withdrawal-pending" {
		t.Fatalf("a Mac being withdrawn = %+v", got)
	}
	// A report asked for under an earlier claim says nothing of this one.
	r.exec(t, `UPDATE mdm_app_reporting SET issued_at=c.claimed_at-interval '1 second' FROM third_party_patcher_enrolment_title_claims c
 WHERE scope_id=$1 AND c.enrolment_id=$2`, r.scope.ScopeID, r.e)
	want("with an earlier claim's report", "stopping", nil)
	r.poll(t)
	r.tick(t)
	if got := want("after the title stopped", "", nil); got.RolloutState != "withdrawal-pending" || got.RolloutReason != pkgcatalogue.RolloutPatcherInstalled || got.InstalledBuild != "160" {
		t.Fatalf("a Mac waiting for the app to go = %+v", got)
	}

	other := r.mac(t, 8191)
	if got := r.deviceStatus(t, other); got.State != "unassigned" || got.RolloutState != "" || got.ObservedInstallation != "" || got.InstalledBuild != "" || got.InstalledRelease != "" || got.LastReportAt != nil || len(got.Titles) != 0 {
		t.Fatalf("a Mac that was never visited = %+v, want nothing known", got)
	}
	var refused struct{ Error string }
	r.consoleRead(t, "/api/v1/mdm/enrolments/"+uuid.NewString()+"/app-auto-patch", http.StatusNotFound, &refused)
}
