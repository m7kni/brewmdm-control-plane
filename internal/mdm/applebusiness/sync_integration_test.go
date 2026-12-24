package applebusiness

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// One synthetic tenant, six enrolments. Only the first correlates: every
// other one shares a serial with an organisation device but misses one link
// of the chain, so a bare serial join would have matched it.
func TestSyncCorrelatesThroughOwnServerLinkageNotSerial(t *testing.T) {
	logs := captureLogs(t)
	ctx := t.Context()
	d := startOrgDatabase(t)
	f := newOrgFixture(t)
	enrolled := d.enrol(t, "SER-A", fixtureADE)       // linked, bridged: correlates
	elsewhere := d.enrol(t, "SER-B", fixtureADE)      // org device on another server
	unlisted := d.enrol(t, "SER-C", fixtureADE)       // the organisation does not list it
	manual := d.enrol(t, "SER-D", "")                 // linked, but no ADE bridge
	otherADE := d.enrol(t, "SER-E", "ADE-SERVER-OLD") // bridge on a different ADE server
	ambiguous := d.enrol(t, "SER-F", fixtureADE)      // two linked org devices share the serial
	f.set(func(f *orgFixture) {
		f.org = []string{orgDevice("dev-1", "SER-A"), orgDevice("dev-2", "SER-B"), orgDevice("dev-4", "SER-D"), orgDevice("dev-5", "SER-E"), orgDevice("dev-6", "SER-F"), orgDevice("dev-7", "SER-F")}
		f.linked = []string{"dev-1", "dev-4", "dev-5", "dev-6", "dev-7"}
		for _, id := range []string{"dev-1", "dev-2", "dev-4", "dev-5", "dev-6", "dev-7"} {
			f.detail[id] = `{"serialNumber":"x"}`
			f.lock[id] = `{"isLocked":false,"lockType":"NONE"}`
		}
		f.detail["dev-1"] = `{"serialNumber":"SER-A","isMdmMigrationCapable":true,"mdmMigrationStatus":"REQUESTED","mdmMigrationDeadlineDateTime":"2026-12-24T12:00:00Z"}`
		f.lock["dev-1"] = `{"isLocked":true,"lockType":"MDM"}`
		// The first pass is rate limited on dev-1's lock read.
		f.fail["/v1/orgDevices/dev-1/activationLockStatus"] = http.StatusTooManyRequests
	})
	c := f.client(t)
	sync, err := NewSync(c, d.pool, fixtureServerID)
	if err != nil {
		t.Fatal(err)
	}
	read, err := NewReadService(d.pool, fixtureServerID)
	if err != nil {
		t.Fatal(err)
	}
	reader := d.session(t, "auditor")
	observe := func(enrolment uuid.UUID) EnrolmentObservation {
		t.Helper()
		got, err := read.ForEnrolment(ctx, reader, enrolment)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	result, err := sync.Run(ctx)
	if !errors.Is(err, ErrRateLimited) || !result.ListingComplete || !result.LinkageComplete || result.Listed != 6 || result.Linked != 5 || result.DetailRead != 0 {
		t.Fatalf("first pass %+v %v", result, err)
	}
	// Correlated, but its lock has not been read: unknown, never unlocked.
	if got := observe(enrolled); got.State != CorrelationCorrelated || got.OrgDeviceID != "dev-1" || got.ActivationLock != nil || got.MigrationCapable != nil {
		t.Fatalf("before any detail read: %+v", got)
	}
	for name, enrolment := range map[string]uuid.UUID{"another server": elsewhere, "unlisted": unlisted, "no ADE bridge": manual, "other ADE server": otherADE, "ambiguous serial": ambiguous, "unknown enrolment": uuid.New()} {
		if got := observe(enrolment); got.State != CorrelationUnknown || got.OrgDeviceID != "" || got.ActivationLock != nil {
			t.Errorf("%s: %+v, want unknown", name, got)
		}
	}

	f.set(func(f *orgFixture) { delete(f.fail, "/v1/orgDevices/dev-1/activationLockStatus") })
	if result, err = sync.Run(ctx); err != nil || result.DetailRead != 6 {
		t.Fatalf("second pass %+v %v", result, err)
	}
	got := observe(enrolled)
	if got.State != CorrelationCorrelated || got.ActivationLock == nil || !got.ActivationLock.Locked || got.ActivationLock.Type != ActivationLockMDM ||
		got.MigrationCapable == nil || !*got.MigrationCapable || got.MigrationStatus != MigrationRequested || got.MigrationDeadline == nil || got.ProductFamily != "Mac" {
		t.Fatalf("after detail: %+v", got)
	}

	// Apple documents isLocked as optional. A valid lock resource without it
	// must not hide new migration facts or carry forward the old lock state.
	f.set(func(f *orgFixture) {
		f.detail["dev-1"] = `{"serialNumber":"SER-A","isMdmMigrationCapable":true,"mdmMigrationStatus":"STARTED","mdmMigrationDeadlineDateTime":"2026-12-26T12:00:00Z"}`
		f.lock["dev-1"] = `{}`
	})
	if result, err = sync.Run(ctx); err != nil || result.DetailRead != 6 || result.DetailFailed != 0 {
		t.Fatalf("detail pass with omitted lock state: %+v %v", result, err)
	}
	got = observe(enrolled)
	if got.State != CorrelationCorrelated || got.ActivationLock != nil || got.MigrationCapable == nil || !*got.MigrationCapable ||
		got.MigrationStatus != MigrationStarted || got.MigrationDeadline == nil || got.MigrationDeadline.Format(time.RFC3339) != "2026-12-26T12:00:00Z" || got.DetailObservedAt == nil {
		t.Fatalf("want refreshed migration facts and unknown lock: %+v", got)
	}

	// A failed linkage read keeps the last complete linkage: still correlated.
	f.set(func(f *orgFixture) {
		f.fail["/v1/mdmServers/"+fixtureServerID+"/relationships/devices"] = http.StatusInternalServerError
	})
	if result, err = sync.Run(ctx); !errors.Is(err, ErrUpstream) || result.LinkageComplete {
		t.Fatalf("failed linkage pass %+v %v", result, err)
	}
	if got := observe(enrolled); got.State != CorrelationCorrelated {
		t.Fatalf("an unfinished linkage unlinked the device: %+v", got)
	}

	// A complete linkage without dev-1 unlinks it: unknown, not unlocked.
	f.set(func(f *orgFixture) {
		delete(f.fail, "/v1/mdmServers/"+fixtureServerID+"/relationships/devices")
		f.linked = []string{"dev-4", "dev-5", "dev-6", "dev-7"}
	})
	if _, err = sync.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := observe(enrolled); got.State != CorrelationUnknown || got.ActivationLock != nil {
		t.Fatalf("a device unlinked from this server still correlates: %+v", got)
	}

	// Linked again, then released from the organisation listing: unknown.
	f.set(func(f *orgFixture) {
		f.linked = []string{"dev-1"}
		f.org = []string{orgDevice("dev-2", "SER-B")}
	})
	if _, err = sync.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := observe(enrolled); got.State != CorrelationUnknown {
		t.Fatalf("a device the organisation no longer lists still correlates: %+v", got)
	}

	if _, err := read.ForEnrolment(ctx, auth.Session{ID: uuid.NewString(), UserID: uuid.NewString(), Scope: auth.GeneralSession}, enrolled); !errors.Is(err, ErrReadForbidden) {
		t.Fatalf("a session that does not exist: %v", err)
	}
	if f.count("POST /v1/orgDeviceActivities") != 0 {
		t.Fatal("the sync wrote to Apple")
	}
	assertNoSecrets(t, "logs", logs.String(), f.secretMarkers())
	assertNoSecrets(t, "database", d.databaseText(t), f.secretMarkers())
}
