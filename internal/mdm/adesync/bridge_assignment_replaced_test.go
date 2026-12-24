package adesync

import (
	"errors"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
)

// replacedProfileSync is one committed incremental sync page after the
// assignment, the way Apple's device sync reports a replaced profile: the
// retained observation history is what the assignment predicate witnesses.
type replacedProfileSync struct {
	f    *intentFixture
	tick int
}

func (r *replacedProfileSync) page(t *testing.T, devices ...ade.Device) {
	t.Helper()
	r.tick++
	tx, err := r.f.store.BeginSync(r.f.ctx, r.f.binding)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close(r.f.ctx)
	until := fixtureNow.Add(time.Duration(r.tick) * time.Hour)
	if err = tx.Apply(r.f.ctx, devices, until); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(r.f.ctx, Cursor{"INCREMENTAL", until}); err != nil {
		t.Fatal(err)
	}
}

func (r *replacedProfileSync) device(serial, profile string, status ade.ProfileStatus) ade.Device {
	return ade.Device{SerialNumber: serial, ProfileUUID: &profile, ProfileStatus: &status}
}

func (r *replacedProfileSync) read(t *testing.T, want bool, label string) {
	t.Helper()
	for _, reader := range bridgeAssignmentReaders {
		tx, err := r.f.h.ApplicationPool().Begin(r.f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, err = reader.read(r.f.ctx, tx, r.f.binding, "A", "profile")
		_ = tx.Rollback(r.f.ctx)
		if want && err != nil {
			t.Fatalf("%s (%s): assignment refused: %v", label, reader.name, err)
		}
		if !want && !errors.Is(err, ErrBridgeAssignmentUnproven) {
			t.Fatalf("%s (%s): contradicted assignment admitted or misclassified: %v", label, reader.name, err)
		}
	}
}

// BMC-0556: after brewmdm assigns a new profile, Apple's device sync reports the
// previously assigned profile as removed. That is the replaced profile
// leaving, not evidence against the new assignment.
func TestBridgeAssignmentReplacedProfileRemovalDoesNotContradict(t *testing.T) {
	t.Parallel()
	f := newIntentFixture(t)
	r := &replacedProfileSync{f: f}
	// The stage sequence: the old profile's removal observed twice after the
	// assignment (its device projection is then not the new profile), then a
	// page carrying both the removal and the new profile assigned, then the new
	// profile assigned alone.
	r.page(t, r.device("A", "old", "removed"))
	r.read(t, false, "projection is the removed old profile")
	r.page(t, r.device("A", "old", "removed"))
	r.page(t, r.device("A", "old", "removed"), r.device("A", "profile", "assigned"))
	r.read(t, true, "removal and new assignment in one page")
	r.page(t, r.device("A", "profile", "assigned"))
	r.read(t, true, "new profile assigned alone")
	r.page(t, r.device("A", "profile", "pushed"))
	r.read(t, true, "new profile pushed")
}

func TestBridgeAssignmentStillRefusesRealContradictions(t *testing.T) {
	t.Parallel()
	assigned := func(r *replacedProfileSync, t *testing.T) { r.page(t, r.device("A", "profile", "assigned")) }
	for _, test := range []struct {
		name string
		do   func(*replacedProfileSync, *testing.T)
	}{
		{"assigned-profile-removed", func(r *replacedProfileSync, t *testing.T) { r.page(t, r.device("A", "profile", "removed")) }},
		{"assigned-profile-empty", func(r *replacedProfileSync, t *testing.T) { r.page(t, r.device("A", "profile", "empty")) }},
		{"assigned-profile-no-status", func(r *replacedProfileSync, t *testing.T) {
			r.page(t, ade.Device{SerialNumber: "A", ProfileUUID: ptr("profile")})
		}},
		{"different-profile-assigned", func(r *replacedProfileSync, t *testing.T) { r.page(t, r.device("A", "other", "assigned")) }},
		{"different-profile-pushed", func(r *replacedProfileSync, t *testing.T) { r.page(t, r.device("A", "other", "pushed")) }},
		{"different-profile-empty", func(r *replacedProfileSync, t *testing.T) { r.page(t, r.device("A", "other", "empty")) }},
		{"different-profile-no-status", func(r *replacedProfileSync, t *testing.T) {
			r.page(t, ade.Device{SerialNumber: "A", ProfileUUID: ptr("other")})
		}},
		{"no-profile-no-status", func(r *replacedProfileSync, t *testing.T) { r.page(t, ade.Device{SerialNumber: "A"}) }},
		{"no-profile-removed", func(r *replacedProfileSync, t *testing.T) {
			r.page(t, ade.Device{SerialNumber: "A", ProfileStatus: statusPtr("removed")})
		}},
		{"device-deleted", func(r *replacedProfileSync, t *testing.T) {
			op, date := ade.OperationType("deleted"), fixtureNow.Add(time.Duration(r.tick+1)*time.Hour)
			r.page(t, ade.Device{SerialNumber: "A", OpType: &op, OpDate: &date})
		}},
		{"removal-then-other-assigned", func(r *replacedProfileSync, t *testing.T) {
			r.page(t, r.device("A", "old", "removed"), r.device("A", "other", "assigned"))
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newIntentFixture(t)
			r := &replacedProfileSync{f: f}
			test.do(r, t)
			// Restoring the projection with a later matching page does not erase
			// the retained contradiction.
			assigned(r, t)
			r.read(t, false, "after the contradicting observation and a restored projection")
		})
	}
}

func ptr(s string) *string                  { return &s }
func statusPtr(s string) *ade.ProfileStatus { v := ade.ProfileStatus(s); return &v }
