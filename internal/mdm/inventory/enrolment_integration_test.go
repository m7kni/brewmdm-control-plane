package inventory

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The first-token producer skips a target the generated support refuses, but
// a generated-metadata fault on an admitted target fails its transaction
// instead of silently dropping every enrolment's query.
func TestEnqueueEnrolmentInformationSkipsRefusalsAndFailsOnMetadataFaults(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	seed := func(t *testing.T, channel, version string) uuid.UUID {
		t.Helper()
		id := uuid.New()
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES($1,'ios','iPhone','iOS',$2)`, channel, version); err != nil {
			t.Fatal(err)
		}
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex) VALUES($1,$2,$2,'device',true,1,'topic','magic','aa')`, id, channel); err != nil {
			t.Fatal(err)
		}
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	// Each run is its own transaction, rolled back, so nothing it queued leaks.
	run := func(t *testing.T, id uuid.UUID) (int, error) {
		t.Helper()
		tx, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		produced := EnqueueEnrolmentInformation(ctx, tx, id, time.Now())
		var queued int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='DeviceInformation'`, id).Scan(&queued); err != nil {
			t.Fatal(err)
		}
		return queued, produced
	}
	t.Run("admitted-target-queues", func(t *testing.T) {
		if queued, err := run(t, seed(t, "admitted-iphone", "27.0")); err != nil || queued != 1 {
			t.Fatalf("admitted target queued=%d err=%v", queued, err)
		}
	})
	t.Run("refused-target-skips", func(t *testing.T) {
		id := seed(t, "refused-iphone", "3.0")
		target, err := validationtarget.Read(ctx, mdmdb.New(h.ApplicationPool()), id)
		if err != nil {
			t.Fatal(err)
		}
		if mdmschema.Validate(mdmschema.FamilyCommand, "DeviceInformation", target) == nil {
			t.Fatal("fixture is not a generated-support refusal")
		}
		if queued, err := run(t, id); err != nil || queued != 0 {
			t.Fatalf("refused target queued=%d err=%v", queued, err)
		}
	})
	// Each fault replaces the package's generated Items for one case only.
	withItems := func(t *testing.T, patch func([]mdmschema.Item) []mdmschema.Item) {
		t.Helper()
		original := mdmschema.Items
		mdmschema.Items = patch(slices.Clone(original))
		t.Cleanup(func() { mdmschema.Items = original })
	}
	isRoot := func(item mdmschema.Item) bool {
		return item.Family == mdmschema.FamilyCommand && item.Name == "DeviceInformation" && item.Path == ""
	}
	t.Run("metadata-item-absent-fails", func(t *testing.T) {
		id := seed(t, "absent-iphone", "27.0")
		withItems(t, func(items []mdmschema.Item) []mdmschema.Item {
			kept := slices.DeleteFunc(items, isRoot)
			if len(kept) == len(mdmschema.Items) {
				t.Fatal("no DeviceInformation command root to remove")
			}
			return kept
		})
		if queued, err := run(t, id); !errors.Is(err, errEnrolmentInformationMetadata) || queued != 0 {
			t.Fatalf("absent DeviceInformation metadata was not propagated: queued=%d err=%v", queued, err)
		}
	})
	t.Run("metadata-os-row-absent-fails", func(t *testing.T) {
		id := seed(t, "rowless-iphone", "27.0")
		withItems(t, func(items []mdmschema.Item) []mdmschema.Item {
			removed := 0
			for i, item := range items {
				if !isRoot(item) {
					continue
				}
				before := len(item.Support)
				items[i].Support = slices.DeleteFunc(slices.Clone(item.Support), func(support mdmschema.Support) bool { return support.OS == "iOS" })
				removed += before - len(items[i].Support)
			}
			if removed == 0 {
				t.Fatal("no DeviceInformation iOS support row to remove")
			}
			return items
		})
		if queued, err := run(t, id); !errors.Is(err, errEnrolmentInformationMetadata) || queued != 0 {
			t.Fatalf("absent DeviceInformation iOS support was not propagated: queued=%d err=%v", queued, err)
		}
	})
	t.Run("metadata-fault-fails", func(t *testing.T) {
		id := seed(t, "fault-iphone", "27.0")
		// DeviceInformation's iOS support row names a right with no mapped bit.
		original := mdmschema.Items
		patched := slices.Clone(original)
		faults := 0
		for i, item := range patched {
			if item.Family != mdmschema.FamilyCommand || item.Name != "DeviceInformation" || item.Path != "" {
				continue
			}
			patched[i].Support = slices.Clone(item.Support)
			for j := range patched[i].Support {
				if patched[i].Support[j].OS == "iOS" {
					patched[i].Support[j].AccessRight = "AllowFixtureUnmappedRight"
					faults++
				}
			}
		}
		if faults == 0 {
			t.Fatal("no DeviceInformation iOS support row to fault")
		}
		mdmschema.Items = patched
		t.Cleanup(func() { mdmschema.Items = original })
		queued, err := run(t, id)
		if !errors.Is(err, mdmschema.ErrAccessRightUnmapped) || queued != 0 {
			t.Fatalf("metadata fault was not propagated: queued=%d err=%v", queued, err)
		}
	})
}
