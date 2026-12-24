package pkgcatalogue_test

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

func definitionCatalogueRow(t *testing.T) (deliveryFixture, uuid.UUID, uuid.UUID) {
	t.Helper()
	f, _ := newHostedFixture(t)
	_, revision, _ := seedDefinitionConsent(t, f, f.mac(t, 8191), "ignore all", false)
	var item uuid.UUID
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT r.item_id FROM mdm_package_catalogue_revisions r
 JOIN mdm_package_catalogue_items i ON i.id=r.item_id
 WHERE r.id=$1 AND r.target_version IS NULL AND i.delivery_route='definitions' AND i.target_bundle_identifier IS NULL`, revision).Scan(&item); err != nil {
		t.Fatal(err)
	}
	return f, item, revision
}

func TestTitlePatchEvidenceKeepsAppsAlongsideDefinitions(t *testing.T) {
	t.Parallel()
	f, files, _ := definitionCatalogueRow(t)
	titles := titlePatchEvidence(t, f, f.h.ApplicationPool(), time.Now().UTC())
	var ordinary, patcher bool
	for _, title := range titles {
		if title.ID == files.String() {
			t.Fatal("definition files appeared as an app")
		}
		ordinary = ordinary || title.ID == f.item.String()
		patcher = patcher || title.Bundle == "com.example.title"
	}
	if !ordinary || !patcher {
		t.Fatalf("app evidence missing: ordinary=%v patcher=%v", ordinary, patcher)
	}
}

func TestDefinitionItemHasNoAppAssignmentStatus(t *testing.T) {
	t.Parallel()
	f, item, _ := definitionCatalogueRow(t)
	if _, err := f.service.ReadAssignmentStatus(f.ctx, f.owner, item, ""); !errors.Is(err, pkgcatalogue.ErrNotFound) {
		t.Fatalf("app assignment status for files: got %v, want not found", err)
	}
}

func TestDefinitionRevisionIsNotAnAppDownload(t *testing.T) {
	t.Parallel()
	f, item, revision := definitionCatalogueRow(t)
	if _, err := f.service.OpenRevision(f.ctx, f.owner, item, revision); !errors.Is(err, pkgcatalogue.ErrNotFound) {
		t.Fatalf("app download for files: got %v, want not found", err)
	}
}

func TestDefinitionItemCannotBeAnAppPrerequisite(t *testing.T) {
	t.Parallel()
	f, item, _ := definitionCatalogueRow(t)
	mac := f.mac(t, 8191)
	_, created, err := f.service.SetAssignment(f.ctx, f.owner, f.item, pkgcatalogue.AssignmentInput{
		TargetKind: "enrolment", TargetID: mac.String(), VersionPolicy: pkgcatalogue.PolicyFixed,
		RevisionID: f.first.ID, PrerequisiteItemID: item.String(),
	})
	if created || !errors.Is(err, pkgcatalogue.ErrNotFound) {
		t.Fatalf("assignment requiring definition files: created=%t err=%v, want app not found", created, err)
	}
}

func TestExistingDefinitionPrerequisiteBlocksOnlyItsAssignment(t *testing.T) {
	t.Parallel()
	f, item, _ := definitionCatalogueRow(t)
	mac := f.mac(t, 8191)
	// A previously accepted assignment must remain readable and blocked.
	f.exec(t, `INSERT INTO mdm_package_catalogue_assignments
 (id,item_id,target_kind,enrolment_id,version_policy,revision_id,created_by_user_id,created_at,prerequisite_item_id)
 VALUES(gen_random_uuid(),$1,'enrolment',$2,'fixed',$3,$4,now(),$5)`, f.item, mac, f.first.ID, f.owner.UserID, item)
	other := f.mac(t, 8191)
	assign(t, f, "enrolment", other, pkgcatalogue.PolicyFixed, f.first.ID)
	if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, mac.String(), "InstalledApplicationList"); err != nil {
		t.Fatal(err)
	}
	f.answerStandingInventory(t, mac, apps())
	got := f.target(t, mac)
	if got.State != "waiting-for-prerequisite" || got.Prerequisite == nil || got.Prerequisite.ItemID != item.String() || got.Prerequisite.Reason != pkgcatalogue.PrerequisiteAppNotInstalled {
		t.Fatalf("definition prerequisite: state=%s wait=%+v", got.State, got.Prerequisite)
	}
	if f.target(t, other).Prerequisite != nil {
		t.Fatal("a different Mac inherited the definition prerequisite")
	}
	if result := f.reconcile(t); len(result.Failures) != 0 || f.deliveries(t, mac) != 0 {
		t.Fatalf("reconciliation with a blocked prerequisite: %+v", result)
	}
}
