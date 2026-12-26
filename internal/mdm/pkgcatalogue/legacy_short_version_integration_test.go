package pkgcatalogue_test

import (
	"bytes"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
)

// Store the original signed object and insert only the metadata recorded before
// migration 307. Neither the installer version nor the build is the short version.
func (f deliveryFixture) legacyBuild(t *testing.T) (uuid.UUID, []byte) {
	t.Helper()
	f.exec(t, `UPDATE mdm_package_catalogue_items SET target_version_field='CFBundleVersion' WHERE id=$1`, f.item)
	raw := f.build(t, "trusted", func(p *flatpkgtest.Package) {
		p.Version, p.ShortVersion, p.BundleVersion = "9.0", "2.1", "200"
	})
	target := flatpkg.Target{BundleIdentifier: toolItem.TargetBundleIdentifier, VersionField: flatpkg.BundleVersionField}
	v, err := flatpkg.Verify(bytes.NewReader(raw), int64(len(raw)), f.signers["trusted"].Policy(flatpkgtest.DefaultTeam), target, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	if err := os.WriteFile(filepath.Join(f.storeDir, hexString(digest[:])), raw, 0o400); err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	_, err = f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_package_catalogue_revisions
 (id,item_id,revision_number,package_sha256,package_size,installer_version,target_version,signer_team_id,signer_common_name,
 signer_leaf_sha256,toc_checksum,verification_policy_version,verifier_version,verified_at,admitted_by_user_id,admitted_at,approved_by_user_id,approved_at)
 VALUES($1,$2,2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,now(),$14,now())`,
		id, f.item, digest[:], len(raw), v.InstallerVersion, v.TargetVersion, v.SignerTeamID, v.SignerCommonName,
		v.SignerLeafSHA256[:], v.TOCChecksum, v.PolicyVersion, v.VerifierVersion, v.VerifiedAt, f.owner.UserID)
	if err != nil {
		t.Fatal(err)
	}
	return id, raw
}

func TestLegacyPackageShortVersionOnFirstUse(t *testing.T) {
	t.Parallel()
	for _, first := range []string{"download", "reconcile", "status"} {
		t.Run(first, func(t *testing.T) {
			f := newDeliveryFixture(t)
			id, raw := f.legacyBuild(t)
			mac := f.mac(t, 8191)
			assign(t, f, "enrolment", mac, pkgcatalogue.PolicyFixed, id.String())
			query, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, mac.String(), "InstalledApplicationList")
			if err != nil {
				t.Fatal(err)
			}
			f.answer(t, mac, query.CommandUUID, apps(listedShort("2.1")))
			if f.count(t, `SELECT count(*) FROM mdm_package_catalogue_revisions WHERE id=$1 AND target_short_version IS NULL`, id) != 1 {
				t.Fatal("expected a pre-307 revision")
			}
			switch first {
			case "download":
				if !bytes.Equal(f.readBack(t, f.item, id.String()), raw) {
					t.Fatal("download changed the signed package")
				}
			case "reconcile":
				if result := f.reconcile(t); result.Queued != 0 || len(result.Failures) != 0 {
					t.Fatalf("first reconciliation did not recognise the installed build: %+v", result)
				}
			case "status":
				if got := f.target(t, mac); got.State != pkgcatalogue.StateVerified {
					t.Fatalf("first assignment status = %+v; want verified", got)
				}
			}
			if f.count(t, `SELECT count(*) FROM mdm_package_catalogue_revisions WHERE id=$1 AND target_short_version='2.1'`, id) != 1 {
				t.Fatal("first use did not store the package's short version")
			}
			if got := f.target(t, mac); got.State != pkgcatalogue.StateVerified {
				t.Fatalf("assignment after short version fill = %+v; want verified", got)
			}
		})
	}
}
