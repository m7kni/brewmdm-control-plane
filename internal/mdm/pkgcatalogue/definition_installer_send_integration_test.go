package pkgcatalogue_test

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/micromdm/plist"
)

// packageRoutes composes the routes that a Mac downloads hosted packages from.
func (f rolloutFixture) packageRoutes(t *testing.T) http.Handler {
	t.Helper()
	handler, err := httpapi.ComposePrivateHostedPackageRoutes(http.NotFoundHandler(), packageOrigin, f.service)
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

// downloadsInstaller follows the manifest URL as the Mac does, to the package.
func (f rolloutFixture) downloadsInstaller(t *testing.T, handler http.Handler, manifestURL string) {
	t.Helper()
	var manifest struct {
		Items []struct {
			Assets []struct {
				URL string `plist:"url"`
			} `plist:"assets"`
		} `plist:"items"`
	}
	response := hostedHTTP(f.ctx, handler, manifestURL, "")
	if err := plist.Unmarshal(response.Body.Bytes(), &manifest); err != nil || response.Code != http.StatusOK || len(manifest.Items) != 1 || len(manifest.Items[0].Assets) != 1 {
		t.Fatalf("the Mac cannot read the installer manifest: HTTP %d, %v", response.Code, err)
	}
	if response := hostedHTTP(f.ctx, handler, manifest.Items[0].Assets[0].URL, ""); response.Code != http.StatusOK || response.Body.String() != "installer" {
		t.Fatalf("installer HTTP %d; want the exact reviewed object", response.Code)
	}
}

// An import from a versioned vendor URL stores the package as an upload does,
// and uploading the same package later returns the same revision. The patcher is
// therefore sent from this server's copy, whichever way it was first admitted.
func TestDefinitionRolloutSendsAnInstallerFirstAdmittedFromAVendorURL(t *testing.T) {
	t.Parallel()
	f := newRolloutFixture(t)
	e, _, _ := f.filesReady(t)
	// A recorded revision never changes, so the fixture sets its origin beneath
	// the guard that says so.
	if err := storepkg.WithTx(f.ctx, f.h.AdminPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(f.ctx, `SET LOCAL session_replication_role = replica`); err != nil {
			return err
		}
		tag, err := tx.Exec(f.ctx, `UPDATE mdm_package_catalogue_revisions SET source_url='https://vendor.example.test/4.1.0/patcher-160.pkg' WHERE package_sha256=sha256('installer'::bytea)`)
		if err == nil && tag.RowsAffected() != 1 {
			t.Errorf("installer revisions = %d, want 1", tag.RowsAffected())
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	f.tick(t)
	f.expect(t, e, "managed", "eligible", pkgcatalogue.RolloutInstallerPending)
	_, manifestURL := f.sent(t, e)
	f.downloadsInstaller(t, f.packageRoutes(t), manifestURL)
}

// An installer whose bytes this server cannot read is not queued, whatever its
// revision says. Storing the package again is enough: no new review is needed.
func TestDefinitionRolloutHoldsAnInstallerWhoseBytesAreMissing(t *testing.T) {
	t.Parallel()
	f := newRolloutFixture(t)
	e, _, _ := f.filesReady(t)
	digest := sha256.Sum256([]byte("installer"))
	object := filepath.Join(f.storeDir, hex.EncodeToString(digest[:]))
	if err := os.Remove(object); err != nil {
		t.Fatal(err)
	}
	f.tick(t)
	f.expect(t, e, "managed", "eligible", pkgcatalogue.RolloutInstallerNotStored)
	if n := f.deliveries(t, e); n != 1 {
		t.Fatalf("deliveries = %d, want the files only", n)
	}
	if err := os.WriteFile(object, []byte("installer"), 0o400); err != nil {
		t.Fatal(err)
	}
	f.tick(t)
	f.expect(t, e, "managed", "eligible", pkgcatalogue.RolloutInstallerPending)
	_, manifestURL := f.sent(t, e)
	f.downloadsInstaller(t, f.packageRoutes(t), manifestURL)
}

// A queued installer leaves only while the reading that admitted it is still
// recent. One that never left does not use up an attempt, however often the Mac
// was away. Once it has left, its download does not depend on the reading's age.
func TestDefinitionRolloutSendsTheInstallerOnlyOnARecentReading(t *testing.T) {
	t.Parallel()
	f := newRolloutFixture(t)
	e, _, token := f.filesReady(t)
	limits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	for range limits.AssignmentAttempts + 1 {
		f.tick(t)
		f.expect(t, e, "managed", "eligible", pkgcatalogue.RolloutInstallerPending)
		f.elapse(t)
		f.sendsNoInstall(t, e, "a two-hour-old reading of the definition files")
		f.tick(t)
		f.expect(t, e, "managed", "eligible", pkgcatalogue.RolloutFilesUnconfirmed)
		f.elapse(t)
		f.report(t, token, definitionFixtureReading())
	}
	if n := f.sentInstallers(t, e); n != 0 {
		t.Fatalf("installers sent = %d, want none", n)
	}
	f.tick(t)
	install, manifestURL := f.sent(t, e)
	handler := f.packageRoutes(t)
	f.elapse(t)
	f.downloadsInstaller(t, handler, manifestURL)
	f.answered(t, e, install, "Acknowledged")
	f.downloadsInstaller(t, handler, manifestURL)
}

// Preferences spend an attempt only when they leave for the Mac, as every other
// step does. Ones that were refused at the poll must not use the attempts up.
func TestDefinitionRolloutCountsOnlyPreferencesThatWereSent(t *testing.T) {
	t.Parallel()
	m := &claimMac{rolloutFixture: newRolloutFixture(t)}
	m.e = m.mac(t, 8191)
	seedDefinitionConsent(t, m.deliveryFixture, m.e, ignoreAllProfile(t), false)
	m.tick(t)
	m.answerInventory(t, m.e, apps())
	m.tick(t)
	limits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	for range limits.AssignmentAttempts + 1 {
		m.expect(t, m.e, "managed", "eligible", "")
		m.review.needed = true
		m.poll(t)
		if m.preferences {
			t.Fatal("the Mac was sent preferences while a review was needed")
		}
		m.review.needed = false
		m.elapse(t)
		m.tick(t)
	}
	m.expect(t, m.e, "managed", "eligible", "")
	m.poll(t)
	if !m.preferences {
		t.Fatal("the Mac was never sent its preferences")
	}
}

// The definition files spend an attempt only when they leave for the Mac. A Mac
// that is often away has its queued command refused at the next poll, because
// its app inventory has grown old, and must not run out without being sent one.
func TestDefinitionRolloutCountsOnlyFilesThatWereSent(t *testing.T) {
	t.Parallel()
	f := newRolloutFixture(t)
	e := f.mac(t, 8191)
	seedDefinitionConsent(t, f.deliveryFixture, e, ignoreAllProfile(t), false)
	f.tick(t)
	f.answerInventory(t, e, apps())
	f.tick(t)
	f.applyIgnoreAll(t, e)
	limits, err := pkgcatalogue.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	for refused := range limits.AssignmentAttempts + 1 {
		f.tick(t)
		f.expect(t, e, "managed", "eligible", "")
		if n := f.deliveries(t, e); n != refused+1 {
			t.Fatalf("deliveries = %d after %d refused sends, want one more", n, refused)
		}
		f.ageStandingInventory(t, e, 25*time.Hour)
		f.sendsNoInstall(t, e, "an app inventory over a day old")
		f.freshInventory(t, e, apps())
	}
	f.tick(t)
	f.expect(t, e, "managed", "eligible", "")
	files, _ := f.sent(t, e)
	f.answered(t, e, files, "Acknowledged")
}

// A Mac that answers Error took nothing. The row says so until the Mac answers a
// later attempt, for the definition files and for the patcher itself.
func TestDefinitionRolloutShowsAFailedInstall(t *testing.T) {
	t.Parallel()
	f := newRolloutFixture(t)
	e := f.mac(t, 8191)
	token, _ := f.silentMac(t, e)
	seedDefinitionConsent(t, f.deliveryFixture, e, ignoreAllProfile(t), false)
	f.tick(t)
	f.answerInventory(t, e, apps())
	f.tick(t)
	f.applyIgnoreAll(t, e)
	f.tick(t)
	files, _ := f.sent(t, e)
	f.answered(t, e, files, "Error")
	f.tick(t)
	f.expect(t, e, "managed", "eligible", "definitions-install-failed")

	f.freshInventory(t, e, apps())
	f.tick(t)
	f.expect(t, e, "managed", "eligible", "definitions-install-failed")
	files, _ = f.sent(t, e)
	f.answered(t, e, files, "Acknowledged")
	f.report(t, token, definitionFixtureReading())
	f.tick(t)
	f.expect(t, e, "managed", "eligible", "installer-pending")
	installer, _ := f.sent(t, e)
	f.answered(t, e, installer, "Error")
	f.tick(t)
	f.expect(t, e, "managed", "eligible", "installer-install-failed")
}
