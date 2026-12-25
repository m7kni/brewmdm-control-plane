package pkgcatalogue_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	mdm "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deliveryurl"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/micromdm/plist"
)

// hostedKey stands in for instance custody, whose own MAC has its own tests.
type hostedKey struct{}

func (hostedKey) MDMDeliveryURLMACInTx(_ context.Context, _ pgx.Tx, binding []byte) ([sha256.Size]byte, error) {
	mac := hmac.New(sha256.New, []byte("hosted delivery test key"))
	_, _ = mac.Write(binding)
	return [sha256.Size]byte(mac.Sum(nil)), nil
}

// hostedClock moves the clock hosted URLs are issued and checked against.
type hostedClock struct{ ahead time.Duration }

func newHostedFixture(t *testing.T) (deliveryFixture, *hostedClock) {
	t.Helper()
	f, clock, start := newDeliveryFixture(t), &hostedClock{}, time.Now().UTC()
	f.enableHosted(t)
	f.service.SetHostedClockForTest(func() time.Time { return start.Add(clock.ahead) })
	return f, clock
}

func (f *deliveryFixture) enableHosted(t *testing.T) {
	t.Helper()
	if err := f.service.EnableHostedDelivery(packageOrigin, hostedKey{}); err != nil {
		t.Fatal(err)
	}
	f.queue = command.NewPostgresQueue(f.h.ApplicationPool()).WithSecretMaterialiser(f.service)
}

// queuedInstall assigns the first revision to a new Mac and reconciles until its
// one install is queued.
func (f deliveryFixture) queuedInstall(t *testing.T) (uuid.UUID, pkgcatalogue.Assignment) {
	t.Helper()
	e := f.mac(t, 8191)
	assignment := assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
	f.reconcile(t)
	f.answerInventory(t, e, apps())
	f.reconcile(t)
	if n := f.deliveries(t, e); n != 1 {
		t.Fatalf("deliveries = %d, want the one install queued", n)
	}
	return e, assignment
}

// sent polls as the Mac and returns the install it is sent: its command UUID and
// manifest URL.
func (f deliveryFixture) sent(t *testing.T, e uuid.UUID) (string, string) {
	t.Helper()
	reply, err := f.queue.ReportAndNext(f.ctx, e, command.Result{Status: "Idle"})
	if err != nil || reply.Command == nil || reply.Command.RequestType != "InstallEnterpriseApplication" {
		t.Fatalf("the Mac was not sent the expected install: %v", err)
	}
	if !bytes.Equal(reply.Command.Raw, []byte("BREWMDM-SEALED:InstallEnterpriseApplication")) {
		t.Fatal("the stored command is not the sealed install placeholder")
	}
	var body struct {
		CommandUUID string
		Command     struct{ RequestType, ManifestURL string }
	}
	if err := plist.Unmarshal(reply.Body, &body); err != nil {
		t.Fatal("could not decode the install body")
	}
	if body.CommandUUID != reply.Command.UUID || body.Command.RequestType != "InstallEnterpriseApplication" {
		t.Fatal("the install body does not match the queued command")
	}
	return body.CommandUUID, body.Command.ManifestURL
}

// notSent polls as the Mac and requires that no install is sent and that the one
// queued has parked.
func (f deliveryFixture) notSent(t *testing.T, e uuid.UUID, why string) {
	t.Helper()
	reply, err := f.queue.ReportAndNext(f.ctx, e, command.Result{Status: "Idle"})
	if err != nil || (reply.Command != nil && reply.Command.RequestType == "InstallEnterpriseApplication") {
		t.Fatalf("%s: expected no install, got an install or a polling error: %v", why, err)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='InstallEnterpriseApplication' AND q.state='parked' AND q.park_reason=$2`, e, command.SecretParkReason); n != 1 {
		t.Fatalf("%s: parked installs = %d, want 1", why, n)
	}
}

// answered reports the install's outcome as the Mac.
func (f deliveryFixture) answered(t *testing.T, e uuid.UUID, commandUUID, status string) {
	t.Helper()
	raw, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Status": status})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.queue.ReportAndNext(f.ctx, e, command.Result{Status: status, CommandUUID: commandUUID, Raw: raw}); err != nil {
		t.Fatal(err)
	}
}

// hostedParts splits a signed URL into what the routes hand the service.
func hostedParts(t *testing.T, signed, resource string) (uuid.UUID, deliveryurl.Access) {
	t.Helper()
	path, ok := strings.CutPrefix(signed, packageOrigin+"/mdm/v1/package-catalogue/")
	parts := strings.Split(path, "/")
	if !ok || len(parts) != 4 || parts[3] != resource {
		t.Fatalf("expected a signed %s on the hosted origin", resource)
	}
	access, err := deliveryurl.ParseAccess(parts[1], parts[2])
	if err != nil {
		t.Fatal("could not parse the hosted access fields")
	}
	id, err := uuid.Parse(parts[0])
	if err != nil {
		t.Fatal("could not parse the hosted delivery ID")
	}
	return id, access
}

func (f deliveryFixture) manifest(t *testing.T, signed string) ([]byte, error) {
	t.Helper()
	delivery, access := hostedParts(t, signed, "manifest.plist")
	return f.service.HostedManifest(f.ctx, delivery, access)
}

// manifestAsset reads a fetched manifest's package URL, checking what it binds.
func manifestAsset(t *testing.T, raw []byte, revision pkgcatalogue.Revision) string {
	t.Helper()
	var manifest struct {
		Items []struct {
			Assets []struct {
				URL    string `plist:"url"`
				SHA256 string `plist:"sha256"`
			} `plist:"assets"`
			Metadata struct {
				Bundle  string `plist:"bundle-identifier"`
				Version string `plist:"bundle-version"`
			} `plist:"metadata"`
		} `plist:"items"`
	}
	if err := plist.Unmarshal(raw, &manifest); err != nil || len(manifest.Items) != 1 || len(manifest.Items[0].Assets) != 1 {
		t.Fatal("expected a manifest with one item and one asset")
	}
	item := manifest.Items[0]
	if item.Assets[0].SHA256 != revision.PackageSHA256 || item.Metadata.Bundle != "com.example.tool" || item.Metadata.Version != revision.TargetVersion {
		t.Fatalf("the manifest digest or metadata does not match revision %s", revision.ID)
	}
	return item.Assets[0].URL
}

func (f deliveryFixture) fetch(t *testing.T, signed string) ([]byte, error) {
	t.Helper()
	delivery, access := hostedParts(t, signed, "package.pkg")
	pkg, err := f.service.OpenHostedPackage(f.ctx, delivery, access)
	if err != nil {
		return nil, err
	}
	defer func() { _ = pkg.Body.Close() }()
	raw, err := io.ReadAll(pkg.Body)
	if err != nil {
		t.Fatal(err)
	}
	if digest := sha256.Sum256(raw); pkg.Size != int64(len(raw)) || pkg.SHA256 != digest {
		t.Fatalf("package is %d bytes %x; the server says %d %x", len(raw), digest, pkg.Size, pkg.SHA256)
	}
	return raw, nil
}

// fetched follows a sent manifest URL to its package and returns both URLs' results.
func (f deliveryFixture) fetched(t *testing.T, signed string, revision pkgcatalogue.Revision) (string, []byte) {
	t.Helper()
	raw, err := f.manifest(t, signed)
	if err != nil {
		t.Fatalf("manifest: %v", err)
	}
	packageURL := manifestAsset(t, raw, revision)
	body, err := f.fetch(t, packageURL)
	if err != nil {
		t.Fatalf("package: %v", err)
	}
	return packageURL, body
}

func (f deliveryFixture) refuses(t *testing.T, why, manifestURL, packageURL string) {
	t.Helper()
	if _, err := f.manifest(t, manifestURL); !errors.Is(err, pkgcatalogue.ErrNotFound) {
		t.Errorf("%s: manifest = %v, want ErrNotFound", why, err)
	}
	if _, err := f.fetch(t, packageURL); !errors.Is(err, pkgcatalogue.ErrNotFound) {
		t.Errorf("%s: package = %v, want ErrNotFound", why, err)
	}
}

// AC2/AC4: an upload reaches its assigned Mac through the enterprise application
// producer, is served byte for byte through the two signed URLs, and is reported
// installed only once fresh inventory shows the expected bundle and version. A
// signed URL is not in any stored record.
func TestHostedUploadIsServedByteForByteAndVerifiedByInventory(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	raw := f.build(t, "trusted", func(p *flatpkgtest.Package) { p.Payload = []byte("inert, an upload with no vendor URL\n") })
	digest := sha256.Sum256(raw)
	revision, created, err := f.service.AdmitRevision(f.ctx, f.owner, f.item, bytes.NewReader(raw), int64(len(raw)), &digest)
	if err != nil || !created || revision.SourceURL != nil {
		t.Fatalf("upload = %+v created %v: %v", revision, created, err)
	}
	if f.first, err = f.service.ApproveRevision(f.ctx, f.owner, f.item, uuid.MustParse(revision.ID), digest); err != nil {
		t.Fatal(err)
	}
	e, _ := f.queuedInstall(t)
	installUUID, manifestURL := f.sent(t, e)
	packageURL, body := f.fetched(t, manifestURL, f.first)
	if !bytes.Equal(body, raw) {
		t.Fatal("the Mac was served other bytes than the upload")
	}
	// A whole retry inside the lifetime is the same package again.
	if again, err := f.fetch(t, packageURL); err != nil || !bytes.Equal(again, raw) {
		t.Fatalf("a retry = %d bytes, %v", len(again), err)
	}
	// A device reply can echo a bearer URL even under an unexpected key.
	f.answer(t, e, installUUID, map[string]any{"Detail": manifestURL, "Download": packageURL})
	_, access := hostedParts(t, manifestURL, "manifest.plist")
	_, packageAccess := hostedParts(t, packageURL, "package.pkg")
	for _, signature := range []string{access.Signature(), packageAccess.Signature()} {
		if n := f.count(t, `SELECT (SELECT count(*) FROM mdm_enterprise_application_deliveries d WHERE d.manifest_url LIKE '%'||$1||'%' OR d.package_url LIKE '%'||$1||'%' OR position(convert_to($1,'UTF8') IN d.manifest)>0)
 + (SELECT count(*) FROM mdm_commands c WHERE position(convert_to($1,'UTF8') IN c.raw_payload)>0)
 + (SELECT count(*) FROM mdm_command_result_history h WHERE position(convert_to($1,'UTF8') IN h.raw_payload)>0)
 + (SELECT count(*) FROM mdm_command_results r WHERE position(convert_to($1,'UTF8') IN r.raw_payload)>0)
 + (SELECT count(*) FROM audit_events a WHERE a.data::text LIKE '%'||$1||'%')`, signature); n != 0 {
			t.Fatalf("a signature is stored in %d records", n)
		}
	}
	if got := f.target(t, e); got.State != pkgcatalogue.StateAcknowledged || got.VerifiedBy != nil {
		t.Fatalf("after acknowledgement = %+v; want acknowledged, not verified", got)
	}
	verifyUUID, _ := f.next(t, e)
	f.answer(t, e, verifyUUID, apps(tool("1.2.2")))
	if got := f.target(t, e); got.State == pkgcatalogue.StateVerified {
		t.Fatalf("another version verified the delivery: %+v", got)
	}
	if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
		t.Fatal(err)
	}
	f.answerInventory(t, e, apps(tool("1.2.3")))
	if got := f.target(t, e); got.State != pkgcatalogue.StateVerified || f.deliveries(t, e) != 1 {
		t.Fatalf("after the expected version = %+v (deliveries %d); want verified by the one delivery", got, f.deliveries(t, e))
	}
}

// AC1/AC4: a package with a bad signature is refused at admission, so it can
// never be assigned or served; changed bytes at the same version are their own
// revision and a delivery serves only its own.
func TestHostedDeliveryServesOnlyItsOwnAdmittedRevision(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	tampered := f.build(t, "trusted", nil)
	tampered[len(tampered)-1] ^= 1
	var refused pkgcatalogue.RefusedError
	if _, _, err := f.service.AdmitRevision(f.ctx, f.owner, f.item, bytes.NewReader(tampered), -1, nil); !errors.As(err, &refused) {
		t.Fatalf("a tampered package = %v, want a refusal", err)
	}
	if _, _, err := f.service.AdmitRevision(f.ctx, f.owner, f.item, bytes.NewReader(f.build(t, "untrusted", nil)), -1, nil); !errors.As(err, &refused) || refused.Reason != "trust" {
		t.Fatalf("an untrusted signer = %v, want a trust refusal", err)
	}
	changed := func(p *flatpkgtest.Package) { p.Payload = []byte("inert, changed at the same version\n") }
	second := f.admitApproved(t, changed)
	if second.ID == f.first.ID || second.TargetVersion != f.first.TargetVersion || second.PackageSHA256 == f.first.PackageSHA256 {
		t.Fatalf("changed bytes at one version = %+v; want a distinct revision", second)
	}
	one, _ := f.queuedInstall(t)
	two := f.mac(t, 8191)
	assign(t, f, "enrolment", two, pkgcatalogue.PolicyFixed, second.ID)
	f.reconcile(t)
	f.answerInventory(t, two, apps())
	f.reconcile(t)
	_, firstURL := f.sent(t, one)
	_, secondURL := f.sent(t, two)
	if _, body := f.fetched(t, firstURL, f.first); !bytes.Equal(body, f.readBack(t, f.item, f.first.ID)) {
		t.Fatal("the first Mac was served another revision")
	}
	if _, body := f.fetched(t, secondURL, second); !bytes.Equal(body, f.readBack(t, f.item, second.ID)) {
		t.Fatal("the second Mac was served another revision")
	}
}

// AC2: access is refused for another resource or delivery, after 30 minutes, in
// another authentication generation, once the enrolment is disabled, retired or
// loses its rights, and once the Mac refused the install.
func TestHostedAccessIsRefusedOutsideItsBindingAndAuthority(t *testing.T) {
	t.Parallel()
	for name, revoke := range map[string]func(*testing.T, deliveryFixture, *hostedClock, uuid.UUID, string){
		"expiry": func(_ *testing.T, _ deliveryFixture, clock *hostedClock, _ uuid.UUID, _ string) {
			clock.ahead = 30 * time.Minute
		},
		"authentication generation": func(t *testing.T, f deliveryFixture, _ *hostedClock, e uuid.UUID, _ string) {
			f.exec(t, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, e)
		},
		"disabled enrolment": func(t *testing.T, f deliveryFixture, _ *hostedClock, e uuid.UUID, _ string) {
			pool := f.h.ApplicationPool()
			var channel string
			var now pgtype.Timestamptz
			if err := pool.QueryRow(f.ctx, `SELECT device_channel_id, clock_timestamp() FROM mdm_enrolments WHERE id=$1`, e).Scan(&channel, &now); err != nil {
				t.Fatal(err)
			}
			n, err := mdmdb.New(pool).DisableMDMDeviceEnrolmentsForAuthenticate(f.ctx, mdmdb.DisableMDMDeviceEnrolmentsForAuthenticateParams{
				DeviceChannelID: channel, LastSeenAt: now, UpdatedAt: now,
			})
			if err != nil || n != 1 {
				t.Fatalf("disabled %d enrolments, want 1: %v", n, err)
			}
		},
		"checked-out enrolment": func(t *testing.T, f deliveryFixture, _ *hostedClock, e uuid.UUID, _ string) {
			f.exec(t, `UPDATE mdm_enrolments SET checked_out=true WHERE id=$1`, e)
		},
		"issued rights": func(t *testing.T, f deliveryFixture, _ *hostedClock, e uuid.UUID, _ string) {
			f.exec(t, `UPDATE mdm_issued_access_rights SET rights_mask=1 WHERE enrolment_id=$1`, e)
		},
		"refused install": func(t *testing.T, f deliveryFixture, _ *hostedClock, e uuid.UUID, commandUUID string) {
			f.answered(t, e, commandUUID, "Error")
		},
		"cleared queue": func(t *testing.T, f deliveryFixture, _ *hostedClock, e uuid.UUID, _ string) {
			f.exec(t, `DELETE FROM mdm_enrolment_queue WHERE enrolment_id=$1`, e)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, clock := newHostedFixture(t)
			e, _ := f.queuedInstall(t)
			commandUUID, manifestURL := f.sent(t, e)
			packageURL, _ := f.fetched(t, manifestURL, f.first)
			revoke(t, f, clock, e, commandUUID)
			f.refuses(t, name, manifestURL, packageURL)
		})
	}

	f, clock := newHostedFixture(t)
	one, _ := f.queuedInstall(t)
	two, _ := f.queuedInstall(t)
	_, oneManifest := f.sent(t, one)
	_, twoManifest := f.sent(t, two)
	onePackage, _ := f.fetched(t, oneManifest, f.first)
	oneID, oneAccess := hostedParts(t, oneManifest, "manifest.plist")
	twoID, _ := hostedParts(t, twoManifest, "manifest.plist")
	_, onePackageAccess := hostedParts(t, onePackage, "package.pkg")
	for name, attempt := range map[string]func() error{
		"another Mac's manifest": func() error { _, err := f.service.HostedManifest(f.ctx, twoID, oneAccess); return err },
		"another Mac's package":  func() error { _, err := f.service.OpenHostedPackage(f.ctx, twoID, onePackageAccess); return err },
		"a package under a manifest's signature": func() error {
			_, err := f.service.OpenHostedPackage(f.ctx, oneID, oneAccess)
			return err
		},
		"a manifest under a package's signature": func() error {
			_, err := f.service.HostedManifest(f.ctx, oneID, onePackageAccess)
			return err
		},
		"an unknown delivery": func() error { _, err := f.service.HostedManifest(f.ctx, uuid.New(), oneAccess); return err },
	} {
		if err := attempt(); !errors.Is(err, pkgcatalogue.ErrNotFound) {
			t.Errorf("%s = %v, want ErrNotFound", name, err)
		}
	}
	// Following the manifest late does not extend the package URL.
	clock.ahead = 29 * time.Minute
	latePackage, _ := f.fetched(t, oneManifest, f.first)
	clock.ahead = 30 * time.Minute
	if _, err := f.fetch(t, latePackage); !errors.Is(err, pkgcatalogue.ErrNotFound) {
		t.Errorf("a package URL from a late manifest fetch = %v, want it to end with the manifest", err)
	}
}

func (f deliveryFixture) exec(t *testing.T, statement string, args ...any) {
	t.Helper()
	if _, err := f.h.MigrationPool().Exec(f.ctx, statement, args...); err != nil {
		t.Fatal(err)
	}
}

func hostedHTTP(ctx context.Context, handler http.Handler, signedURL, byteRange string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodGet, signedURL, nil).WithContext(ctx)
	if byteRange != "" {
		request.Header.Set("Range", byteRange)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

// AC2: a promotion changes neither the bytes nor the authority of a delivery
// already issued; withdrawing the assignment that authorises it, or replacing it
// with one for another revision, ends its access.
func TestHostedDeliveryOutlivesAPromotionAndEndsWithItsAssignment(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	f.promote(t, f.first)
	e := f.mac(t, 8191)
	following := assign(t, f, "group", f.group(t, e), pkgcatalogue.PolicyFollowApproved, "")
	f.reconcile(t)
	f.answerInventory(t, e, apps())
	f.reconcile(t)
	_, manifestURL := f.sent(t, e)
	second := f.admitApproved(t, func(p *flatpkgtest.Package) {
		p.Version, p.ShortVersion, p.BundleVersion = "1.2.4", "1.2.4", "124"
	})
	f.promote(t, second)
	handler, err := httpapi.ComposePrivateHostedPackageRoutes(http.NotFoundHandler(), packageOrigin, f.service)
	if err != nil {
		t.Fatal(err)
	}
	manifest := hostedHTTP(f.ctx, handler, manifestURL, "")
	if manifest.Code != http.StatusOK {
		t.Fatalf("issued manifest after promotion: %d, want 200", manifest.Code)
	}
	packageURL := manifestAsset(t, manifest.Body.Bytes(), f.first)
	original := f.readBack(t, f.item, f.first.ID)
	whole := hostedHTTP(f.ctx, handler, packageURL, "")
	if whole.Code != http.StatusOK || !bytes.Equal(whole.Body.Bytes(), original) {
		t.Fatalf("issued package after promotion: %d, want the original bytes", whole.Code)
	}
	part := hostedHTTP(f.ctx, handler, packageURL, "bytes=0-15")
	if part.Code != http.StatusPartialContent || !bytes.Equal(part.Body.Bytes(), original[:16]) {
		t.Fatalf("range retry: %d, want the original first 16 bytes", part.Code)
	}
	if _, err := f.service.WithdrawAssignment(f.ctx, f.owner, f.item, uuid.MustParse(following.ID)); err != nil {
		t.Fatal(err)
	}
	for resource, signed := range map[string]string{"manifest": manifestURL, "package": packageURL} {
		if response := hostedHTTP(f.ctx, handler, signed, "bytes=0-15"); response.Code != http.StatusNotFound {
			t.Errorf("%s after withdrawal: %d, want 404", resource, response.Code)
		}
	}
	// An assignment of another revision does not authorise this one; one of this
	// revision does.
	fixed := assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, second.ID)
	f.refuses(t, "an assignment of another revision", manifestURL, packageURL)
	if _, err := f.service.WithdrawAssignment(f.ctx, f.owner, f.item, uuid.MustParse(fixed.ID)); err != nil {
		t.Fatal(err)
	}
	assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
	f.fetched(t, manifestURL, f.first)
}

// A follow-approved assignment never authorises a revision the item has not
// promoted.
func TestHostedFollowApprovedDoesNotAuthoriseAnUnpromotedRevision(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	e, fixed := f.queuedInstall(t)
	_, manifestURL := f.sent(t, e)
	packageURL, _ := f.fetched(t, manifestURL, f.first)
	if _, err := f.service.WithdrawAssignment(f.ctx, f.owner, f.item, uuid.MustParse(fixed.ID)); err != nil {
		t.Fatal(err)
	}
	assign(t, f, "enrolment", e, pkgcatalogue.PolicyFollowApproved, "")
	f.refuses(t, "never promoted", manifestURL, packageURL)
}

// AC2: leaving the assigned group ends access.
func TestHostedDeliveryEndsWhenTheMacLeavesTheGroup(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	e := f.mac(t, 8191)
	group := f.group(t, e)
	assign(t, f, "group", group, pkgcatalogue.PolicyFixed, f.first.ID)
	f.reconcile(t)
	f.answerInventory(t, e, apps())
	f.reconcile(t)
	_, manifestURL := f.sent(t, e)
	packageURL, _ := f.fetched(t, manifestURL, f.first)
	f.moveGroup(t, group, 2, f.mac(t, 8191))
	f.refuses(t, "left the group", manifestURL, packageURL)
}

// The fixture already has a verified binding. Record only its authorship,
// with an expired synthetic token row and no bearer or schema changes.
func (f deliveryFixture) recordAgentBinding(t *testing.T, enrolment, device uuid.UUID) {
	t.Helper()
	token, use := uuid.New(), uuid.New()
	tokenDigest, resolutionDigest := sha256.Sum256(token[:]), sha256.Sum256(use[:])
	f.exec(t, `INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at)
 VALUES($1,'Expired fixture',$2,$3,clock_timestamp()-interval '2 hours',clock_timestamp()-interval '1 hour')`, token, tokenDigest[:], f.owner.UserID)
	f.exec(t, `INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,occurred_at,request_operation)
 VALUES($1,'use','api-token',$2,$3,$3,ARRAY['agent:operations'],clock_timestamp()-interval '90 minutes',
 '/api/v1/mdm/device-correlations/{deviceChannelId}/resolutions')`, use, f.owner.UserID, token)
	f.exec(t, `INSERT INTO mdm_correlation_resolutions(id,device_channel_id,agent_device_id,resolution,actor_user_id,agent_use_id,idempotency_digest,created_at)
 SELECT gen_random_uuid(),device_channel_id,$2,'bind',$3,$4,$5,clock_timestamp() FROM mdm_enrolments WHERE id=$1`, enrolment, device, f.owner.UserID, use, resolutionDigest[:])
}

func TestHostedStandingGroupDeliveryHonoursAnAgentMadeCorrelation(t *testing.T) {
	t.Parallel()
	for _, atSend := range []bool{true, false} {
		boundary := "fetch"
		if atSend {
			boundary = "send"
		}
		t.Run(boundary, func(t *testing.T) {
			f, _ := newHostedFixture(t)
			e := f.mac(t, 8191)
			_, device := f.silentMac(t, e)
			group := f.group(t, e)
			// Only the verified binding of this endpoint covers the Mac.
			f.exec(t, `DELETE FROM device_group_enrolment_membership_spans WHERE group_id=$1`, group)
			f.exec(t, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, group, device)
			assignment := assign(t, f, "group", group, pkgcatalogue.PolicyFixed, f.first.ID)
			f.reconcile(t)
			f.answerInventory(t, e, apps())
			if result := f.reconcile(t); result.Queued != 1 {
				t.Fatalf("reconcile = %+v; want one queued install", result)
			}
			if atSend {
				f.recordAgentBinding(t, e, device)
			}
			_, manifestURL := f.sent(t, e)
			if !atSend {
				// Use already-issued access so a send refusal cannot mask a fetch refusal.
				f.fetched(t, manifestURL, f.first)
				f.recordAgentBinding(t, e, device)
			}
			packageURL, body := f.fetched(t, manifestURL, f.first)
			if !bytes.Equal(body, f.readBack(t, f.item, f.first.ID)) {
				t.Fatal("standing delivery served other bytes")
			}
			if atSend {
				f.moveGroup(t, group, 2, f.mac(t, 8191))
				f.refuses(t, "left the standing group", manifestURL, packageURL)
			} else {
				if _, err := f.service.WithdrawAssignment(f.ctx, f.owner, f.item, uuid.MustParse(assignment.ID)); err != nil {
					t.Fatal(err)
				}
				f.refuses(t, "withdrawn standing assignment", manifestURL, packageURL)
			}
		})
	}
}

// AC3: a Mac that returns after its URL expired is sent the same command again
// with fresh access to the same delivery and revision; nothing more is queued.
func TestMacReturningAfterExpiryGetsFreshAccessToTheSameDelivery(t *testing.T) {
	t.Parallel()
	f, clock := newHostedFixture(t)
	e, _ := f.queuedInstall(t)
	installUUID, firstURL := f.sent(t, e)
	firstPackage, _ := f.fetched(t, firstURL, f.first)
	handler, err := httpapi.ComposePrivateHostedPackageRoutes(http.NotFoundHandler(), packageOrigin, f.service)
	if err != nil {
		t.Fatal(err)
	}
	// The Mac defers it, then sleeps past the URL's end.
	f.answered(t, e, installUUID, "NotNow")
	clock.ahead = 31 * time.Minute
	for resource, target := range map[string]string{"manifest": firstURL, "package": firstPackage} {
		response := hostedHTTP(f.ctx, handler, target, "")
		if response.Code != http.StatusNotFound || response.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("expired %s: got %d, want an uncacheable 404", resource, response.Code)
		}
	}
	f.refuses(t, "expired", firstURL, firstPackage)
	again, secondURL := f.sent(t, e)
	if again != installUUID || secondURL == firstURL {
		t.Fatalf("sent %s; want command %s again with fresh access", again, installUUID)
	}
	firstID, _ := hostedParts(t, firstURL, "manifest.plist")
	if secondID, _ := hostedParts(t, secondURL, "manifest.plist"); secondID != firstID {
		t.Fatalf("a fresh URL names delivery %s, want %s", secondID, firstID)
	}
	if _, body := f.fetched(t, secondURL, f.first); !bytes.Equal(body, f.readBack(t, f.item, f.first.ID)) {
		t.Fatal("fresh access serves other bytes")
	}
	manifest := hostedHTTP(f.ctx, handler, secondURL, "")
	if manifest.Code != http.StatusOK {
		t.Fatalf("refreshed manifest: got %d, want 200", manifest.Code)
	}
	freshPackage := manifestAsset(t, manifest.Body.Bytes(), f.first)
	if response := hostedHTTP(f.ctx, handler, freshPackage, ""); response.Code != http.StatusOK || !bytes.Equal(response.Body.Bytes(), f.readBack(t, f.item, f.first.ID)) {
		t.Fatalf("refreshed package: got %d, want 200 and the original bytes", response.Code)
	}
	f.refuses(t, "still expired", firstURL, firstPackage)
	// A command the Mac never answered is sent again the same way.
	clock.ahead = 62 * time.Minute
	if repeat, thirdURL := f.sent(t, e); repeat != installUUID || thirdURL == secondURL {
		t.Fatalf("sent %s; want unanswered command %s with fresh access", repeat, installUUID)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_package_catalogue_delivery_attempts WHERE enrolment_id=$1`, e); n != 1 || f.deliveries(t, e) != 1 {
		t.Fatalf("attempts %d, deliveries %d; want one of each", n, f.deliveries(t, e))
	}
	if result := f.reconcile(t); result.Queued != 0 || f.deliveries(t, e) != 1 {
		t.Fatalf("reconcile queued beside it: %+v", result)
	}
}

// AC3: an install the Mac acknowledged but could not fetch in time ends not
// verified, and the next attempt is a new delivery of the same revision. The
// earlier delivery's URL stays refused.
func TestUnfetchedInstallIsRetriedAsANewDelivery(t *testing.T) {
	t.Parallel()
	f, clock := newHostedFixture(t)
	e, _ := f.queuedInstall(t)
	installUUID, firstURL := f.sent(t, e)
	firstPackage, _ := f.fetched(t, firstURL, f.first)
	f.answer(t, e, installUUID, nil)
	verifyUUID, _ := f.next(t, e)
	f.answer(t, e, verifyUUID, apps())
	clock.ahead = 3 * time.Hour
	f.refuses(t, "expired", firstURL, firstPackage)
	f.exec(t, `UPDATE mdm_enterprise_application_deliveries SET verification_deadline=clock_timestamp()-interval '1 second' WHERE enrolment_id=$1`, e)
	if _, err := appinstall.SweepVerificationDeadlines(f.ctx, f.h.ApplicationPool()); err != nil {
		t.Fatal(err)
	}
	if got := f.target(t, e); got.State != pkgcatalogue.StateNotVerified || got.VerifiedBy != nil {
		t.Fatalf("acknowledged but unverified = %+v; want not-verified", got)
	}
	f.reconcile(t)
	f.freshAbsence(t, e)
	if result := f.reconcile(t); result.Queued != 1 || f.deliveries(t, e) != 2 {
		t.Fatalf("retry = %+v (deliveries %d); want one new delivery", result, f.deliveries(t, e))
	}
	retryUUID, retryURL := f.sent(t, e)
	firstID, _ := hostedParts(t, firstURL, "manifest.plist")
	if retryID, _ := hostedParts(t, retryURL, "manifest.plist"); retryUUID == installUUID || retryID == firstID {
		t.Fatalf("the retry reused command %s or delivery %s", retryUUID, retryID)
	}
	if _, body := f.fetched(t, retryURL, f.first); !bytes.Equal(body, f.readBack(t, f.item, f.first.ID)) {
		t.Fatal("the retry serves other bytes")
	}
	f.refuses(t, "the first attempt", firstURL, firstPackage)
}

// AC3: a queued install whose assignment was withdrawn, or that belongs to an
// earlier authentication generation, is parked and never sent.
func TestHostedInstallIsNotSentWithoutAuthority(t *testing.T) {
	t.Parallel()
	for name, revoke := range map[string]func(*testing.T, deliveryFixture, uuid.UUID, pkgcatalogue.Assignment){
		"withdrawn assignment": func(t *testing.T, f deliveryFixture, _ uuid.UUID, assignment pkgcatalogue.Assignment) {
			if _, err := f.service.WithdrawAssignment(f.ctx, f.owner, f.item, uuid.MustParse(assignment.ID)); err != nil {
				t.Fatal(err)
			}
		},
		"authentication generation": func(t *testing.T, f deliveryFixture, e uuid.UUID, _ pkgcatalogue.Assignment) {
			f.exec(t, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, e)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, _ := newHostedFixture(t)
			e, assignment := f.queuedInstall(t)
			revoke(t, f, e, assignment)
			f.notSent(t, e, name)
		})
	}
	t.Run("no hosted delivery", func(t *testing.T) {
		f, _ := newHostedFixture(t)
		e, _ := f.queuedInstall(t)
		f.queue = command.NewPostgresQueue(f.h.ApplicationPool())
		f.notSent(t, e, "no materialiser")
	})
}

// Self-service: the Mac's own request authorises its delivery while the offer is
// live, and withdrawing the offer ends access.
func TestHostedSelfServiceDeliveryEndsWithItsOffer(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	f.enableHosted(t)
	e := f.mac(t, 8191)
	token, _ := f.agentMac(t, e)
	offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalNotRequired)
	if request, created := f.submit(t, token, offer, "hosted"); !created || request.State != pkgcatalogue.RequestQueued {
		t.Fatalf("request state = %q, created %v; want queued", request.State, created)
	}
	_, manifestURL := f.sent(t, e)
	packageURL, body := f.fetched(t, manifestURL, f.first)
	if !bytes.Equal(body, f.readBack(t, f.item, f.first.ID)) {
		t.Fatal("self-service served other bytes")
	}
	if _, err := f.service.WithdrawSelfServiceOffer(f.ctx, f.owner, f.item, uuid.MustParse(offer.ID)); err != nil {
		t.Fatal(err)
	}
	f.refuses(t, "withdrawn offer", manifestURL, packageURL)
}

func TestHostedSelfServiceDeliveryRequiresCompanionOffer(t *testing.T) {
	t.Parallel()
	for _, boundary := range []string{"dispatch", "private fetch"} {
		t.Run(boundary, func(t *testing.T) {
			f := newSelfServiceFixture(t)
			f.enableHosted(t)
			selected, other := f.mac(t, 8191), f.mac(t, 8191)
			engine := declarative.NewPostgresEngine(f.h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
			f.optionalDevice(t, engine, selected)
			token, _ := f.agentMac(t, other)
			offer := f.offer(t, f.groupOf(t, selected, other), pkgcatalogue.ApprovalNotRequired)
			if request, created := f.submit(t, token, offer, "hosted"); !created || request.State != pkgcatalogue.RequestQueued {
				t.Fatalf("request state = %q, created %v; want queued", request.State, created)
			}

			var manifestURL, packageURL string
			if boundary == "private fetch" {
				_, manifestURL = f.sent(t, other)
				packageURL, _ = f.fetched(t, manifestURL, f.first)
			}
			// Seed the stored state of a previously fulfilled request under a
			// native-only offer. The DDM pair is assigned to the selected Mac,
			// while the other Mac retains group coverage and the queued delivery.
			err := storepkg.WithTx(f.ctx, f.h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
				scope, err := mdm.LockTargetMutationScope(f.ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{selected}})
				if err != nil {
					return err
				}
				return engine.PublishOptionalPackageTx(f.ctx, tx, scope, selected, uuid.MustParse(offer.ID))
			})
			if err != nil {
				t.Fatalf("seed native publication: %v", err)
			}

			if boundary == "dispatch" {
				f.notSent(t, other, "native-only offer")
				return
			}
			handler, err := httpapi.ComposePrivateHostedPackageRoutes(http.NotFoundHandler(), packageOrigin, f.service)
			if err != nil {
				t.Fatal(err)
			}
			for resource, signed := range map[string]string{"manifest": manifestURL, "package": packageURL} {
				if response := hostedHTTP(f.ctx, handler, signed, ""); response.Code != http.StatusNotFound {
					t.Errorf("native-only offer: cached %s status = %d, want 404", resource, response.Code)
				}
			}
		})
	}
}

func TestHostedUnattendedSelfServiceHonoursAnAgentMadeCorrelation(t *testing.T) {
	t.Parallel()
	for _, boundary := range []string{"send", "fetch"} {
		t.Run(boundary, func(t *testing.T) {
			f := newSelfServiceFixture(t)
			f.enableHosted(t)
			e := f.mac(t, 8191)
			token, device := f.agentMac(t, e)
			offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalNotRequired)
			if request, created := f.submit(t, token, offer, "hosted-before-bind"); !created || request.State != pkgcatalogue.RequestQueued {
				t.Fatalf("request state = %q, created %v; want queued", request.State, created)
			}
			if boundary == "send" {
				f.recordAgentBinding(t, e, device)
			}
			_, manifestURL := f.sent(t, e)
			if boundary == "fetch" {
				f.fetched(t, manifestURL, f.first)
				f.recordAgentBinding(t, e, device)
			}
			packageURL, body := f.fetched(t, manifestURL, f.first)
			if !bytes.Equal(body, f.readBack(t, f.item, f.first.ID)) {
				t.Fatal("agent-linked self-service delivery served other bytes")
			}
			if _, err := f.service.WithdrawSelfServiceOffer(f.ctx, f.owner, f.item, uuid.MustParse(offer.ID)); err != nil {
				t.Fatal(err)
			}
			f.refuses(t, "withdrawn offer after agent binding", manifestURL, packageURL)
			if got := f.deliveries(t, e); got != 1 {
				t.Fatalf("deliveries = %d; want only the originally issued delivery", got)
			}
		})
	}
}

// A live offer does not stand in for the request's current verified enrolment.
// Check only the shared authority read, without issuing or using signed access.
func TestHostedSelfServiceAuthorityRequiresCurrentCorrelation(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	f.enableHosted(t)
	e := f.mac(t, 8191)
	token, device := f.agentMac(t, e)
	offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalNotRequired)
	request, created := f.submit(t, token, offer, "current-correlation")
	if !created || request.State != pkgcatalogue.RequestQueued || request.DeliveryID == nil {
		t.Fatal("expected one queued self-service delivery")
	}
	delivery := uuid.MustParse(*request.DeliveryID)
	readAuthority := func() error {
		return storepkg.WithTx(f.ctx, f.h.ApplicationPool(), pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
			return f.service.CheckHostedDeliveryForTest(f.ctx, tx, delivery)
		})
	}
	if err := readAuthority(); err != nil {
		t.Fatalf("current verified correlation: %v", err)
	}
	// Group membership, the offer and the enrolment are unchanged.
	f.exec(t, `UPDATE mdm_agent_device_correlations SET status='high', confidence='high', evaluated_at=clock_timestamp() WHERE agent_device_id=$1`, device)
	if err := readAuthority(); !errors.Is(err, pkgcatalogue.ErrNotFound) {
		t.Fatalf("no current verified correlation: got %v, want ErrNotFound", err)
	}
}

// A matching command and request do not grant hosted access without an
// issuance record. Remove only that record in the synthetic database.
func TestHostedDeliveryRequiresRecordedIssuance(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	e, _ := f.queuedInstall(t)
	_, manifestURL := f.sent(t, e)
	packageURL, _ := f.fetched(t, manifestURL, f.first)
	delivery, _ := hostedParts(t, manifestURL, "manifest.plist")
	f.exec(t, `DELETE FROM mdm_hosted_package_deliveries WHERE delivery_id=$1`, delivery)
	f.refuses(t, "missing hosted issuance", manifestURL, packageURL)
}

// A missing or damaged object serves nothing, whatever the URL.
func TestHostedPackageFailsClosedOnADamagedObject(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	e, _ := f.queuedInstall(t)
	_, manifestURL := f.sent(t, e)
	packageURL, _ := f.fetched(t, manifestURL, f.first)
	root, err := os.OpenRoot(f.storeDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	object := f.first.PackageSHA256
	raw, err := root.ReadFile(object)
	if err != nil {
		t.Fatal(err)
	}
	raw[0] ^= 1
	if err := root.Remove(object); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile(object, raw, 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := f.fetch(t, packageURL); !errors.Is(err, pkgcatalogue.ErrObjectUnavailable) {
		t.Fatalf("damaged object = %v, want ErrObjectUnavailable", err)
	}
	if err := root.Remove(object); err != nil {
		t.Fatal(err)
	}
	if _, err := f.fetch(t, packageURL); !errors.Is(err, pkgcatalogue.ErrObjectUnavailable) {
		t.Fatalf("missing object = %v, want ErrObjectUnavailable", err)
	}
}

// Only the catalogue can queue a hosted delivery: a one-off request that names a
// hosted origin is refused and queues nothing.
func TestOneOffDeliveryCannotClaimAHostedOrigin(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	e := f.mac(t, 8191)
	oneOff, err := appinstall.NewService(f.h.ApplicationPool(), "https://console.example.test")
	if err != nil {
		t.Fatal(err)
	}
	digest, err := hex.DecodeString(f.first.PackageSHA256)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oneOff.Create(f.ctx, f.owner, appinstall.Input{EnrolmentID: e.String(), BundleIdentifier: "com.example.tool", ExpectedVersion: "1.2.3", HostedOrigin: packageOrigin,
		Package: appinstall.Package{URL: "https://packages.example.test/one-off.pkg", SHA256: [32]byte(digest), Size: f.first.PackageSize}}); !errors.Is(err, appinstall.ErrInvalidDelivery) || f.deliveries(t, e) != 0 {
		t.Fatalf("one-off hosted delivery = %v (deliveries %d); want ErrInvalidDelivery and none", err, f.deliveries(t, e))
	}
}

// Hosted delivery needs delivery, storage, a canonical origin and custody.
func TestEnableHostedDeliveryRefusesAnIncompleteComposition(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	for _, origin := range []string{"", "http://packages.example.test", "https://packages.example.test/", "https://packages.example.test/path", "https://user@packages.example.test", "https://packages.example.test:443"} {
		if err := f.service.EnableHostedDelivery(origin, hostedKey{}); !errors.Is(err, pkgcatalogue.ErrDeliveryUnavailable) {
			t.Errorf("origin %q = %v, want ErrDeliveryUnavailable", origin, err)
		}
	}
	if err := f.service.EnableHostedDelivery(packageOrigin, nil); !errors.Is(err, pkgcatalogue.ErrDeliveryUnavailable) {
		t.Errorf("no custody = %v, want ErrDeliveryUnavailable", err)
	}
	bare, err := pkgcatalogue.NewService(f.h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	if err := bare.EnableHostedDelivery(packageOrigin, hostedKey{}); !errors.Is(err, pkgcatalogue.ErrDeliveryUnavailable) {
		t.Errorf("no delivery or storage = %v, want ErrDeliveryUnavailable", err)
	}
	if _, err := bare.HostedManifest(f.ctx, uuid.New(), deliveryurl.Access{}); !errors.Is(err, pkgcatalogue.ErrNotFound) {
		t.Errorf("a manifest without hosted delivery = %v, want ErrNotFound", err)
	}
}

func TestVerifyHostedRefusalsAreExpectedRollbacks(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	e, _ := f.queuedInstall(t)
	_, manifestURL := f.sent(t, e)
	packageURL, _ := f.fetched(t, manifestURL, f.first)
	id, manifestAccess := hostedParts(t, manifestURL, "manifest.plist")
	_, packageAccess := hostedParts(t, packageURL, "package.pkg")

	var logs bytes.Buffer
	ctx := obs.WithLogger(f.ctx, slog.New(slog.NewJSONHandler(&logs, nil)))
	if _, err := f.service.HostedManifest(ctx, uuid.New(), manifestAccess); !errors.Is(err, pkgcatalogue.ErrNotFound) {
		t.Fatalf("unknown delivery = %v, want ErrNotFound", err)
	}
	if _, err := f.service.HostedManifest(ctx, id, packageAccess); !errors.Is(err, pkgcatalogue.ErrNotFound) {
		t.Fatalf("refused signature = %v, want ErrNotFound", err)
	}
	if strings.Contains(logs.String(), string(obs.EventTransactionFailed)) || logs.Len() != 0 {
		t.Fatalf("expected rollback logged store failure: %s", logs.String())
	}
}
