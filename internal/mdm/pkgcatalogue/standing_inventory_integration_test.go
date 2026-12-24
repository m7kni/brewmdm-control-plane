package pkgcatalogue_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/plist"
)

// standingSigner gives the in-process Mac a disposable certificate and
// synthetic association. No network or issued credential is involved.
func (f deliveryFixture) standingSigner(t *testing.T, e uuid.UUID) (*x509.Certificate, string) {
	t.Helper()
	var channel string
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, e).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(der)
	f.exec(t, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, channel, digest[:])
	return &x509.Certificate{Raw: der}, channel
}

// answerStandingInventory reports the in-flight list and returns a responder
// for the same command and synthetic signer if the fixture needs a replay.
func (f deliveryFixture) answerStandingInventory(t *testing.T, e uuid.UUID, body map[string]any) func(map[string]any) {
	t.Helper()
	id, kind := f.next(t, e)
	if kind != "InstalledApplicationList" {
		t.Fatalf("sent %s, want installed application list", kind)
	}
	cert, channel := f.standingSigner(t, e)
	respond := func(body map[string]any) {
		t.Helper()
		body["CommandUUID"], body["Status"], body["UDID"] = id, "Acknowledged", channel
		raw, err := plist.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.queue.ReportAndNextWithCertificate(f.ctx, e, cert, &mdm.Enrollment{UDID: channel}, command.Result{
			CommandUUID: id, Status: "Acknowledged", Raw: raw,
		}); err != nil {
			t.Fatal(err)
		}
	}
	respond(body)
	return respond
}

func (f deliveryFixture) ageStandingInventory(t *testing.T, e uuid.UUID, age time.Duration) {
	t.Helper()
	// Migration-role fixture clock only. The application role cannot update
	// receipts. The ordinary display projection remains untouched.
	f.exec(t, `UPDATE mdm_catalogue_inventory_receipts SET received_at=received_at-make_interval(secs => $2) WHERE enrolment_id=$1`, e, age.Seconds())
}

func (f deliveryFixture) standingWorkerTarget(t *testing.T) (enrolment, endpoint uuid.UUID) {
	t.Helper()
	enrolment = f.mac(t, 8191)
	_, endpoint = f.silentMac(t, enrolment)
	group := f.group(t, enrolment)
	f.exec(t, `DELETE FROM device_group_enrolment_membership_spans WHERE group_id=$1`, group)
	f.exec(t, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, group, endpoint)
	f.recordAgentBinding(t, enrolment, endpoint)
	assign(t, f, "group", group, pkgcatalogue.PolicyFixed, f.first.ID)
	if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, enrolment.String(), "InstalledApplicationList"); err != nil {
		t.Fatal(err)
	}
	f.answerStandingInventory(t, enrolment, apps())
	worker, err := pkgcatalogue.NewAssignmentSweep(f.service)
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	if got := f.deliveries(t, enrolment); got != 1 {
		t.Fatalf("worker queued %d deliveries, want one for verified agent-only coverage", got)
	}
	return enrolment, endpoint
}

func TestStandingCatalogueWorkerAdmitsAgentOnlyCoverageWithExactInventory(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	e, _ := f.standingWorkerTarget(t)
	if got := f.count(t, `SELECT count(*) FROM mdm_package_catalogue_delivery_attempts a
 JOIN mdm_catalogue_inventory_receipts p ON p.queue_id=a.inventory_queue_id AND p.enrolment_id=a.enrolment_id
  AND p.authentication_generation=a.authentication_generation AND p.raw_payload IS NOT NULL
 JOIN mdm_enrolment_queue q ON q.id=p.queue_id AND q.command_id=p.command_id AND q.enrolment_id=p.enrolment_id
 JOIN mdm_devices dev ON dev.device_channel_id=p.device_channel_id AND dev.authentication_generation=p.authentication_generation
 JOIN mdm_commands c ON c.id=q.command_id AND c.request_type='InstalledApplicationList'
 WHERE a.enrolment_id=$1 AND a.queued_by_scheduler AND q.state='acknowledged'`, e); got != 1 {
		t.Fatalf("found %d attempts with the exact authenticated observation, want one", got)
	}
	_, manifest := f.sent(t, e)
	f.fetched(t, manifest, f.first)
}

func TestStandingCatalogueDeliveryLosesCoverageOnVerifiedRebind(t *testing.T) {
	t.Parallel()
	for _, boundary := range []string{"send", "fetch"} {
		t.Run(boundary, func(t *testing.T) {
			f, _ := newHostedFixture(t)
			e, original := f.standingWorkerTarget(t)
			var manifest, pkg string
			if boundary == "fetch" {
				_, manifest = f.sent(t, e)
				pkg, _ = f.fetched(t, manifest, f.first)
			}
			replacement := uuid.New()
			f.exec(t, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix)
 VALUES($1,'Replacement fixture','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, replacement, f.owner.UserID)
			f.exec(t, `UPDATE mdm_agent_device_correlations SET agent_device_id=$1 WHERE agent_device_id=$2 AND status='verified'`, replacement, original)
			if got := f.count(t, `SELECT count(*) FROM mdm_package_catalogue_delivery_attempts a
 JOIN mdm_enrolments e ON e.id=a.enrolment_id
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=a.authentication_generation
 JOIN mdm_agent_device_correlations c ON c.device_channel_id=d.device_channel_id AND c.status='verified'
 WHERE e.id=$1 AND c.agent_device_id=$2`, e, replacement); got != 1 {
				t.Fatal("fixture did not change only the verified binding within the same generation")
			}
			if boundary == "send" {
				f.notSent(t, e, "rebound to an endpoint outside the assigned group")
			} else {
				f.refuses(t, "rebound to an endpoint outside the assigned group", manifest, pkg)
			}
		})
	}
}

func TestStandingCatalogueDeliveryRequiresFreshCitedInventory(t *testing.T) {
	t.Parallel()
	for _, boundary := range []string{"send", "fetch"} {
		t.Run(boundary, func(t *testing.T) {
			f, _ := newHostedFixture(t)
			e, _ := f.standingWorkerTarget(t)
			var manifest, pkg string
			if boundary == "fetch" {
				_, manifest = f.sent(t, e)
				pkg, _ = f.fetched(t, manifest, f.first)
			}
			limits, err := pkgcatalogue.LimitsV1()
			if err != nil {
				t.Fatal(err)
			}
			f.ageStandingInventory(t, e, limits.InventoryFreshness+time.Minute)
			if boundary == "send" {
				f.notSent(t, e, "the cited observation aged out")
			} else {
				f.refuses(t, "the cited observation aged out", manifest, pkg)
			}
		})
	}
}
