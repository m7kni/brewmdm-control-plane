package cohort

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"math/big"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// seedStatusSigner constructs a parseable certificate associated with the
// device channel, the kind a status report's signer must be.
func seedStatusSigner(t *testing.T, h *testdb.Harness, channel string) []byte {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(der)
	if _, err := h.AdminPool().Exec(t.Context(), `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, channel, digest[:]); err != nil {
		t.Fatal(err)
	}
	return der
}

// The enforce-latest device reads take each device's hardware model and OS
// version from the typed status facts it reported, place the device by its
// current cohort role, and apply the per-role filter. Devices that reported
// nothing, partly, or are no longer managed are placed, partly placed, or
// absent exactly as the full update preview reads them.
func TestLatestDeviceReadsTakeReportedFactsAndApplyTheRoleFilter(t *testing.T) {
	t.Parallel()
	h := cohortDB(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	owner := cohortSession(t, h, "owner")
	// Devices 1..5: odd are servers, even laptops (seedLatestFleet).
	seedLatestFleet(t, h, 5, owner.UserID)
	service, err := NewService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	service.readAhead = 16 // One window for this fixture, independent of production tuning.
	enrolment := func(i int) uuid.UUID {
		t.Helper()
		var id uuid.UUID
		if err := h.AdminPool().QueryRow(ctx, `SELECT md5('e'||$1::int)::uuid`, i).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	// A status report is validated against the device's recorded platform and OS.
	if _, err := h.AdminPool().Exec(ctx, `UPDATE mdm_devices SET operating_system='macOS',os_version='27.0'`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=true`); err != nil {
		t.Fatal(err)
	}
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	report := func(i int, items string) {
		t.Helper()
		id, channel := enrolment(i), fmt.Sprintf("cost-%d", i)
		if err := engine.Enable(ctx, id, "latest-devices-test"); err != nil {
			t.Fatal(err)
		}
		if _, err := engine.Serve(ctx, declarative.Request{EnrolmentID: id, Channel: mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, SignerCertificateDER: seedStatusSigner(t, h, channel), Endpoint: "status", Data: []byte(`{"StatusItems":{` + items + `},"Errors":[]}`)}); err != nil {
			t.Fatal(err)
		}
	}
	report(1, `"softwareupdate.device-id":"J700AP","device.operating-system.version":"27.0"`)
	report(2, `"softwareupdate.device-id":"J701AP","device.operating-system.version":"26.5"`)
	report(4, `"device.operating-system.version":"26.4"`)
	// Device 3 reported nothing. Device 5 checked out.
	if _, err := h.AdminPool().Exec(ctx, `UPDATE mdm_enrolments SET checked_out=true WHERE id=$1`, enrolment(5)); err != nil {
		t.Fatal(err)
	}

	want := map[string]map[uuid.UUID]softwareupdate.LatestDevice{
		"server": {
			enrolment(1): {ID: enrolment(1).String(), Hardware: "J700AP", OSVersion: "27.0"},
			enrolment(3): {ID: enrolment(3).String()},
		},
		"laptop": {
			enrolment(2): {ID: enrolment(2).String(), Hardware: "J701AP", OSVersion: "26.5"},
			enrolment(4): {ID: enrolment(4).String(), OSVersion: "26.4"},
		},
	}
	check := func(label string, got []softwareupdate.LatestDevice, role string) {
		t.Helper()
		if len(got) != len(want[role]) {
			t.Fatalf("%s %s: %d devices, want %d: %+v", label, role, len(got), len(want[role]), got)
		}
		for _, device := range got {
			id := uuid.MustParse(device.ID)
			if expected, ok := want[role][id]; !ok || device != expected {
				t.Fatalf("%s %s: device %+v, want %+v", label, role, device, want[role][id])
			}
		}
	}
	read := func(operation func(tx pgx.Tx)) {
		t.Helper()
		tx, err := h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		operation(tx)
	}
	read(func(tx pgx.Tx) {
		// Compare every reported value and its immutable receipt against
		// the single-enrolment reader, including the device with no model.
		reported := []uuid.UUID{enrolment(1), enrolment(2), enrolment(4)}
		batch, err := softwareupdate.ReadLatestDeviceFactsTx(ctx, tx, reported)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range reported {
			single, err := softwareupdate.ReadDeviceUpdateFactsTx(ctx, tx, id)
			if err != nil || !reflect.DeepEqual(batch[id], &single) {
				t.Fatalf("window changed reported facts or receipts: %v", err)
			}
		}
		var statements atomic.Int64
		all, complete, err := service.LatestDevices(ctx, countingTx{tx, &statements})
		if got := statements.Load(); got > 4 {
			t.Errorf("latest devices needed %d statements, want at most one each for IDs, roles, status and receipts", got)
		}
		if err != nil || !complete {
			t.Fatalf("LatestDevices complete=%v (%v)", complete, err)
		}
		for _, role := range softwareupdate.LatestRoles {
			check("LatestDevices", all[role], role)
		}
		for _, role := range softwareupdate.LatestRoles {
			got, complete, err := service.LatestRoleDevices(ctx, tx, role)
			if err != nil || !complete {
				t.Fatalf("LatestRoleDevices(%s) complete=%v (%v)", role, complete, err)
			}
			check("LatestRoleDevices", got, role)
		}
		if got, _, err := service.LatestRoleDevices(ctx, tx, "kiosk"); err != nil || len(got) != 0 {
			t.Fatalf("LatestRoleDevices(kiosk) = %+v (%v)", got, err)
		}
		if complete, err := service.LatestDevicesComplete(ctx, tx); err != nil || !complete {
			t.Fatalf("LatestDevicesComplete = %v (%v)", complete, err)
		}
	})

	// Extend the same fleet with two eligible mobile devices and two visible
	// refusals: DDM without advertised capability, and no DDM at all.
	const mobileRole = softwareupdate.LatestIOSRole
	const capabilities = `,"management.client-capabilities":{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.softwareupdate.enforcement.specific"]}}}`
	want[mobileRole] = map[uuid.UUID]softwareupdate.LatestDevice{}
	for i, mobile := range []struct{ family, model, advertised, refusal string }{
		{"iPhone", "iPhone99,1", capabilities, ""},
		{"iPad", "iPad99,1", capabilities, ""},
		{"iPad", "iPad99,2", "", "The device has not reported support for declarative update enforcement and its activation."},
		{"iPhone", "", "", mdmboundary.IOSCohortUpdateDDMNotEnabled},
	} {
		n := i + 6
		id, channel := enrolment(n), fmt.Sprintf("cost-%d", n)
		if _, err := h.AdminPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'ios',$2,'iOS','27.0',$3)`, channel, mobile.family, uuid.New()); err != nil {
			t.Fatal(err)
		}
		if _, err := h.AdminPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES($1,$2,$2,'device','com.apple.mgmt.synthetic','magic','aa',true,1,true)`, id, channel); err != nil {
			t.Fatal(err)
		}
		result := softwareupdate.LatestDevice{ID: id.String(), Refusal: mobile.refusal}
		if mobile.model != "" {
			if _, err := h.AdminPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, id); err != nil {
				t.Fatal(err)
			}
			report(n, fmt.Sprintf(`"device.model.identifier":%q,"device.operating-system.version":"27.0"%s`, mobile.model, mobile.advertised))
			result.Hardware, result.OSVersion = mobile.model, "27.0"
		}
		want[mobileRole][id] = result
	}
	read(func(tx pgx.Tx) {
		var statements atomic.Int64
		counted := countingTx{tx, &statements}
		all, complete, err := service.LatestDevices(ctx, counted)
		if err != nil || !complete {
			t.Fatalf("mixed LatestDevices complete=%v (%v)", complete, err)
		}
		for _, role := range softwareupdate.LatestRoles {
			check("mixed LatestDevices", all[role], role)
		}
		// One window adds at most three mobile eligibility reads to the Mac-only budget.
		if got := statements.Load(); got > 7 {
			t.Errorf("mixed latest devices needed %d statements, want at most 7", got)
		}
		for _, role := range softwareupdate.LatestRoles {
			statements.Store(0)
			devices, complete, err := service.LatestRoleDevices(ctx, counted, role)
			if err != nil || !complete {
				t.Fatalf("mixed LatestRoleDevices(%s) complete=%v (%v)", role, complete, err)
			}
			check("mixed LatestRoleDevices", devices, role)
			// A Mac role must not read mobile eligibility. The iOS role skips Mac roles.
			var budget int64 = 4
			if role == mobileRole {
				budget = 6
			}
			if got := statements.Load(); got > budget {
				t.Errorf("mixed latest role %s needed %d statements, want at most %d", role, got, budget)
			}
		}
	})

	// Past the target bound every read says the list is partial, and a partial list
	// is cut at the bound.
	service.limits.Targets = 3
	read(func(tx pgx.Tx) {
		if complete, err := service.LatestDevicesComplete(ctx, tx); err != nil || complete {
			t.Fatalf("LatestDevicesComplete over the bound = %v (%v)", complete, err)
		}
		all, complete, err := service.LatestDevices(ctx, tx)
		total := 0
		for _, role := range softwareupdate.LatestRoles {
			total += len(all[role])
		}
		if err != nil || complete || total > 3 {
			t.Fatalf("LatestDevices over the bound complete=%v devices=%d (%v)", complete, total, err)
		}
		if _, complete, err := service.LatestRoleDevices(ctx, tx, "server"); err != nil || complete {
			t.Fatalf("LatestRoleDevices over the bound complete=%v (%v)", complete, err)
		}
	})
}
