package checkin

import (
	"context"
	"crypto/x509"
	"errors"
	"io/fs"
	"os"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/plist"
)

// A User Enrollment is stored under its EnrollmentID with no serial number or
// UDID, and the EnrollmentID and UDID namespaces cannot claim each other's
// channel in either order.
func TestUserEnrollmentAuthenticateKeepsNamespacesApart(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	files := fstest.MapFS{}
	names, err := fs.Glob(os.DirFS("../../../db/schema"), "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		data, readErr := fs.ReadFile(os.DirFS("../../../db/schema"), name)
		if readErr != nil {
			t.Fatal(readErr)
		}
		files[name] = &fstest.MapFile{Data: data}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	service := NewPostgresService(harness.ApplicationPool(), nil)
	certificate := func(label string) *x509.Certificate { return &x509.Certificate{Raw: []byte("constructed " + label)} }
	authenticate := func(label string, enrollment mdm.Enrollment, serial string) error {
		raw, marshalErr := plist.Marshal(map[string]any{"MessageType": "Authenticate", "Topic": "com.apple.mgmt.test"})
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		return service.AuthenticateWithCertificate(ctx, certificate(label), &mdm.Authenticate{Enrollment: enrollment, Topic: "com.apple.mgmt.test", SerialNumber: serial, Raw: raw})
	}
	pool := harness.ApplicationPool()

	// A User Enrollment authenticates by EnrollmentID alone and keeps no identifier.
	if err := authenticate("user enrollment", mdm.Enrollment{EnrollmentID: "ue-enrollment-id"}, ""); err != nil {
		t.Fatalf("User Enrollment Authenticate: %v", err)
	}
	var serial, hardware, provisioning *string
	if err := pool.QueryRow(ctx, `SELECT serial_number,hardware_udid,provisioning_udid FROM mdm_devices WHERE device_channel_id='ue-enrollment-id'`).Scan(&serial, &hardware, &provisioning); err != nil || serial != nil || hardware != nil || provisioning != nil {
		t.Fatalf("User Enrollment device row = serial %v hardware %v provisioning %v, error %v", serial, hardware, provisioning, err)
	}
	// An Authenticate that presents both identities, or an EnrollmentID with a serial number, is refused.
	if err := authenticate("claims both", mdm.Enrollment{UDID: "claims-both", EnrollmentID: "claims-both"}, ""); err == nil {
		t.Fatal("an Authenticate claiming both namespaces was accepted")
	}
	if err := authenticate("user enrollment serial", mdm.Enrollment{EnrollmentID: "ue-enrollment-id"}, "SERIAL-CLAIM"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("a User Enrollment claiming a serial number: %v", err)
	}
	// A device channel that already has a serial number cannot be claimed as a User Enrollment.
	if err := authenticate("device", mdm.Enrollment{UDID: "udid-channel"}, "DEVICE-SERIAL"); err != nil {
		t.Fatalf("device Authenticate: %v", err)
	}
	if err := authenticate("user enrollment on a udid", mdm.Enrollment{EnrollmentID: "udid-channel"}, ""); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("an EnrollmentID equal to a UDID claimed the device channel: %v", err)
	}
	// A channel that holds a User Enrollment enrolment cannot be claimed as a device.
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,'ue-enrollment-id','ue-enrollment-id','user-enrollment-device',true,'topic','magic','aa',1)`, uuid.New()); err != nil {
		t.Fatal(err)
	}
	if err := authenticate("device on an enrollment id", mdm.Enrollment{UDID: "ue-enrollment-id"}, "OTHER-SERIAL"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("a UDID equal to an EnrollmentID claimed the User Enrollment channel: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT serial_number FROM mdm_devices WHERE device_channel_id='ue-enrollment-id'`).Scan(&serial); err != nil || serial != nil {
		t.Fatalf("the User Enrollment channel gained a serial number: %v %v", serial, err)
	}
}

// A channel stays in the namespace it first authenticated in, in both
// directions, even though a User Enrollment carries no serial number or UDID to
// expose the collision.
func TestUserEnrollmentTokenUpdateRefusesTheOtherNamespace(t *testing.T) {
	t.Parallel()
	h := signerHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	service := NewPostgresService(h.ApplicationPool(), nil)
	service.RequireIssuedIdentity()
	for _, test := range []struct {
		name, channel     string
		first, other      mdm.Enrollment
		wantEnrolmentType string
	}{
		{"user enrollment first", "namespace-ue-first", mdm.Enrollment{EnrollmentID: "namespace-ue-first"}, mdm.Enrollment{UDID: "namespace-ue-first"}, "user-enrollment-device"},
		{"device first", "namespace-device-first", mdm.Enrollment{UDID: "namespace-device-first"}, mdm.Enrollment{EnrollmentID: "namespace-device-first"}, "device"},
	} {
		t.Run(test.name, func(t *testing.T) {
			certificate := localCheckinCertificate(t)
			seedIssuedProfileIdentity(t, h, certificate, 1)
			raw, err := plist.Marshal(map[string]any{"MessageType": "Authenticate", "Topic": "com.apple.mgmt.test"})
			if err != nil {
				t.Fatal(err)
			}
			if err := service.AuthenticateWithCertificate(ctx, certificate, &mdm.Authenticate{Enrollment: test.first, Topic: "com.apple.mgmt.test", Raw: raw}); err != nil {
				t.Fatal(err)
			}
			token := func(enrollment mdm.Enrollment) *mdm.TokenUpdate {
				message := &mdm.TokenUpdate{Enrollment: enrollment, Push: mdm.Push{Topic: "topic", PushMagic: "magic"}}
				if err := message.SetTokenString("00"); err != nil {
					t.Fatal(err)
				}
				return message
			}
			if err := service.TokenUpdateWithCertificate(ctx, certificate, token(test.other)); !errors.Is(err, ErrUnauthenticated) {
				t.Fatalf("TokenUpdate from the other namespace: %v", err)
			}
			var rows int
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_enrolments WHERE device_channel_id=$1`, test.channel).Scan(&rows); err != nil || rows != 0 {
				t.Fatalf("a refused TokenUpdate left %d enrolments, error %v", rows, err)
			}
			// The namespace that authenticated still enrols.
			if err := service.TokenUpdateWithCertificate(ctx, certificate, token(test.first)); err != nil {
				t.Fatalf("TokenUpdate from the authenticated namespace: %v", err)
			}
			var kind string
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT enrolment_type FROM mdm_enrolments WHERE device_channel_id=$1`, test.channel).Scan(&kind); err != nil || kind != test.wantEnrolmentType {
				t.Fatalf("enrolment type = %q, error %v, want %q", kind, err, test.wantEnrolmentType)
			}
		})
	}
}
