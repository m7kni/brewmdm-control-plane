package enrol

import (
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	wire "github.com/micromdm/nanomdm/mdm"
)

func TestACMEDeviceRecordAtAuthenticate(t *testing.T) {
	for _, tc := range []struct {
		name, attested, stored string
		existing, refuse       bool
	}{
		{"first enrolment", "PROVISIONING", "", false, false},
		{"same serial", "PROVISIONING", "SERIAL", true, false},
		{"different serial", "PROVISIONING", "OTHER", true, true},
		{"no stored serial", "PROVISIONING", "", true, true},
		{"same UDID", "UDID", "", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDeviceIdentityFixture(t, time.Hour, true)
			leaf, _, _ := issueAttestedFixtureWithUDID(t, f, f.challenge, tc.attested)
			digest := sha256.Sum256(leaf.Raw)
			var recorded bool
			if err := f.pool.QueryRow(f.ctx, `SELECT attested_serial='SERIAL' AND attested_udid=$2 FROM mdm_acme_enrolment_attestations WHERE certificate_sha256=$1`, digest[:], tc.attested).Scan(&recorded); err != nil || !recorded {
				t.Fatalf("attestation receipt: %v", err)
			}
			if tc.existing {
				if _, err := f.pool.Exec(f.ctx, `INSERT INTO mdm_devices(device_channel_id,serial_number) VALUES('UDID',NULLIF($1::text,''))`, tc.stored); err != nil {
					t.Fatal(err)
				}
			}
			service := renewalCheckin(t, f)
			// The message always supplies the attested serial, even when the prior
			// record has no serial or records a different one.
			message := &wire.Authenticate{Enrollment: wire.Enrollment{UDID: "UDID"}, SerialNumber: "SERIAL", Raw: []byte(`<?xml version="1.0"?><plist version="1.0"><dict><key>MessageType</key><string>Authenticate</string><key>UDID</key><string>UDID</string><key>SerialNumber</key><string>SERIAL</string></dict></plist>`)}
			var previous uuid.UUID
			for attempt := range 2 {
				err := service.AuthenticateWithCertificate(f.ctx, leaf, message)
				if tc.refuse {
					if !errors.Is(err, checkin.ErrUnauthenticated) {
						t.Fatalf("expected record refusal, got %v", err)
					}
					var unchanged bool
					if err := f.pool.QueryRow(f.ctx, `SELECT serial_number IS NOT DISTINCT FROM NULLIF($1::text,'') AND authentication_generation IS NULL FROM mdm_devices WHERE device_channel_id='UDID'`, tc.stored).Scan(&unchanged); err != nil || !unchanged {
						t.Fatalf("prior record changed: %v", err)
					}
					continue
				}
				if err != nil {
					t.Fatalf("expected compatible device record on attempt %d: %v", attempt+1, err)
				}
				var generation uuid.UUID
				if err := f.pool.QueryRow(f.ctx, `SELECT authentication_generation FROM mdm_devices WHERE device_channel_id='UDID' AND serial_number='SERIAL'`).Scan(&generation); err != nil || generation == uuid.Nil || attempt > 0 && generation != previous {
					t.Fatalf("unexpected generation on attempt %d: %v", attempt+1, err)
				}
				previous = generation
			}
		})
	}
}
