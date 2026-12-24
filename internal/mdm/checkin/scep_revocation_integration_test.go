package checkin

import (
	"context"
	"crypto/sha256"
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
)

// A SCEP identity revoked_at is authoritative at check-in. The association row
// survives a revocation, so authorising from the association alone would keep
// accepting the revoked certificate.
func TestCheckinAuthorizationRefusesRevokedSCEPIdentityWithSurvivingAssociation(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	files := fstest.MapFS{}
	names, err := fs.Glob(os.DirFS("../../../db/schema"), "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		data, err := fs.ReadFile(os.DirFS("../../../db/schema"), name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: data}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	pool := harness.ApplicationPool()
	service := NewPostgresService(pool, nil)

	seed := func(deviceID string, certificate *x509.Certificate) {
		t.Helper()
		digest := sha256.Sum256(certificate.Raw)
		for _, statement := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO mdm_devices (device_channel_id) VALUES ($1)`, []any{deviceID}},
			{`INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, enrolment_type, enabled, topic, push_magic, token_hex, token_update_tally) VALUES ($1,$2,$2,'device',true,'topic','magic','00',1)`, []any{uuid.New(), deviceID}},
			{`INSERT INTO mdm_scep_identities (certificate_sha256, certificate_der, expires_at, device_channel_id) VALUES ($1,$2,clock_timestamp()+interval '1 day',$3)`, []any{digest[:], certificate.Raw, deviceID}},
			{`INSERT INTO mdm_certificate_auth_associations (device_channel_id, certificate_sha256) VALUES ($1,$2)`, []any{deviceID, digest[:]}},
		} {
			if _, err := pool.Exec(ctx, statement.sql, statement.args...); err != nil {
				t.Fatalf("seed %s: %v", deviceID, err)
			}
		}
	}
	live := &x509.Certificate{Raw: []byte("live scep identity")}
	revoked := &x509.Certificate{Raw: []byte("revoked scep identity")}
	seed("live-device", live)
	seed("revoked-device", revoked)

	paths := []struct {
		name string
		call func(*x509.Certificate, string) error
	}{
		{"authorize", func(c *x509.Certificate, udid string) error {
			return service.AuthorizeCertificate(ctx, c, &mdm.Enrollment{UDID: udid})
		}},
		{"token-update", func(c *x509.Certificate, udid string) error {
			return service.AuthorizeTokenUpdate(ctx, c, &mdm.Enrollment{UDID: udid})
		}},
		{"set-bootstrap-token", func(c *x509.Certificate, udid string) error {
			return service.AuthorizeSetBootstrapToken(ctx, c, &mdm.Enrollment{UDID: udid})
		}},
	}
	// Both identities authorise before the revocation, so the refusals below
	// cannot come from a fixture that never authorised.
	for _, path := range paths {
		for _, device := range []struct {
			certificate *x509.Certificate
			udid        string
		}{{live, "live-device"}, {revoked, "revoked-device"}} {
			if err := path.call(device.certificate, device.udid); err != nil {
				t.Fatalf("%s before revocation for %s: %v", path.name, device.udid, err)
			}
		}
	}

	digest := sha256.Sum256(revoked.Raw)
	if _, err := pool.Exec(ctx, `UPDATE mdm_scep_identities SET revoked_at=clock_timestamp() WHERE certificate_sha256=$1`, digest[:]); err != nil {
		t.Fatal(err)
	}
	var associations int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_certificate_auth_associations WHERE certificate_sha256=$1`, digest[:]).Scan(&associations); err != nil || associations != 1 {
		t.Fatalf("association must survive the revocation: count=%d err=%v", associations, err)
	}

	for _, path := range paths {
		if err := path.call(revoked, "revoked-device"); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("%s with a revoked identity: error=%v, want ErrUnauthenticated", path.name, err)
		}
		if err := path.call(live, "live-device"); err != nil {
			t.Fatalf("%s with an unrevoked identity: %v", path.name, err)
		}
	}
}
