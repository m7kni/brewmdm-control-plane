//go:build !no_testdb

package command

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

// A SCEP identity revoked_at is authoritative at Connect. The association row
// survives a revocation, so resolving from the association alone would keep
// accepting results from the revoked certificate.
func TestResolveEnrolmentRefusesRevokedSCEPIdentityWithSurvivingAssociation(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	harness := startCommandSchema(t)
	pool := harness.ApplicationPool()
	live := &x509.Certificate{Raw: []byte("live scep identity")}
	revoked := &x509.Certificate{Raw: []byte("revoked scep identity")}
	liveID := seedQueueEnrolment(ctx, t, harness, "live-device")
	revokedID := seedQueueEnrolment(ctx, t, harness, "revoked-device")
	for device, certificate := range map[string]*x509.Certificate{"live-device": live, "revoked-device": revoked} {
		digest := sha256.Sum256(certificate.Raw)
		if _, err := pool.Exec(ctx, `INSERT INTO mdm_scep_identities (certificate_sha256, certificate_der, expires_at, device_channel_id) VALUES ($1,$2,clock_timestamp()+interval '1 day',$3)`, digest[:], certificate.Raw, device); err != nil {
			t.Fatal(err)
		}
		seedCertificateAssociation(ctx, t, harness, device, certificate)
	}
	queue := NewPostgresQueue(pool)

	// Both resolve before the revocation, so the refusal below cannot come
	// from a fixture that never resolved.
	for certificate, want := range map[*x509.Certificate]struct {
		device string
		id     uuid.UUID
	}{live: {"live-device", liveID}, revoked: {"revoked-device", revokedID}} {
		if got, err := queue.ResolveEnrolment(ctx, certificate, deviceEnrolment(want.device)); err != nil || got != want.id {
			t.Fatalf("ResolveEnrolment(%s) before revocation = %v, %v, want %v, nil", want.device, got, err, want.id)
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

	if _, err := queue.ResolveEnrolment(ctx, revoked, deviceEnrolment("revoked-device")); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("ResolveEnrolment() with a revoked identity error = %v, want ErrUnauthenticated", err)
	}
	if got, err := queue.ResolveEnrolment(ctx, live, deviceEnrolment("live-device")); err != nil || got != liveID {
		t.Fatalf("ResolveEnrolment() with an unrevoked identity = %v, %v, want %v, nil", got, err, liveID)
	}
}
