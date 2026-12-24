package checkin

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/plist"
)

// These tests need the rights_kind column and the User Enrollment kind
// triggers (#361, account-driven enrolment). They land with that migration.

// seedIssuedProfileIdentityKind is seedIssuedProfileIdentity with an explicit
// issued rights kind.
func seedIssuedProfileIdentityKind(t *testing.T, harness *testdb.Harness, certificate *x509.Certificate, kind string, rights int) []byte {
	t.Helper()
	ctx := context.Background()
	challengeDigest := sha256.Sum256(append([]byte("issued profile:"), certificate.Raw...))
	certificateDigest := sha256.Sum256(certificate.Raw)
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_scep_challenges (digest, expires_at, consumed_at) VALUES ($1, clock_timestamp() + interval '1 hour', clock_timestamp())`, []any{challengeDigest[:]}},
		{`INSERT INTO mdm_issued_profile_rights (challenge_sha256, rights_kind, rights_mask) VALUES ($1, $2, $3)`, []any{challengeDigest[:], kind, rights}},
		{`INSERT INTO mdm_scep_identities (certificate_sha256, certificate_der, expires_at) VALUES ($1, $2, $3)`, []any{certificateDigest[:], certificate.Raw, certificate.NotAfter}},
		{`INSERT INTO mdm_issued_profile_identities (certificate_sha256, challenge_sha256) VALUES ($1, $2)`, []any{certificateDigest[:], challengeDigest[:]}},
	} {
		if _, err := harness.MigrationPool().Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	return challengeDigest[:]
}

func kindAuthenticate(ctx context.Context, t *testing.T, service *PostgresService, certificate *x509.Certificate, enrollment mdm.Enrollment) error {
	t.Helper()
	raw, err := plist.Marshal(map[string]any{"MessageType": "Authenticate", "Topic": "com.apple.mgmt.test"})
	if err != nil {
		t.Fatal(err)
	}
	return service.AuthenticateWithCertificate(ctx, certificate, &mdm.Authenticate{Enrollment: enrollment, Topic: "com.apple.mgmt.test", Raw: raw})
}

func requireConstraint(t *testing.T, err error, code, constraint string) {
	t.Helper()
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != code || pg.ConstraintName != constraint {
		t.Fatalf("error = %v, want %s on %s", err, code, constraint)
	}
}

// A User Enrolment profile's fixed kind reaches the current rights at first
// TokenUpdate and the archive at the next Authenticate unchanged.
func TestFixedUserEnrollmentRightsKindSurvivesTokenUpdateAndArchive(t *testing.T) {
	t.Parallel()
	h := signerHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	service := NewPostgresService(h.ApplicationPool(), nil)
	service.RequireIssuedIdentity()
	channel := mdm.Enrollment{EnrollmentID: "fixed-kind-user-enrollment"}

	first := localCheckinCertificate(t)
	firstChallenge := seedIssuedProfileIdentityKind(t, h, first, "fixed-user-enrollment", 0)
	if err := kindAuthenticate(ctx, t, service, first, channel); err != nil {
		t.Fatalf("User Enrollment Authenticate with a fixed-kind identity: %v", err)
	}
	if err := service.TokenUpdateWithCertificate(ctx, first, rightsToken(t, channel)); err != nil {
		t.Fatalf("User Enrollment TokenUpdate with a fixed-kind identity: %v", err)
	}
	var kind string
	var mask int64
	if err := h.MigrationPool().QueryRow(ctx, `SELECT r.rights_kind,r.rights_mask FROM mdm_issued_access_rights r JOIN mdm_enrolments e ON e.id=r.enrolment_id WHERE e.device_channel_id=$1`, channel.EnrollmentID).Scan(&kind, &mask); err != nil {
		t.Fatal(err)
	}
	if kind != "fixed-user-enrollment" || mask != 0 {
		t.Fatalf("current rights = %s/%d, want fixed-user-enrollment/0", kind, mask)
	}

	second := localCheckinCertificate(t)
	seedIssuedProfileIdentityKind(t, h, second, "fixed-user-enrollment", 0)
	releaseChannelForReenrolment(t, h, channel.EnrollmentID)
	if err := kindAuthenticate(ctx, t, service, second, channel); err != nil {
		t.Fatalf("User Enrollment re-Authenticate: %v", err)
	}
	firstDigest := sha256.Sum256(first.Raw)
	var archived int
	if err := h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_issued_access_rights_archive WHERE certificate_sha256=$1 AND challenge_sha256=$2 AND rights_kind='fixed-user-enrollment' AND rights_mask=0`, firstDigest[:], firstChallenge).Scan(&archived); err != nil {
		t.Fatal(err)
	}
	if archived != 1 {
		t.Fatalf("archived fixed-kind rows = %d, want 1", archived)
	}
}

// A device that finishes SCEP with a User Enrolment profile and then
// authenticates with a UDID is refused at Authenticate, and nothing is kept.
// The same flow with a declared mask authenticates, so the refusal is the kind.
func TestFixedUserEnrollmentIdentityCannotAuthenticateInTheDeviceNamespace(t *testing.T) {
	t.Parallel()
	h := signerHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	service := NewPostgresService(h.ApplicationPool(), nil)
	service.RequireIssuedIdentity()

	fixed := localCheckinCertificate(t)
	seedIssuedProfileIdentityKind(t, h, fixed, "fixed-user-enrollment", 0)
	if err := kindAuthenticate(ctx, t, service, fixed, mdm.Enrollment{UDID: "fixed-kind-udid"}); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("fixed-kind identity on a UDID channel: %v, want unauthenticated", err)
	}
	digest := sha256.Sum256(fixed.Raw)
	var associations, devices int
	if err := h.MigrationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_certificate_auth_associations WHERE certificate_sha256=$1),(SELECT count(*) FROM mdm_devices WHERE device_channel_id='fixed-kind-udid')`, digest[:]).Scan(&associations, &devices); err != nil {
		t.Fatal(err)
	}
	if associations != 0 || devices != 0 {
		t.Fatalf("a refused Authenticate kept associations=%d devices=%d", associations, devices)
	}

	declared := localCheckinCertificate(t)
	seedIssuedProfileIdentityKind(t, h, declared, "declared-mask", 1)
	if err := kindAuthenticate(ctx, t, service, declared, mdm.Enrollment{UDID: "declared-kind-udid"}); err != nil {
		t.Fatalf("declared-kind identity on a UDID channel: %v", err)
	}
}

// The database keeps fixed rights inside the User Enrollment namespace and
// keeps the archive's kind equal to the issued profile's.
func TestIssuedRightsKindDatabaseFences(t *testing.T) {
	t.Parallel()
	h := signerHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	service := NewPostgresService(h.ApplicationPool(), nil)
	service.RequireIssuedIdentity()

	// A device enrolment cannot hold fixed rights.
	device := mdm.Enrollment{UDID: "kind-fence-device"}
	declared := localCheckinCertificate(t)
	declaredChallenge := seedIssuedProfileIdentityKind(t, h, declared, "declared-mask", 1)
	if err := kindAuthenticate(ctx, t, service, declared, device); err != nil {
		t.Fatal(err)
	}
	if err := service.TokenUpdateWithCertificate(ctx, declared, rightsToken(t, device)); err != nil {
		t.Fatal(err)
	}
	var deviceEnrolment string
	if err := h.MigrationPool().QueryRow(ctx, `SELECT id::text FROM mdm_enrolments WHERE device_channel_id=$1`, device.UDID).Scan(&deviceEnrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `DELETE FROM mdm_issued_access_rights WHERE enrolment_id=$1`, deviceEnrolment); err != nil {
		t.Fatal(err)
	}
	_, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_kind,rights_mask) VALUES($1,'fixed-user-enrollment',0)`, deviceEnrolment)
	requireConstraint(t, err, "23514", "mdm_issued_access_rights_user_enrollment_kind_check")

	// An archive row cannot carry a kind its issued profile does not have.
	declaredDigest := sha256.Sum256(declared.Raw)
	_, err = h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights_archive(enrolment_id,certificate_sha256,challenge_sha256,rights_kind,rights_mask,issued_at) VALUES($1,$2,$3,'fixed-user-enrollment',0,clock_timestamp())`, deviceEnrolment, declaredDigest[:], declaredChallenge)
	requireConstraint(t, err, "23503", "mdm_issued_access_rights_archive_issued_rights_fkey")

	// A User Enrollment enrolment holding fixed rights cannot change namespace.
	user := mdm.Enrollment{EnrollmentID: "kind-fence-user-enrollment"}
	fixed := localCheckinCertificate(t)
	seedIssuedProfileIdentityKind(t, h, fixed, "fixed-user-enrollment", 0)
	if err := kindAuthenticate(ctx, t, service, fixed, user); err != nil {
		t.Fatal(err)
	}
	if err := service.TokenUpdateWithCertificate(ctx, fixed, rightsToken(t, user)); err != nil {
		t.Fatal(err)
	}
	_, err = h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET enrolment_type='device' WHERE device_channel_id=$1`, user.EnrollmentID)
	requireConstraint(t, err, "23514", "mdm_enrolments_fixed_rights_namespace_check")
}
