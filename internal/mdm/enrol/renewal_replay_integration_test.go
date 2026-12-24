package enrol

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"io/fs"
	"os"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/nanomdm/mdm"
)

func TestRenewalCommittedBeforeNarrowAuthenticateIsRevokedAndCannotReplay(t *testing.T) {
	t.Parallel()
	harness := renewalReplayDatabase(t)
	ctx := context.Background()
	store := NewPostgresIdentityStore(harness.ApplicationPool())
	service := checkin.NewPostgresService(harness.ApplicationPool(), nil)
	service.RequireIssuedIdentity()
	channel := mdm.Enrollment{UDID: "renewal-first-device"}

	broader := renewalTestCertificate(0xc1)
	consumeRenewalTestIdentity(t, store, broader, 8191)
	authenticateRenewalTestIdentity(ctx, t, service, broader, channel)
	tokenUpdateRenewalTestIdentity(ctx, t, service, broader, channel)

	cachedRenewal := renewalTestCertificate(0xc2)
	if err := store.RecordRenewedCertificate(ctx, broader, cachedRenewal); err != nil {
		t.Fatal(err)
	}
	narrower := renewalTestCertificate(0xc3)
	consumeRenewalTestIdentity(t, store, narrower, 7167)
	releaseRenewalTestChannel(t, harness, channel.UDID)
	authenticateRenewalTestIdentity(ctx, t, service, narrower, channel)

	if err := store.AuthorizeIssuedCertificate(ctx, cachedRenewal); !errors.Is(err, ErrIdentityRefused) {
		t.Fatalf("cached broader renewal authorization error=%v, want identity refused", err)
	}
	if err := service.AuthenticateWithCertificate(ctx, cachedRenewal, &mdm.Authenticate{Enrollment: channel}); !errors.Is(err, checkin.ErrUnauthenticated) {
		t.Fatalf("cached broader renewal Authenticate error=%v, want unauthenticated", err)
	}
	if err := service.TokenUpdateWithCertificate(ctx, cachedRenewal, renewalTestToken(t, channel)); !errors.Is(err, checkin.ErrUnauthenticated) {
		t.Fatalf("cached broader renewal TokenUpdate error=%v, want unauthenticated", err)
	}
	tokenUpdateRenewalTestIdentity(ctx, t, service, narrower, channel)
	var rights int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT rights_mask FROM mdm_issued_access_rights`).Scan(&rights); err != nil || rights != 7167 {
		t.Fatalf("live rights=%d error=%v, want 7167", rights, err)
	}
}

func TestNarrowAuthenticateBeforeRenewalPersistenceMakesRecheckFail(t *testing.T) {
	t.Parallel()
	harness := renewalReplayDatabase(t)
	ctx := context.Background()
	store := NewPostgresIdentityStore(harness.ApplicationPool())
	service := checkin.NewPostgresService(harness.ApplicationPool(), nil)
	service.RequireIssuedIdentity()
	channel := mdm.Enrollment{UDID: "authenticate-first-device"}

	broader := renewalTestCertificate(0xd1)
	consumeRenewalTestIdentity(t, store, broader, 8191)
	authenticateRenewalTestIdentity(ctx, t, service, broader, channel)
	tokenUpdateRenewalTestIdentity(ctx, t, service, broader, channel)
	if err := store.AuthorizeCertificate(ctx, broader); err != nil {
		t.Fatalf("renewal precheck before Authenticate=%v", err)
	}

	narrower := renewalTestCertificate(0xd2)
	consumeRenewalTestIdentity(t, store, narrower, 7167)
	releaseRenewalTestChannel(t, harness, channel.UDID)
	authenticateRenewalTestIdentity(ctx, t, service, narrower, channel)
	lateRenewal := renewalTestCertificate(0xd3)
	if err := store.RecordRenewedCertificate(ctx, broader, lateRenewal); !errors.Is(err, ErrIdentityRefused) {
		t.Fatalf("renewal persistence after narrower Authenticate error=%v, want identity refused", err)
	}
	lateDigest := sha256.Sum256(lateRenewal.Raw)
	var identities int
	err := harness.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_scep_identities WHERE certificate_sha256=$1`, lateDigest[:]).Scan(&identities)
	if err != nil || identities != 0 {
		t.Fatalf("late renewal persisted identities=%d error=%v, want 0", identities, err)
	}
}

// releaseRenewalTestChannel applies the channel effect of the Owner release
// (enrolmentlife.Service.Release): a narrower re-enrolment from another
// profile lineage may then Authenticate onto the formerly enabled channel.
func releaseRenewalTestChannel(t *testing.T, harness *testdb.Harness, channel string) {
	t.Helper()
	if _, err := harness.MigrationPool().Exec(context.Background(), `UPDATE mdm_enrolments SET enabled=false,checked_out=true,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL,updated_at=clock_timestamp() WHERE device_channel_id=$1 AND NOT checked_out`, channel); err != nil {
		t.Fatal(err)
	}
}

func renewalReplayDatabase(t *testing.T) *testdb.Harness {
	t.Helper()
	files := fstest.MapFS{}
	// This proves the current Authenticate runtime, not an immutable migration.
	// Use its complete physical schema instead of a drifting minimal subset.
	names, err := fs.Glob(os.DirFS("../../../db/schema"), "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		content, err := fs.ReadFile(os.DirFS("../../../db/schema"), name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: content}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	return harness
}

func consumeRenewalTestIdentity(t *testing.T, store *PostgresIdentityStore, certificate *x509.Certificate, rights int) {
	t.Helper()
	issuance, err := store.NewProfileIssuance(context.Background(), rights)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := store.ConsumeAndRecord(context.Background(), issuance.challenge, certificate)
	if err != nil || !accepted {
		t.Fatalf("consume identity accepted=%t error=%v", accepted, err)
	}
}

func renewalTestCertificate(marker byte) *x509.Certificate {
	return &x509.Certificate{Raw: bytes.Repeat([]byte{marker}, 48), NotAfter: time.Now().Add(time.Hour)}
}

func authenticateRenewalTestIdentity(ctx context.Context, t *testing.T, service *checkin.PostgresService, certificate *x509.Certificate, channel mdm.Enrollment) {
	t.Helper()
	if err := service.AuthenticateWithCertificate(ctx, certificate, &mdm.Authenticate{Enrollment: channel}); err != nil {
		t.Fatal(err)
	}
}

func renewalTestToken(t *testing.T, channel mdm.Enrollment) *mdm.TokenUpdate {
	t.Helper()
	token := &mdm.TokenUpdate{Enrollment: channel, Push: mdm.Push{Topic: "com.apple.mgmt.test", PushMagic: "magic"}}
	if err := token.SetTokenString("00"); err != nil {
		t.Fatal(err)
	}
	return token
}

func tokenUpdateRenewalTestIdentity(ctx context.Context, t *testing.T, service *checkin.PostgresService, certificate *x509.Certificate, channel mdm.Enrollment) {
	t.Helper()
	if err := service.TokenUpdateWithCertificate(ctx, certificate, renewalTestToken(t, channel)); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			t.Fatalf("TokenUpdate lost identity provenance: %v", err)
		}
		t.Fatal(err)
	}
}
