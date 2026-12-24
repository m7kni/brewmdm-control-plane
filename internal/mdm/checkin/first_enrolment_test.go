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
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/nanomdm/mdm"
)

type recordingDeclarativeEngine struct {
	request declarative.Request
}

func (engine *recordingDeclarativeEngine) Serve(_ context.Context, request declarative.Request) (declarative.Response, error) {
	engine.request = request
	return declarative.Response{ContentType: "application/json", Body: []byte(`{"SyncTokens":{}}`)}, nil
}

func TestPostgresDeclarativeManagementResolvesTheParsedEnrolment(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	// A DeclarativeManagement check-in records device contact, so the schema
	// carries mdm_enrolment_connects and everything it references.
	source, err := appschema.Build(currentCheckinFragments(t))
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	enrolmentID := uuid.New()
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_devices (device_channel_id) VALUES ('declarative-checkin-device')`); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally) VALUES ($1, 'declarative-checkin-device', 'declarative-checkin-device', 'device', 'topic', 'magic', '00', true, 1)`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	engine := new(recordingDeclarativeEngine)
	service := NewPostgresService(harness.ApplicationPool(), nil)
	service.WithDeclarativeEngine(engine)
	body, contentType, err := service.DeclarativeManagement(ctx, &mdm.Enrollment{UDID: "declarative-checkin-device"}, "tokens", []byte("status data"))
	if err != nil || string(body) != `{"SyncTokens":{}}` || contentType != "application/json" {
		t.Fatalf("DeclarativeManagement() = body:%q content-type:%q error:%v", body, contentType, err)
	}
	wantChannel := mdmboundary.EnrolmentChannel{NormalisedID: "declarative-checkin-device", DeviceChannelID: "declarative-checkin-device", Type: "device"}
	if engine.request.EnrolmentID != enrolmentID || engine.request.Channel != wantChannel || engine.request.Endpoint != "tokens" || string(engine.request.Data) != "status data" {
		t.Fatalf("declarative request = %#v", engine.request)
	}
}

func TestFirstTokenUpdateRefusesMissingIssuedProfileProvenanceAtomically(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	files := currentCheckinFragments(t)
	for _, name := range []string{"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000030_audit_outbox.sql", "000000000150_audit_event_vocabulary.sql", "000000000040_endpoint_device.sql", "000000000180_mdm_enrolments.sql", "000000000181_mdm_commands.sql", "000000000182_mdm_credentials.sql", "000000000184_mdm_identity.sql", "000000000188_mdm_inventory_facts.sql", "000000000190_mdm_issued_profile_rights.sql", "000000000193_mdm_issued_rights_lifecycle.sql", "000000000910_mdm_enrolment_lifecycle.sql"} {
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

	service := NewPostgresService(harness.ApplicationPool(), nil)
	certificate := &x509.Certificate{Raw: []byte("certificate without provenance")}
	authenticate := &mdm.Authenticate{Enrollment: mdm.Enrollment{UDID: "missing-provenance-device"}}
	if err := service.AuthenticateWithCertificate(ctx, certificate, authenticate); err != nil {
		t.Fatal(err)
	}
	token := &mdm.TokenUpdate{Enrollment: authenticate.Enrollment, Push: mdm.Push{Topic: "topic", PushMagic: "magic"}}
	if err := token.SetTokenString("00"); err != nil {
		t.Fatal(err)
	}
	if err := service.TokenUpdateWithCertificate(ctx, certificate, token); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("TokenUpdate() error = %v, want unauthenticated provenance refusal", err)
	}
	var enrolments, rights int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_enrolments WHERE normalised_id = 'missing-provenance-device'`).Scan(&enrolments); err != nil {
		t.Fatal(err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_issued_access_rights`).Scan(&rights); err != nil {
		t.Fatal(err)
	}
	if enrolments != 0 || rights != 0 {
		t.Fatalf("failed TokenUpdate committed enrolments=%d rights=%d, want 0/0", enrolments, rights)
	}
}

func TestFirstTokenUpdateRefusesSignerReplacedAfterAuthorizationAtomically(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	files := currentCheckinFragments(t)
	for _, name := range []string{"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000030_audit_outbox.sql", "000000000150_audit_event_vocabulary.sql", "000000000040_endpoint_device.sql", "000000000180_mdm_enrolments.sql", "000000000181_mdm_commands.sql", "000000000182_mdm_credentials.sql", "000000000184_mdm_identity.sql", "000000000188_mdm_inventory_facts.sql", "000000000190_mdm_issued_profile_rights.sql", "000000000193_mdm_issued_rights_lifecycle.sql", "000000000910_mdm_enrolment_lifecycle.sql"} {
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

	certificate := &x509.Certificate{Raw: []byte("certificate with mismatched provenance"), NotAfter: time.Now().Add(time.Hour)}
	seedIssuedProfileIdentity(t, harness, certificate, 1)
	service := NewPostgresService(harness.ApplicationPool(), nil)
	service.RequireIssuedIdentity()
	authenticate := &mdm.Authenticate{Enrollment: mdm.Enrollment{UDID: "mismatched-provenance-device"}}
	if err := service.AuthenticateWithCertificate(ctx, certificate, authenticate); err != nil {
		t.Fatal(err)
	}
	if err := service.AuthorizeTokenUpdate(ctx, certificate, &authenticate.Enrollment); err != nil {
		t.Fatalf("initial signer authorization = %v", err)
	}
	// Another issuance may replace the signer only once the first-enrolment
	// window has passed (BMC-0324); age the original identity past it.
	original := sha256.Sum256(certificate.Raw)
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_scep_identities SET issued_at=clock_timestamp()-make_interval(secs => $2) WHERE certificate_sha256=$1`, original[:], (FirstTokenUpdateWindow + time.Minute).Seconds()); err != nil {
		t.Fatal(err)
	}
	replacement := &x509.Certificate{Raw: []byte("replacement certificate from another issuance"), NotAfter: time.Now().Add(time.Hour)}
	seedIssuedProfileIdentity(t, harness, replacement, 2)
	if err := service.AuthenticateWithCertificate(ctx, replacement, authenticate); err != nil {
		t.Fatal(err)
	}
	token := &mdm.TokenUpdate{Enrollment: authenticate.Enrollment, Push: mdm.Push{Topic: "topic", PushMagic: "magic"}}
	if err := token.SetTokenString("00"); err != nil {
		t.Fatal(err)
	}
	if err := service.TokenUpdateWithCertificate(ctx, certificate, token); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("TokenUpdate() error = %v, want unauthenticated provenance refusal", err)
	}
	var enrolments, rights int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_enrolments WHERE normalised_id = 'mismatched-provenance-device'`).Scan(&enrolments); err != nil {
		t.Fatal(err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_issued_access_rights`).Scan(&rights); err != nil {
		t.Fatal(err)
	}
	if enrolments != 0 || rights != 0 {
		t.Fatalf("failed TokenUpdate committed enrolments=%d rights=%d, want 0/0", enrolments, rights)
	}
}

func TestAuthenticateCannotReplaceSignerAfterTokenUpdateProvenanceRead(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	files := currentCheckinFragments(t)
	for _, name := range []string{"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000030_audit_outbox.sql", "000000000150_audit_event_vocabulary.sql", "000000000040_endpoint_device.sql", "000000000180_mdm_enrolments.sql", "000000000181_mdm_commands.sql", "000000000182_mdm_credentials.sql", "000000000184_mdm_identity.sql", "000000000188_mdm_inventory_facts.sql", "000000000190_mdm_issued_profile_rights.sql", "000000000193_mdm_issued_rights_lifecycle.sql", "000000000910_mdm_enrolment_lifecycle.sql"} {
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
	if _, err := harness.MigrationPool().Exec(ctx, `
		CREATE FUNCTION block_first_token_update() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			PERFORM pg_advisory_xact_lock(9797, 190);
			RETURN NEW;
		END $$;
		CREATE TRIGGER block_first_token_update BEFORE INSERT ON mdm_enrolments
		FOR EACH ROW EXECUTE FUNCTION block_first_token_update()`); err != nil {
		t.Fatal(err)
	}
	blocker, err := harness.MigrationPool().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Release()
	if _, err := blocker.Exec(ctx, `SELECT pg_advisory_lock(9797, 190)`); err != nil {
		t.Fatal(err)
	}
	locked := true
	defer func() {
		if locked {
			_, _ = blocker.Exec(context.Background(), `SELECT pg_advisory_unlock(9797, 190)`)
		}
	}()

	first := &x509.Certificate{Raw: []byte("signer before token update"), NotAfter: time.Now().Add(time.Hour)}
	replacement := &x509.Certificate{Raw: []byte("signer from concurrent authenticate"), NotAfter: time.Now().Add(time.Hour)}
	seedIssuedProfileIdentity(t, harness, first, 1)
	seedIssuedProfileIdentity(t, harness, replacement, 2)
	service := NewPostgresService(harness.ApplicationPool(), nil)
	service.RequireIssuedIdentity()
	authenticate := &mdm.Authenticate{Enrollment: mdm.Enrollment{UDID: "serialized-device"}}
	if err := service.AuthenticateWithCertificate(ctx, first, authenticate); err != nil {
		t.Fatal(err)
	}
	token := &mdm.TokenUpdate{Enrollment: authenticate.Enrollment, Push: mdm.Push{Topic: "topic", PushMagic: "magic"}}
	if err := token.SetTokenString("00"); err != nil {
		t.Fatal(err)
	}
	tokenDone := make(chan error, 1)
	go func() { tokenDone <- service.TokenUpdateWithCertificate(ctx, first, token) }()
	awaitLockState(ctx, t, "the TokenUpdate post-provenance transaction barrier", []func() string{contenderReturned("TokenUpdate", tokenDone)}, func(ctx context.Context) (bool, error) {
		var waiting bool
		err := harness.MigrationPool().QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM pg_locks
			WHERE database = (SELECT oid FROM pg_database WHERE datname = current_database()) AND locktype = 'advisory' AND classid = 9797 AND objid = 190 AND NOT granted
		)`).Scan(&waiting)
		return waiting, err
	})

	authenticateDone := make(chan error, 1)
	go func() { authenticateDone <- service.AuthenticateWithCertificate(ctx, replacement, authenticate) }()
	var authenticateErr error
	authenticateFinishedEarly := false
	select {
	case authenticateErr = <-authenticateDone:
		authenticateFinishedEarly = true
	case <-time.After(100 * time.Millisecond):
	}
	if _, err := blocker.Exec(ctx, `SELECT pg_advisory_unlock(9797, 190)`); err != nil {
		t.Fatal(err)
	}
	locked = false
	if err := <-tokenDone; err != nil {
		t.Fatalf("TokenUpdateWithCertificate() = %v", err)
	}
	if !authenticateFinishedEarly {
		authenticateErr = <-authenticateDone
	}
	if authenticateFinishedEarly {
		t.Error("Authenticate replaced the signer before TokenUpdate committed")
	}
	// Serialized after the committed TokenUpdate, the replacement is a fresh
	// identity from another lineage on an enabled channel: refused (BMC-0323).
	if !errors.Is(authenticateErr, ErrChannelRebindRefused) {
		t.Fatalf("AuthenticateWithCertificate() = %v, want ErrChannelRebindRefused", authenticateErr)
	}
	var rights int64
	var enabled bool
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT live.rights_mask, enrolment.enabled
		FROM mdm_issued_access_rights AS live
		JOIN mdm_enrolments AS enrolment ON enrolment.id = live.enrolment_id
		WHERE enrolment.normalised_id = 'serialized-device'`).Scan(&rights, &enabled); err != nil {
		t.Fatal(err)
	}
	var archived int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_issued_access_rights_archive`).Scan(&archived); err != nil {
		t.Fatal(err)
	}
	if rights != 1 || !enabled || archived != 0 {
		t.Fatalf("serialized state = live rights:%d enabled:%t archived:%d, want the first signer's committed enrolment untouched", rights, enabled, archived)
	}
}

func TestFirstTokenUpdateUsesAuthenticateAssociation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	files := currentCheckinFragments(t)
	for _, name := range []string{"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000030_audit_outbox.sql", "000000000150_audit_event_vocabulary.sql", "000000000040_endpoint_device.sql", "000000000180_mdm_enrolments.sql", "000000000181_mdm_commands.sql", "000000000182_mdm_credentials.sql", "000000000184_mdm_identity.sql", "000000000188_mdm_inventory_facts.sql", "000000000190_mdm_issued_profile_rights.sql", "000000000193_mdm_issued_rights_lifecycle.sql", "000000000910_mdm_enrolment_lifecycle.sql"} {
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
	certificate := localCheckinCertificate(t)
	seedIssuedProfileIdentity(t, harness, certificate, 1)
	service := NewPostgresService(harness.ApplicationPool(), nil)
	service.RequireIssuedIdentity()
	authenticate := &mdm.Authenticate{Enrollment: mdm.Enrollment{UDID: "first-device"}}
	if err := service.AuthenticateWithCertificate(ctx, certificate, authenticate); err != nil {
		t.Fatal(err)
	}
	if err := service.AuthorizeCertificate(ctx, certificate, &authenticate.Enrollment); err == nil {
		t.Fatal("non-token message authorized before enrolment")
	}
	if err := service.AuthorizeTokenUpdate(ctx, certificate, &authenticate.Enrollment); err != nil {
		t.Fatalf("first TokenUpdate blocked before it can create its own row: %v", err)
	}
	if err := service.AuthorizeSetBootstrapToken(ctx, certificate, &authenticate.Enrollment); err != nil {
		t.Fatalf("SetBootstrapToken blocked before first TokenUpdate: %v", err)
	}
	if err := service.AuthorizeTokenUpdate(ctx, &x509.Certificate{Raw: []byte("another certificate")}, &authenticate.Enrollment); err == nil {
		t.Fatal("unassociated signer authorized")
	}
	if err := service.AuthorizeSetBootstrapToken(ctx, &x509.Certificate{Raw: []byte("another certificate")}, &authenticate.Enrollment); err == nil {
		t.Fatal("unassociated signer authorized for bootstrap escrow")
	}
	if err := service.AuthorizeTokenUpdate(ctx, certificate, &mdm.Enrollment{UDID: "another-device"}); err == nil {
		t.Fatal("cross-device signer authorized")
	}
	if err := service.AuthorizeSetBootstrapToken(ctx, certificate, &mdm.Enrollment{UDID: "another-device"}); err == nil {
		t.Fatal("cross-device signer authorized for bootstrap escrow")
	}
	token := &mdm.TokenUpdate{Enrollment: authenticate.Enrollment, Push: mdm.Push{Topic: "topic", PushMagic: "magic"}}
	if err := token.SetTokenString("00"); err != nil {
		t.Fatal(err)
	}
	if err := service.TokenUpdateWithCertificate(ctx, certificate, token); err != nil {
		t.Fatal(err)
	}
	var rights int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT issued.rights_mask FROM mdm_issued_access_rights AS issued JOIN mdm_enrolments AS enrolment ON enrolment.id=issued.enrolment_id WHERE enrolment.normalised_id='first-device'`).Scan(&rights); err != nil || rights != 1 {
		t.Fatalf("issued rights = %d, %v; want profile mask", rights, err)
	}
	if err := service.TokenUpdateWithCertificate(ctx, certificate, token); err != nil {
		t.Fatalf("repeat TokenUpdate() = %v", err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT rights_mask FROM mdm_issued_access_rights`).Scan(&rights); err != nil || rights != 1 {
		t.Fatalf("repeat TokenUpdate overwrote immutable rights: %d, %v", rights, err)
	}
	if err := service.CheckOutWithCertificate(ctx, certificate, &mdm.CheckOut{Enrollment: authenticate.Enrollment}); err != nil {
		t.Fatal(err)
	}
	if err := service.AuthorizeSetBootstrapToken(ctx, certificate, &authenticate.Enrollment); err == nil {
		t.Fatal("checked out enrolment authorized for bootstrap escrow")
	}
	replacement := &x509.Certificate{Raw: []byte("certificate replacement"), NotAfter: time.Now().Add(2 * time.Hour)}
	seedIssuedProfileIdentity(t, harness, replacement, 1)
	if err := service.AuthenticateWithCertificate(ctx, replacement, authenticate); err != nil {
		t.Fatal(err)
	}
	if err := service.AuthorizeSetBootstrapToken(ctx, certificate, &authenticate.Enrollment); err == nil {
		t.Fatal("replaced signer authorized for bootstrap escrow")
	}
	if err := service.AuthorizeSetBootstrapToken(ctx, replacement, &authenticate.Enrollment); err != nil {
		t.Fatalf("replacement signer blocked for bootstrap escrow: %v", err)
	}
}

func seedIssuedProfileIdentity(t *testing.T, harness *testdb.Harness, certificate *x509.Certificate, rights int) {
	t.Helper()
	ctx := context.Background()
	challengeDigest := sha256.Sum256(append([]byte("issued profile:"), certificate.Raw...))
	certificateDigest := sha256.Sum256(certificate.Raw)
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_scep_challenges (digest, expires_at, consumed_at) VALUES ($1, clock_timestamp() + interval '1 hour', clock_timestamp())`, challengeDigest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_issued_profile_rights (challenge_sha256, rights_mask) VALUES ($1, $2)`, challengeDigest[:], rights); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_scep_identities (certificate_sha256, certificate_der, expires_at) VALUES ($1, $2, $3)`, certificateDigest[:], certificate.Raw, certificate.NotAfter); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_issued_profile_identities (certificate_sha256, challenge_sha256) VALUES ($1, $2)`, certificateDigest[:], challengeDigest[:]); err != nil {
		t.Fatal(err)
	}
}

func TestTokenUpdatePreservesReportedCapabilities(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	files := currentCheckinFragments(t)
	for _, name := range []string{"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000030_audit_outbox.sql", "000000000150_audit_event_vocabulary.sql", "000000000040_endpoint_device.sql", "000000000180_mdm_enrolments.sql", "000000000181_mdm_commands.sql", "000000000182_mdm_credentials.sql", "000000000184_mdm_identity.sql", "000000000188_mdm_inventory_facts.sql", "000000000190_mdm_issued_profile_rights.sql", "000000000193_mdm_issued_rights_lifecycle.sql", "000000000198_mdm_declaration_manifests.sql", "000000000910_mdm_enrolment_lifecycle.sql"} {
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
	certificate := &x509.Certificate{Raw: []byte("capability-preservation-certificate"), NotAfter: time.Now().Add(time.Hour)}
	seedIssuedProfileIdentity(t, harness, certificate, 1)
	service := NewPostgresService(harness.ApplicationPool(), nil)
	service.RequireIssuedIdentity()
	enrolment := mdm.Enrollment{UDID: "capability-preservation-device"}
	if err := service.AuthenticateWithCertificate(ctx, certificate, &mdm.Authenticate{Enrollment: enrolment}); err != nil {
		t.Fatal(err)
	}
	if err := service.AuthorizeTokenUpdate(ctx, certificate, &enrolment); err != nil {
		t.Fatal(err)
	}
	token := &mdm.TokenUpdate{Enrollment: enrolment, Push: mdm.Push{Topic: "topic", PushMagic: "magic"}}
	if err := token.SetTokenString("00"); err != nil {
		t.Fatal(err)
	}
	if err := service.TokenUpdateWithCertificate(ctx, certificate, token); err != nil {
		t.Fatal(err)
	}
	want := []byte(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"]}}}`)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET ddm_client_capabilities=$1::jsonb WHERE normalised_id=$2`, want, enrolment.UDID); err != nil {
		t.Fatal(err)
	}
	var enrolmentID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1`, enrolment.UDID).Scan(&enrolmentID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declaration_manifests (enrolment_id,declarations_token,manifest,manifest_generation) VALUES ($1,'preserved-token','{"Declarations":{"Activations":[],"Configurations":[],"Assets":[],"Management":[]},"DeclarationsToken":"preserved-token"}'::jsonb,1)`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	if err := service.TokenUpdateWithCertificate(ctx, certificate, token); err != nil {
		t.Fatal(err)
	}
	var preserved bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT ddm_client_capabilities = $1::jsonb FROM mdm_enrolments WHERE normalised_id=$2`, want, enrolment.UDID).Scan(&preserved); err != nil {
		t.Fatal(err)
	}
	if !preserved {
		t.Fatal("TokenUpdate reset reported DDM capabilities")
	}
	var tokenAfter string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT declarations_token FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, enrolmentID).Scan(&tokenAfter); err != nil || tokenAfter != "preserved-token" {
		t.Fatalf("TokenUpdate changed declaration manifest token=%q err=%v", tokenAfter, err)
	}
}
