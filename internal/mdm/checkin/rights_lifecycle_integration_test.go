package checkin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io/fs"
	"os"
	"testing"
	"testing/fstest"
	"time"

	mdmenrol "github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/nanomdm/mdm"
)

func TestAuthenticateArchivesEveryDeviceChannelRightsRowAcrossReenrolment(t *testing.T) {
	t.Parallel()
	harness := rightsLifecycleDatabase(t)
	service := NewPostgresService(harness.ApplicationPool(), nil)
	service.RequireIssuedIdentity()
	device := mdm.Enrollment{UDID: "rights-device"}
	user := mdm.Enrollment{UDID: "rights-device", UserID: "rights-user", UserShortName: "rights-user"}

	first := testIssuedCertificate(0x81)
	firstChallenge := consumeIssuedIdentity(t, harness, first, 8191, 0x81)
	authenticateRightsIdentity(t, service, first, device)
	tokenUpdateRightsChannel(t, service, first, device)
	tokenUpdateRightsChannel(t, service, first, user)
	assertLiveRights(t, harness, map[string]int64{"rights-device": 8191, "rights-device:rights-user": 8191})

	second := testIssuedCertificate(0x71)
	secondChallenge := consumeIssuedIdentity(t, harness, second, 7167, 0x71)
	releaseChannelForReenrolment(t, harness, device.UDID)
	authenticateRightsIdentity(t, service, second, device)
	assertLiveRights(t, harness, map[string]int64{})
	assertArchivedIssuance(t, harness, first, firstChallenge, 8191, 2)
	tokenUpdateRightsChannel(t, service, second, device)
	tokenUpdateRightsChannel(t, service, second, user)
	assertLiveRights(t, harness, map[string]int64{"rights-device": 7167, "rights-device:rights-user": 7167})

	third := testIssuedCertificate(0x82)
	thirdChallenge := consumeIssuedIdentity(t, harness, third, 8191, 0x82)
	releaseChannelForReenrolment(t, harness, device.UDID)
	authenticateRightsIdentity(t, service, third, device)
	assertLiveRights(t, harness, map[string]int64{})
	assertArchivedIssuance(t, harness, second, secondChallenge, 7167, 2)
	tokenUpdateRightsChannel(t, service, third, device)
	tokenUpdateRightsChannel(t, service, third, user)
	assertLiveRights(t, harness, map[string]int64{"rights-device": 8191, "rights-device:rights-user": 8191})
	if bytes.Equal(thirdChallenge, firstChallenge) {
		t.Fatal("independent profile issuances reused challenge provenance")
	}
}

func TestConsumedBroaderChallengeAndIdentityCannotRestoreRights(t *testing.T) {
	t.Parallel()
	harness := rightsLifecycleDatabase(t)
	ctx := context.Background()
	service := NewPostgresService(harness.ApplicationPool(), nil)
	service.RequireIssuedIdentity()
	channel := mdm.Enrollment{UDID: "replay-device"}

	broader := testIssuedCertificate(0x91)
	broaderChallenge := challengeFor(0x91)
	insertProfileIssuance(t, harness, broaderChallenge, 8191)
	accepted, err := mdmenrol.NewPostgresIdentityStore(harness.ApplicationPool()).ConsumeAndRecord(ctx, broaderChallenge, broader)
	if err != nil || !accepted {
		t.Fatalf("initial broader challenge accepted=%t error=%v", accepted, err)
	}
	authenticateRightsIdentity(t, service, broader, channel)
	tokenUpdateRightsChannel(t, service, broader, channel)

	narrower := testIssuedCertificate(0x72)
	consumeIssuedIdentity(t, harness, narrower, 7167, 0x72)
	releaseChannelForReenrolment(t, harness, channel.UDID)
	authenticateRightsIdentity(t, service, narrower, channel)

	replayed := testIssuedCertificate(0x92)
	accepted, err = mdmenrol.NewPostgresIdentityStore(harness.ApplicationPool()).ConsumeAndRecord(ctx, broaderChallenge, replayed)
	if err != nil || accepted {
		t.Fatalf("consumed broader challenge replay accepted=%t error=%v", accepted, err)
	}
	var replayedIdentities int
	replayedDigest := sha256.Sum256(replayed.Raw)
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_scep_identities WHERE certificate_sha256=$1`, replayedDigest[:]).Scan(&replayedIdentities); err != nil {
		t.Fatal(err)
	}
	if replayedIdentities != 0 {
		t.Fatalf("consumed challenge replay persisted identities=%d, want 0", replayedIdentities)
	}
	if err := service.AuthenticateWithCertificate(ctx, broader, &mdm.Authenticate{Enrollment: channel}); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("former broader identity Authenticate error=%v, want unauthenticated", err)
	}
	if err := service.TokenUpdateWithCertificate(ctx, broader, rightsToken(t, channel)); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("former broader identity TokenUpdate error=%v, want unauthenticated", err)
	}
	assertLiveRights(t, harness, map[string]int64{})
	tokenUpdateRightsChannel(t, service, narrower, channel)
	assertLiveRights(t, harness, map[string]int64{"replay-device": 7167})
}

func TestConcurrentChallengeConsumptionPersistsOneIdentityAndLink(t *testing.T) {
	t.Parallel()
	harness := rightsLifecycleDatabase(t)
	ctx := context.Background()
	challenge := challengeFor(0xa1)
	insertProfileIssuance(t, harness, challenge, 8191)
	store := mdmenrol.NewPostgresIdentityStore(harness.ApplicationPool())
	certificates := []*x509.Certificate{testIssuedCertificate(0xa1), testIssuedCertificate(0xa2)}
	start := make(chan struct{})
	type result struct {
		accepted bool
		err      error
	}
	results := make(chan result, len(certificates))
	for _, certificate := range certificates {
		certificate := certificate
		go func() {
			<-start
			accepted, err := store.ConsumeAndRecord(ctx, challenge, certificate)
			results <- result{accepted: accepted, err: err}
		}()
	}
	close(start)
	acceptedCount := 0
	for range certificates {
		result := <-results
		if result.err != nil {
			t.Fatal(result.err)
		}
		if result.accepted {
			acceptedCount++
		}
	}
	var identities, links int
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_scep_identities`).Scan(&identities); err != nil {
		t.Fatal(err)
	}
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_issued_profile_identities`).Scan(&links); err != nil {
		t.Fatal(err)
	}
	if acceptedCount != 1 || identities != 1 || links != 1 {
		t.Fatalf("concurrent consume accepted=%d identities=%d links=%d, want 1/1/1", acceptedCount, identities, links)
	}
}

func TestRightsRemainWriteOnceForApplicationRoleAndNonfirstTokenUpdate(t *testing.T) {
	t.Parallel()
	harness := rightsLifecycleDatabase(t)
	ctx := context.Background()
	service := NewPostgresService(harness.ApplicationPool(), nil)
	service.RequireIssuedIdentity()
	channel := mdm.Enrollment{UDID: "write-once-device"}
	certificate := testIssuedCertificate(0xb1)
	consumeIssuedIdentity(t, harness, certificate, 7167, 0xb1)
	authenticateRightsIdentity(t, service, certificate, channel)
	tokenUpdateRightsChannel(t, service, certificate, channel)

	var beforeMask int64
	var beforeIssued time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT rights_mask,issued_at FROM mdm_issued_access_rights`).Scan(&beforeMask, &beforeIssued); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_issued_access_rights SET rights_mask=8191`); err == nil {
		t.Fatal("brewmdm_app updated live issued rights")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_issued_access_rights_archive SET rights_mask=8191`); err == nil {
		t.Fatal("brewmdm_app updated archived issued rights")
	}
	tokenUpdateRightsChannel(t, service, certificate, channel)
	var afterMask int64
	var afterIssued time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT rights_mask,issued_at FROM mdm_issued_access_rights`).Scan(&afterMask, &afterIssued); err != nil {
		t.Fatal(err)
	}
	if afterMask != beforeMask || !afterIssued.Equal(beforeIssued) {
		t.Fatalf("nonfirst TokenUpdate changed rights from %d/%s to %d/%s", beforeMask, beforeIssued, afterMask, afterIssued)
	}
	for _, table := range []string{"mdm_issued_access_rights", "mdm_issued_access_rights_archive"} {
		var updateGranted bool
		if err := harness.MigrationPool().QueryRow(ctx, `SELECT has_table_privilege('brewmdm_app',$1,'UPDATE')`, table).Scan(&updateGranted); err != nil {
			t.Fatal(err)
		}
		if updateGranted {
			t.Fatalf("brewmdm_app has UPDATE on %s", table)
		}
	}
}

func TestAuthenticateIdentityFreshnessAllowsPreTokenRetryAndRefusesPostTokenReplay(t *testing.T) {
	t.Parallel()
	harness := rightsLifecycleDatabase(t)
	ctx := context.Background()
	service := NewPostgresService(harness.ApplicationPool(), nil)
	service.RequireIssuedIdentity()
	channel := mdm.Enrollment{UDID: "authenticate-retry-device"}
	certificate := testIssuedCertificate(0xb2)
	consumeIssuedIdentity(t, harness, certificate, 7167, 0xb2)

	authenticateRightsIdentity(t, service, certificate, channel)
	authenticateRightsIdentity(t, service, certificate, channel)
	tokenUpdateRightsChannel(t, service, certificate, channel)
	if err := service.AuthenticateWithCertificate(ctx, certificate, &mdm.Authenticate{Enrollment: channel}); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("post TokenUpdate Authenticate replay error=%v, want unauthenticated", err)
	}
	assertLiveRights(t, harness, map[string]int64{"authenticate-retry-device": 7167})
	var enabled bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT enabled FROM mdm_enrolments WHERE normalised_id='authenticate-retry-device'`).Scan(&enabled); err != nil || !enabled {
		t.Fatalf("rejected replay changed enabled=%t error=%v", enabled, err)
	}
}

func TestAuthenticateRequiresExactlyOneArchiveProvenancePair(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name      string
		ambiguous bool
	}{
		{name: "missing"},
		{name: "ambiguous", ambiguous: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			harness := rightsLifecycleDatabase(t)
			ctx := context.Background()
			service := NewPostgresService(harness.ApplicationPool(), nil)
			service.RequireIssuedIdentity()
			channel := mdm.Enrollment{UDID: "provenance-" + test.name}
			current := testIssuedCertificate(0xe1)
			consumeIssuedIdentity(t, harness, current, 8191, 0xe1)
			authenticateRightsIdentity(t, service, current, channel)
			tokenUpdateRightsChannel(t, service, current, channel)

			currentDigest := sha256.Sum256(current.Raw)
			if test.ambiguous {
				extra := testIssuedCertificate(0xe2)
				consumeIssuedIdentity(t, harness, extra, 8191, 0xe2)
				extraDigest := sha256.Sum256(extra.Raw)
				if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_scep_identities SET device_channel_id=$1 WHERE certificate_sha256=$2`, channel.UDID, extraDigest[:]); err != nil {
					t.Fatal(err)
				}
				if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, channel.UDID, extraDigest[:]); err != nil {
					t.Fatal(err)
				}
			} else if _, err := harness.MigrationPool().Exec(ctx, `DELETE FROM mdm_issued_profile_identities WHERE certificate_sha256=$1`, currentDigest[:]); err != nil {
				t.Fatal(err)
			}

			replacement := testIssuedCertificate(0xe3)
			consumeIssuedIdentity(t, harness, replacement, 7167, 0xe3)
			releaseChannelForReenrolment(t, harness, channel.UDID)
			// A committed Authenticate would rotate the generation, clear
			// checked_out, replace associations, archive rights, bind the
			// replacement and revoke the current lineage. The refusal must
			// roll every one of those back.
			lifecycle := lifecycleSnapshot(t, harness, channel.UDID)
			identities := identityStateSnapshot(t, harness)
			if err := service.AuthenticateWithCertificate(ctx, replacement, &mdm.Authenticate{Enrollment: channel}); !errors.Is(err, errIssuedRightsProvenance) {
				t.Fatalf("Authenticate with %s provenance error=%v, want exact provenance refusal", test.name, err)
			}
			assertLiveRights(t, harness, map[string]int64{channel.UDID: 8191})
			if !bytes.Equal(lifecycle, lifecycleSnapshot(t, harness, channel.UDID)) {
				t.Fatal("failed Authenticate changed generation, enrolments, associations, rights or queue")
			}
			if !bytes.Equal(identities, identityStateSnapshot(t, harness)) {
				t.Fatal("failed Authenticate bound or revoked an identity")
			}
			var archives int
			if err := harness.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_issued_access_rights_archive`).Scan(&archives); err != nil || archives != 0 {
				t.Fatalf("failed Authenticate committed archives=%d error=%v", archives, err)
			}
		})
	}
}

func rightsLifecycleDatabase(t *testing.T) *testdb.Harness {
	t.Helper()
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
	return testdb.StartWithSchema(t, source)
}

func consumeIssuedIdentity(t *testing.T, harness *testdb.Harness, certificate *x509.Certificate, rights int, marker byte) []byte {
	t.Helper()
	challenge := challengeFor(marker)
	insertProfileIssuance(t, harness, challenge, rights)
	accepted, err := mdmenrol.NewPostgresIdentityStore(harness.ApplicationPool()).ConsumeAndRecord(context.Background(), challenge, certificate)
	if err != nil || !accepted {
		t.Fatalf("consume issued identity accepted=%t error=%v", accepted, err)
	}
	digest := sha256.Sum256([]byte(challenge))
	return digest[:]
}

func insertProfileIssuance(t *testing.T, harness *testdb.Harness, challenge string, rights int) {
	t.Helper()
	digest := sha256.Sum256([]byte(challenge))
	if _, err := harness.MigrationPool().Exec(context.Background(), `INSERT INTO mdm_scep_challenges(digest,expires_at) VALUES($1,clock_timestamp()+interval '1 hour')`, digest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.MigrationPool().Exec(context.Background(), `INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) VALUES($1,$2)`, digest[:], rights); err != nil {
		t.Fatal(err)
	}
}

func challengeFor(marker byte) string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{marker}, 32))
}

func testIssuedCertificate(marker byte) *x509.Certificate {
	return &x509.Certificate{Raw: bytes.Repeat([]byte{marker}, 48), NotAfter: time.Now().Add(time.Hour)}
}

func authenticateRightsIdentity(t *testing.T, service *PostgresService, certificate *x509.Certificate, enrolment mdm.Enrollment) {
	t.Helper()
	if err := service.AuthenticateWithCertificate(context.Background(), certificate, &mdm.Authenticate{Enrollment: enrolment}); err != nil {
		t.Fatal(err)
	}
}

func rightsToken(t *testing.T, enrolment mdm.Enrollment) *mdm.TokenUpdate {
	t.Helper()
	message := &mdm.TokenUpdate{Enrollment: enrolment, Push: mdm.Push{Topic: "com.apple.mgmt.test", PushMagic: "magic"}}
	if err := message.SetTokenString("00"); err != nil {
		t.Fatal(err)
	}
	return message
}

func tokenUpdateRightsChannel(t *testing.T, service *PostgresService, certificate *x509.Certificate, enrolment mdm.Enrollment) {
	t.Helper()
	if err := service.TokenUpdateWithCertificate(context.Background(), certificate, rightsToken(t, enrolment)); err != nil {
		t.Fatal(err)
	}
}

func assertLiveRights(t *testing.T, harness *testdb.Harness, want map[string]int64) {
	t.Helper()
	rows, err := harness.ApplicationPool().Query(context.Background(), `
		SELECT enrolment.normalised_id,rights.rights_mask
		FROM mdm_issued_access_rights AS rights
		JOIN mdm_enrolments AS enrolment ON enrolment.id=rights.enrolment_id
		ORDER BY enrolment.normalised_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	got := map[string]int64{}
	rowCount := 0
	for rows.Next() {
		var id string
		var rights int64
		if err := rows.Scan(&id, &rights); err != nil {
			t.Fatal(err)
		}
		rowCount++
		got[id] = rights
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if rowCount != len(want) {
		t.Fatalf("live rights=%v, want %v", got, want)
	}
	for id, rights := range want {
		gotRights, ok := got[id]
		if !ok || gotRights != rights {
			t.Fatalf("live rights[%s]=%d present=%t, want %d", id, gotRights, ok, rights)
		}
	}
}

func assertArchivedIssuance(t *testing.T, harness *testdb.Harness, certificate *x509.Certificate, challenge []byte, rights int64, want int) {
	t.Helper()
	certificateDigest := sha256.Sum256(certificate.Raw)
	var count int
	if err := harness.MigrationPool().QueryRow(context.Background(), `
		SELECT count(*) FROM mdm_issued_access_rights_archive
		WHERE certificate_sha256=$1 AND challenge_sha256=$2 AND rights_mask=$3
		  AND archived_at>=issued_at`, certificateDigest[:], challenge, rights).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != want {
		t.Fatalf("archived issuance rows=%d, want %d", count, want)
	}
}

func identityStateSnapshot(t *testing.T, harness *testdb.Harness) []byte {
	t.Helper()
	var snapshot []byte
	if err := harness.MigrationPool().QueryRow(context.Background(), `SELECT COALESCE(jsonb_agg(jsonb_build_object('certificate',encode(certificate_sha256,'hex'),'channel',device_channel_id,'revoked',revoked_at) ORDER BY certificate_sha256),'[]'::jsonb) FROM mdm_scep_identities`).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	return snapshot
}
