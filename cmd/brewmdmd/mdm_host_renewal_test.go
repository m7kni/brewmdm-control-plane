package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
)

func hostRenewalFixture(t *testing.T) (*testdb.Harness, string, string, string) {
	t.Helper()
	_, _, _ = commandTelemetryCollector(t)
	h := startLedgerSchemaHarness(t)
	adeCommandEnvironment(t, h)
	directory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	hierarchy := filepath.Join(directory, "hierarchy")
	if err := enrol.BootstrapHierarchy(hierarchy); err != nil {
		t.Fatal(err)
	}
	runtimeRef := filepath.Join(hierarchy, "runtime.json")
	t.Setenv("BREWMDM_MDM_SCEP_CA_SECRET_REFERENCE", runtimeRef)
	return h, directory, runtimeRef, importHostRenewalFixturePush(t, directory)
}

const hostRenewalFixtureRights = 3

func issueHostRenewalFixtureProfile(t *testing.T, certificatePath, output string) error {
	t.Helper()
	var stdout bytes.Buffer
	err := run(t.Context(), []string{"mdm-enrollment-profile", certificatePath, output, strconv.Itoa(hostRenewalFixtureRights)}, &stdout)
	if stdout.Len() != 0 {
		t.Fatal("host enrolment wrote to stdout")
	}
	return err
}

func TestMDMHostIssuedProfileRetainsExactRenewalTemplate(t *testing.T) {
	h, directory, runtimeRef, certificatePath := hostRenewalFixture(t)
	ctx := t.Context()
	output := filepath.Join(directory, "issued.mobileconfig")
	if err := issueHostRenewalFixtureProfile(t, certificatePath, output); err != nil {
		t.Fatalf("host enrolment did not issue a profile: %v", err)
	}
	info, err := os.Lstat(output)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatal("host enrollment did not leave a private regular archive")
	}
	raw, err := os.ReadFile(output) // #nosec G304 -- fixture output within the test's temporary directory.
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	cms, err := pkcs7.Parse(raw)
	if err != nil {
		t.Fatal("host output was not a CMS archive")
	}
	defer clear(cms.Content)
	originalChallenge, originalUUID := hostRenewalFixtureProfileIdentity(t, cms.Content)
	digest := sha256.Sum256([]byte(originalChallenge))
	pool := h.ApplicationPool()
	var rights int
	var issuedAt time.Time
	err = pool.QueryRow(ctx, `SELECT r.rights_mask,r.issued_at FROM mdm_issued_profile_rights r
 JOIN mdm_scep_challenges c ON c.digest=r.challenge_sha256
 WHERE r.challenge_sha256=$1 AND c.consumed_at IS NULL`, digest[:]).Scan(&rights, &issuedAt)
	if err != nil || rights != hostRenewalFixtureRights {
		t.Fatalf("signed archive did not match a committed challenge and rights reservation: rights=%d err=%v", rights, err)
	}
	authority, err := enrol.LoadAuthority(runtimeRef, "1", enrol.NewPostgresIdentityStore(pool))
	if err != nil {
		t.Fatal(err)
	}
	if !enrol.VerifyProfile(enrol.Profile{Payload: cms.Content, Signed: raw}, []*x509.Certificate{authority.Certificate, authority.Root}, issuedAt) {
		t.Fatal("host archive did not verify against the fixture issuer at issuance")
	}

	var template []byte
	err = pool.QueryRow(ctx, `SELECT template FROM mdm_identity_renewal_profiles WHERE lineage_sha256=$1`, digest[:]).Scan(&template)
	if errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("host profile issued without a committed renewal template")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer clear(template)
	if bytes.Contains(template, []byte(originalChallenge)) || bytes.Contains(template, []byte(originalUUID)) {
		t.Fatal("renewal template retained the issued SCEP challenge or identity UUID")
	}
	templateChallenge, templateUUID := hostRenewalFixtureProfileIdentity(t, template)
	restored := bytes.ReplaceAll(template, []byte(templateUUID), []byte(originalUUID))
	defer clear(restored)
	rehydrated := bytes.Replace(restored, []byte(templateChallenge), []byte(originalChallenge), 1)
	defer clear(rehydrated)
	if !bytes.Equal(rehydrated, cms.Content) {
		t.Fatal("renewal template changed issued bytes outside the SCEP challenge and identity UUID")
	}
	store := enrol.NewPostgresIdentityStore(pool)
	if ok, err := store.CheckChallenge(ctx, originalChallenge); err != nil || !ok {
		t.Fatal("newly published profile has no redeemable challenge")
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE mdm_scep_challenges SET expires_at = clock_timestamp() WHERE digest = $1`, digest[:]); err != nil {
		t.Fatal("could not expire the synthetic reservation")
	}
	if ok, err := store.CheckChallenge(ctx, originalChallenge); err != nil || ok {
		t.Fatal("retaining a template made an expired challenge redeemable")
	}
}

func TestMDMHostProfileReservationAndPublication(t *testing.T) {
	h, directory, _, certificatePath := hostRenewalFixture(t)
	ctx := t.Context()
	migration := h.MigrationPool()
	t.Run("occupied-output", func(t *testing.T) {
		output := filepath.Join(directory, "occupied.mobileconfig")
		original := []byte("synthetic occupied file")
		if err := os.WriteFile(output, original, 0600); err != nil {
			t.Fatal(err)
		}
		if err := issueHostRenewalFixtureProfile(t, certificatePath, output); err == nil || err.Error() != "MDM profile output must not exist" {
			t.Fatalf("occupied output did not get a safe refusal: %v", err)
		}
		if contents, err := os.ReadFile(output); err != nil || !bytes.Equal(contents, original) { // #nosec G304 -- fixture file within the test's temporary directory.
			t.Fatal("occupied output was changed")
		}
		assertHostRenewalReservationCounts(t, h, 0)
	})
	t.Run("template-commit-refused", func(t *testing.T) {
		// The deferred trigger is reached only when the real write transaction
		// tries to commit a template. Its sequence witness survives rollback.
		if _, err := migration.Exec(ctx, `CREATE SEQUENCE fixture_host_template_commit;
 CREATE FUNCTION fixture_refuse_host_template() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN PERFORM nextval('fixture_host_template_commit'); RAISE EXCEPTION 'synthetic host template commit refusal'; END $$;
 GRANT USAGE ON SEQUENCE fixture_host_template_commit TO brewmdm_app;
 CREATE CONSTRAINT TRIGGER fixture_refuse_host_template AFTER INSERT ON mdm_identity_renewal_profiles
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fixture_refuse_host_template()`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := migration.Exec(ctx, `DROP TRIGGER fixture_refuse_host_template ON mdm_identity_renewal_profiles;
 DROP FUNCTION fixture_refuse_host_template(); DROP SEQUENCE fixture_host_template_commit`); err != nil {
				t.Error(err)
			}
		})
		output := filepath.Join(t.TempDir(), "commit-refused.mobileconfig")
		err := issueHostRenewalFixtureProfile(t, certificatePath, output)
		var commitReached bool
		if err := migration.QueryRow(ctx, `SELECT is_called FROM fixture_host_template_commit`).Scan(&commitReached); err != nil || !commitReached {
			t.Fatal("profile issuance never tried to commit the template")
		}
		if err == nil || err.Error() != "MDM profile issuance unavailable" {
			t.Fatalf("template commit failure did not return the redacted issuance error: %v", err)
		}
		if entries, err := os.ReadDir(filepath.Dir(output)); err != nil || len(entries) != 0 {
			t.Fatal("refused transaction left a profile file")
		}
		assertHostRenewalReservationCounts(t, h, 0)
	})
	t.Run("publication-failed-and-retried", func(t *testing.T) {
		parent := filepath.Join(directory, "absent-output-directory")
		output := filepath.Join(parent, "retry.mobileconfig")
		if err := issueHostRenewalFixtureProfile(t, certificatePath, output); err == nil || err.Error() != "MDM profile output incomplete" {
			t.Fatalf("failed publication did not return the redacted output error: %v", err)
		}
		if _, err := os.Lstat(output); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("failed publication left an output file")
		}
		assertHostRenewalReservationCounts(t, h, 1)
		var expiry time.Time
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT expires_at FROM mdm_scep_challenges`).Scan(&expiry); err != nil {
			t.Fatal("could not read unpublished reservation expiry")
		}
		if err := os.Mkdir(parent, 0700); err != nil {
			t.Fatal(err)
		}
		if err := issueHostRenewalFixtureProfile(t, certificatePath, output); err != nil {
			t.Fatalf("retry did not issue a fresh profile: %v", err)
		}
		assertHostRenewalReservationCounts(t, h, 2)
		archive, err := os.ReadFile(output) // #nosec G304 -- fixture output within the test's temporary directory.
		if err != nil {
			t.Fatal(err)
		}
		defer clear(archive)
		cms, err := pkcs7.Parse(archive)
		if err != nil {
			t.Fatal("retry did not publish a CMS archive")
		}
		defer clear(cms.Content)
		challenge, _ := hostRenewalFixtureProfileIdentity(t, cms.Content)
		digest := sha256.Sum256([]byte(challenge))
		var fresh, unchanged bool
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_scep_challenges WHERE digest=$1),
 EXISTS(SELECT 1 FROM mdm_scep_challenges WHERE digest<>$1 AND expires_at=$2)`, digest[:], expiry).Scan(&fresh, &unchanged); err != nil || !fresh || !unchanged {
			t.Fatal("retry reused or changed the unpublished reservation")
		}
	})
}

func assertHostRenewalReservationCounts(t *testing.T, h *testdb.Harness, want int) {
	t.Helper()
	var challenges, rights, templates, issued, matching int
	err := h.ApplicationPool().QueryRow(t.Context(), `SELECT
 (SELECT count(*) FROM mdm_scep_challenges),
 (SELECT count(*) FROM mdm_issued_profile_rights),
 (SELECT count(*) FROM mdm_identity_renewal_profiles),
 (SELECT count(*) FROM mdm_scep_identities),
 (SELECT count(*) FROM mdm_scep_challenges c JOIN mdm_issued_profile_rights r ON r.challenge_sha256=c.digest
 JOIN mdm_identity_renewal_profiles p ON p.lineage_sha256=c.digest
 WHERE c.consumed_at IS NULL AND c.expires_at>r.issued_at AND r.rights_mask=$1)`, hostRenewalFixtureRights).
		Scan(&challenges, &rights, &templates, &issued, &matching)
	if err != nil || challenges != want || rights != want || templates != want || matching != want || issued != 0 {
		t.Fatalf("challenge/rights/template/matching counts = %d/%d/%d/%d, want %d each; identities = %d, want 0; err = %v", challenges, rights, templates, matching, want, issued, err)
	}
}

func hostRenewalFixtureProfileIdentity(t *testing.T, raw []byte) (challenge, identityUUID string) {
	t.Helper()
	var profile struct {
		PayloadContent []struct {
			PayloadType    string `plist:"PayloadType"`
			PayloadUUID    string `plist:"PayloadUUID"`
			PayloadContent struct {
				Challenge string `plist:"Challenge"`
			} `plist:"PayloadContent"`
		} `plist:"PayloadContent"`
	}
	if err := plist.Unmarshal(raw, &profile); err != nil {
		t.Fatal("could not read fixture profile")
	}
	for _, item := range profile.PayloadContent {
		if item.PayloadType == "com.apple.security.scep" && item.PayloadUUID != "" && item.PayloadContent.Challenge != "" {
			return item.PayloadContent.Challenge, item.PayloadUUID
		}
	}
	t.Fatal("fixture profile has no SCEP challenge or identity UUID")
	return "", ""
}

func importHostRenewalFixturePush(t *testing.T, directory string) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{CommonName: "synthetic host push", ExtraNames: []pkix.AttributeTypeAndValue{
			{Type: asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}, Value: "com.apple.mgmt.fixture"},
		}},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(keyDER)
	keyPath := filepath.Join(directory, "fixture-push-key.der")
	if err := os.WriteFile(keyPath, keyDER, 0600); err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(directory, "fixture-push.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), []string{"mdm-import-push", keyPath, certPath, "synthetic account"}, io.Discard); err != nil {
		t.Fatalf("could not import synthetic push fixture: %v", err)
	}
	return certPath
}
