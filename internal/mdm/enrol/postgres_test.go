package enrol

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"testing"
	"time"

	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestProfileIssuanceReservesRestrictedRightsUsedByGeneratedProfile(t *testing.T) {
	t.Parallel()
	harness := identityTestDatabase(t)
	ctx := context.Background()
	store := NewPostgresIdentityStore(harness.ApplicationPool())
	issuance, err := store.NewProfileIssuance(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(issuance.challenge))
	var rights int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT issued.rights_mask
		FROM mdm_issued_profile_rights AS issued
		JOIN mdm_scep_challenges AS challenge ON challenge.digest = issued.challenge_sha256
		WHERE issued.challenge_sha256 = $1 AND challenge.consumed_at IS NULL`, digest[:]).Scan(&rights); err != nil {
		t.Fatal(err)
	}
	if rights != 1 {
		t.Fatalf("reserved rights = %d, want 1", rights)
	}
	config := fixtureConfig(t)
	config.Issuance = issuance
	profile, err := Generate(ctx, config, &recordingSigner{})
	if err != nil {
		t.Fatal(err)
	}
	root := parsePlist(t, profile.Payload)
	content := dictionary(t, root)["PayloadContent"].([]any)
	issued, ok := payload(t, content, "com.apple.mdm")["AccessRights"].(int)
	if !ok || issued != 1 || issued&1 == 0 || issued&1024 != 0 {
		t.Fatalf("generated AccessRights = %v, want restricted mask 1 with ProfileList and without SecurityInfo", issued)
	}
}

func TestProfileIssuanceRollsBackChallengeWhenRightsReservationFails(t *testing.T) {
	t.Parallel()
	harness := identityTestDatabase(t)
	ctx := context.Background()
	store := NewPostgresIdentityStore(harness.ApplicationPool())
	for _, invalid := range []int{0, AccessRights + 1} {
		if _, err := store.NewProfileIssuance(ctx, invalid); err == nil {
			t.Fatalf("NewProfileIssuance(%d) succeeded", invalid)
		}
	}
	if _, err := harness.MigrationPool().Exec(ctx, `REVOKE INSERT ON mdm_issued_profile_rights FROM brewmdm_app`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.NewProfileIssuance(ctx, 1); err == nil {
		t.Fatal("NewProfileIssuance() succeeded without rights insert authority")
	}
	var challenges, rights int
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_scep_challenges`).Scan(&challenges); err != nil {
		t.Fatal(err)
	}
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_issued_profile_rights`).Scan(&rights); err != nil {
		t.Fatal(err)
	}
	if challenges != 0 || rights != 0 {
		t.Fatalf("failed issuance committed challenges=%d rights=%d, want 0/0", challenges, rights)
	}
}

func TestCertificateIssuanceAndRenewalRetainExactProfileProvenance(t *testing.T) {
	t.Parallel()
	harness := identityTestDatabase(t)
	ctx := context.Background()
	store := NewPostgresIdentityStore(harness.ApplicationPool())
	issuance, err := store.NewProfileIssuance(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	first := &x509.Certificate{Raw: []byte("first issued certificate"), NotAfter: time.Now().Add(time.Hour)}
	accepted, err := store.ConsumeAndRecord(ctx, issuance.challenge, first)
	if err != nil || !accepted {
		t.Fatalf("ConsumeAndRecord() accepted=%t error=%v", accepted, err)
	}
	firstDigest := sha256.Sum256(first.Raw)
	lineage := sha256.Sum256([]byte(issuance.challenge))
	var firstIdentities, firstLinks int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_scep_identities WHERE certificate_sha256=$1),(SELECT count(*) FROM mdm_issued_profile_identities WHERE certificate_sha256=$1 AND challenge_sha256=$2)`, firstDigest[:], lineage[:]).Scan(&firstIdentities, &firstLinks); err != nil || firstIdentities != 1 || firstLinks != 1 {
		t.Fatalf("first issuance exact provenance=%d/%d: %v", firstIdentities, firstLinks, err)
	}
	for _, statement := range []struct {
		query string
		args  []any
	}{
		{query: `INSERT INTO mdm_devices(device_channel_id) VALUES('renewal-device')`},
		{query: `UPDATE mdm_scep_identities SET device_channel_id='renewal-device' WHERE certificate_sha256=$1`, args: []any{firstDigest[:]}},
		{query: `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES('renewal-device',$1)`, args: []any{firstDigest[:]}},
		{query: `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES('11111111-1111-4111-8111-111111111111','renewal-device','renewal-device','device','topic','magic','00',true,1)`},
	} {
		if _, err := harness.ApplicationPool().Exec(ctx, statement.query, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	renewed := &x509.Certificate{Raw: []byte("renewed issued certificate"), NotAfter: time.Now().Add(2 * time.Hour)}
	if err := store.RecordRenewedCertificate(ctx, first, renewed); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordRenewedCertificate(ctx, first, renewed); err != nil {
		t.Fatalf("idempotent renewal persistence retry: %v", err)
	}
	var rights int
	renewedDigest := sha256.Sum256(renewed.Raw)
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT rights.rights_mask
		FROM mdm_issued_profile_identities AS identity
		JOIN mdm_issued_profile_rights AS rights USING (challenge_sha256)
		WHERE identity.certificate_sha256 = $1 AND identity.challenge_sha256 = $2`, renewedDigest[:], lineage[:]).Scan(&rights); err != nil || rights != 1 {
		t.Fatalf("renewed certificate rights = %d, %v; want 1", rights, err)
	}
	var renewedIdentities, renewedLinks int
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_scep_identities WHERE certificate_sha256=$1`, renewedDigest[:]).Scan(&renewedIdentities); err != nil {
		t.Fatal(err)
	}
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_issued_profile_identities WHERE certificate_sha256=$1`, renewedDigest[:]).Scan(&renewedLinks); err != nil {
		t.Fatal(err)
	}
	if renewedIdentities != 1 || renewedLinks != 1 {
		t.Fatalf("idempotent renewal retry identities=%d links=%d, want 1/1", renewedIdentities, renewedLinks)
	}

	orphan := &x509.Certificate{Raw: []byte("certificate without profile provenance"), NotAfter: time.Now().Add(time.Hour)}
	if err := store.RecordCertificate(ctx, orphan); err != nil {
		t.Fatal(err)
	}
	refused := &x509.Certificate{Raw: []byte("renewal without profile provenance"), NotAfter: time.Now().Add(2 * time.Hour)}
	if err := store.RecordRenewedCertificate(ctx, orphan, refused); err == nil {
		t.Fatal("renewal inherited rights without issuance provenance")
	}
	refusedDigest := sha256.Sum256(refused.Raw)
	var count int
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_scep_identities WHERE certificate_sha256 = $1`, refusedDigest[:]).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("failed renewal committed identities=%d, want 0", count)
	}
}

func TestCertificatePersistenceRollsBackChallengeWithoutReservedRights(t *testing.T) {
	t.Parallel()
	harness := identityTestDatabase(t)
	ctx := context.Background()
	challenge := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	digest := sha256.Sum256([]byte(challenge))
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_scep_challenges (digest, expires_at) VALUES ($1, clock_timestamp() + interval '1 hour')`, digest[:]); err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{Raw: []byte("certificate for unreserved challenge"), NotAfter: time.Now().Add(time.Hour)}
	accepted, err := NewPostgresIdentityStore(harness.ApplicationPool()).ConsumeAndRecord(ctx, challenge, certificate)
	if err == nil || accepted {
		t.Fatalf("ConsumeAndRecord() accepted=%t error=%v, want provenance refusal", accepted, err)
	}
	certificateDigest := sha256.Sum256(certificate.Raw)
	var unconsumed bool
	var identities int
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT consumed_at IS NULL FROM mdm_scep_challenges WHERE digest = $1`, digest[:]).Scan(&unconsumed); err != nil {
		t.Fatal(err)
	}
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_scep_identities WHERE certificate_sha256 = $1`, certificateDigest[:]).Scan(&identities); err != nil {
		t.Fatal(err)
	}
	if !unconsumed || identities != 0 {
		t.Fatalf("failed persistence left challenge_unconsumed=%t identities=%d, want true/0", unconsumed, identities)
	}
}

func identityTestDatabase(t *testing.T) *testdb.Harness {
	t.Helper()
	// Current manual-origin guards must observe the real provenance relations;
	// a missing relation is an error, never evidence of non-ADE origin.
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	return harness
}

func TestSCEPRefusesACMEIdentifier(t *testing.T) {
	t.Parallel()
	h := identityTestDatabase(t)
	ctx := t.Context()
	store := NewPostgresIdentityStore(h.ApplicationPool())
	res, err := store.NewProfileIssuance(ctx, AccessRights)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(res.challenge))
	if _, err = h.MigrationPool().Exec(ctx, "UPDATE mdm_scep_challenges SET protocol='acme' WHERE digest=$1", digest[:]); err != nil {
		t.Fatal(err)
	}
	if ok, err := store.CheckChallenge(ctx, res.challenge); err != nil || ok {
		t.Fatalf("ACME identifier accepted for SCEP signing: %v, %v", ok, err)
	}
	if ok, err := store.Consume(ctx, res.challenge); err != nil || ok {
		t.Fatalf("ACME identifier consumed by SCEP: %v, %v", ok, err)
	}
}
