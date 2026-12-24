package credentialalarm_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/credentialalarm"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type chainPublisher struct {
	ids  []string
	fail error
}

func (p *chainPublisher) PublishInTx(_ context.Context, _ pgx.Tx, event notification.EventType, id string) error {
	if event != notification.MDMDeviceCertificateExpiry {
		return errors.New("unexpected event " + string(event))
	}
	if p.fail != nil {
		return p.fail
	}
	p.ids = append(p.ids, id)
	return nil
}

func chainCertificate(t *testing.T, name string, expires time.Time) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: expires.AddDate(-5, 0, 0), NotAfter: expires, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

// Every certificate above the device identities gives one alert when it enters
// the saved warning window: the built-in issuing CA, its intermediates and
// root, and the active external chain. The rest of the chain stays quiet.
func TestEnrolmentChainExpiryCoversEveryCertificateOnce(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	pool := h.ApplicationPool()
	settings := runtimesettings.NewStore(pool, runtimesettings.Shipped)
	const day = 24 * time.Hour
	now := time.Now()
	far := now.Add(400 * day)
	issuing := chainCertificate(t, "Built-in issuing", far)
	intermediate := chainCertificate(t, "Operator intermediate", now.Add(20*day))
	root := chainCertificate(t, "Operator root", now.Add(-day))
	builtIn := []*x509.Certificate{issuing, intermediate, root}
	anchor := chainCertificate(t, "External root", far)
	external := chainCertificate(t, "External intermediate", now.Add(10*day))
	publisher := &chainPublisher{}
	report := func(stage string, want int) {
		t.Helper()
		got, err := credentialalarm.ReportEnrolmentChainExpiry(ctx, pool, settings, runtimesettings.CertificateExpiryThreshold, builtIn, publisher)
		if err != nil || got != want {
			t.Fatalf("%s: %d alerts, %v; want %d", stage, got, err, want)
		}
	}

	// An alert that cannot be published is not claimed, so the next pass tries again.
	publisher.fail = errors.New("synthetic publication failure")
	if _, err := credentialalarm.ReportEnrolmentChainExpiry(ctx, pool, settings, runtimesettings.CertificateExpiryThreshold, builtIn, publisher); !errors.Is(err, publisher.fail) {
		t.Fatalf("publication failure = %v", err)
	}
	publisher.fail = nil
	report("built-in intermediate and root", 2)
	report("another pass", 0)

	issuer, user, anchorDigest := uuid.New(), uuid.New(), sha256.Sum256(anchor.Raw)
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_enrolment_issuers(id,kind,state,display_name,url_scheme,url_host,connection_dek_generation,connection_aad_version,connection_nonce,connection_ciphertext,connection_tag,
 trust_anchor_der,trust_anchor_sha256,intermediates_der,trust_not_after,saved_by_user_id,saved_at)
VALUES($1,'external-scep','draft','Corporate device CA','https','ca.example.test',1,1,decode(repeat('00',12),'hex'),'\x01',decode(repeat('00',16),'hex'),$2,$3,$4,$5,$6,clock_timestamp())`,
		issuer, anchor.Raw, anchorDigest[:], [][]byte{external.Raw}, external.NotAfter, user); err != nil {
		t.Fatal(err)
	}
	report("a draft signs nothing", 0)
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolment_issuers SET state='active',activated_by_user_id=$2,activated_at=clock_timestamp() WHERE id=$1`, issuer, user); err != nil {
		t.Fatal(err)
	}
	report("the active external intermediate", 1)
	report("a last pass", 0)

	rows, err := pool.Query(ctx, `SELECT id::text,certificate_sha256,authority,subject,transition FROM mdm_enrolment_chain_expiry_alarms`)
	if err != nil {
		t.Fatal(err)
	}
	type alarm struct {
		ID                             string
		Digest                         []byte
		Authority, Subject, Transition string
	}
	alarms, err := pgx.CollectRows(rows, pgx.RowToStructByPos[alarm])
	if err != nil {
		t.Fatal(err)
	}
	want := map[[32]byte][3]string{
		sha256.Sum256(intermediate.Raw): {"built-in", "CN=Operator intermediate", "expiring"},
		sha256.Sum256(root.Raw):         {"built-in", "CN=Operator root", "expired"},
		sha256.Sum256(external.Raw):     {"external", "CN=External intermediate", "expiring"},
	}
	if len(alarms) != len(want) || len(publisher.ids) != len(want) {
		t.Fatalf("%d alarms and %d notices, want %d of each", len(alarms), len(publisher.ids), len(want))
	}
	published := map[string]bool{}
	for _, id := range publisher.ids {
		published[id] = true
	}
	for _, got := range alarms {
		if want[[32]byte(got.Digest)] != [3]string{got.Authority, got.Subject, got.Transition} || !published[got.ID] {
			t.Fatalf("alarm = %+v", got)
		}
	}
}
