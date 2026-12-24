package notification

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// One catalogue entry carries both credential lifecycles: an ADE token claim
// renders from the alarm table with its window, and a push certificate alarm
// still renders from its audit fact. An unknown record stays unavailable.
func TestCredentialExpiringRendersADEClaimsAndPushAuditFacts(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	harness := testdb.StartEmpty(t)
	applyNotificationSchema(ctx, t, harness)
	fragment, err := os.ReadFile("../../db/schema/000000001031_mdm_credential_expiry_alarms.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, string(fragment)); err != nil {
		t.Fatal(err)
	}
	pool := harness.ApplicationPool()
	expiresAt := time.Date(2031, time.June, 1, 12, 0, 0, 0, time.UTC)
	adeClaim, pushClaim := uuid.New(), uuid.New()
	pushRecorded := expiresAt.Add(-10 * 24 * time.Hour)
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_credential_expiry_alarms(id,credential_kind,expires_at,alarm_window,recorded_at) VALUES($1,'ade-token',$2,'14d',clock_timestamp()),($3,'push-certificate',$2,'14d',$4)`, adeClaim, expiresAt, pushClaim, pushRecorded); err != nil {
		t.Fatal(err)
	}
	// The push recorder appends its audit fact with the claim's own instant.
	entry, err := audit.NewMDMPushCertificateExpiring(audit.Server(), expiresAt, pushRecorded)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return audit.NewPostgresAppender().Append(ctx, tx, entry)
	}); err != nil {
		t.Fatal(err)
	}
	var pushAudit uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT id FROM audit_events WHERE event_type='mdm.push-certificate.expiring'`).Scan(&pushAudit); err != nil {
		t.Fatal(err)
	}
	dispatcher := &Dispatcher{pool: pool, publicOrigin: "https://control.example.test"}
	facts := func(recordID uuid.UUID) string {
		t.Helper()
		presentation, data, err := dispatcher.notificationMessageData(ctx, MDMCredentialExpiring, recordID)
		if err != nil {
			t.Fatalf("render %s: %v", recordID, err)
		}
		if presentation.Subject != "BrewMDM MDM: Credential needs attention" {
			t.Fatalf("subject=%q", presentation.Subject)
		}
		var b strings.Builder
		for _, fact := range data.Facts {
			b.WriteString(fact.Label + "=" + fact.Value + ";")
		}
		return b.String()
	}
	ade := facts(adeClaim)
	for _, want := range []string{"Credential=Automated Device Enrollment server token;", "Alarm window=14 days before expiry;", "Token expires="} {
		if !strings.Contains(ade, want) {
			t.Fatalf("ADE facts %q missing %q", ade, want)
		}
	}
	pushFacts := facts(pushAudit)
	for _, want := range []string{"Credential=Push certificate;", "Certificate condition=Renewal window reached;", "Alarm window=14 days before expiry;"} {
		if !strings.Contains(pushFacts, want) {
			t.Fatalf("push facts %q missing %q", pushFacts, want)
		}
	}
	expiredAt := expiresAt.Add(time.Minute)
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_credential_expiry_alarms(id,credential_kind,expires_at,alarm_window,recorded_at) VALUES($1,'push-certificate',$2,'expired',$3)`, uuid.New(), expiresAt, expiredAt); err != nil {
		t.Fatal(err)
	}
	expired, err := audit.NewMDMPushCertificateExpiring(audit.Server(), expiresAt, expiredAt)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error { return audit.NewPostgresAppender().Append(ctx, tx, expired) }); err != nil {
		t.Fatal(err)
	}
	var expiredAudit uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT id FROM audit_events WHERE event_type='mdm.push-certificate.expiring' AND occurred_at=$1`, expiredAt).Scan(&expiredAudit); err != nil {
		t.Fatal(err)
	}
	expiredFacts := facts(expiredAudit)
	for id, want := range map[uuid.UUID]string{pushAudit: "The MDM push certificate needs renewal.", expiredAudit: "The MDM push certificate has expired."} {
		_, data, err := dispatcher.notificationMessageData(ctx, MDMCredentialExpiring, id)
		if err != nil || data.Summary != want {
			t.Errorf("push summary = %q, %v, want %q", data.Summary, err, want)
		}
	}
	if !strings.Contains(expiredFacts, "Certificate condition=Expired;") || !strings.Contains(expiredFacts, "Alarm window=Expired;") || !strings.Contains(expiredFacts, "same Apple Account") || strings.Contains(expiredFacts, "Renewal window reached") {
		t.Errorf("expired push: %s", expiredFacts)
	}
	if !strings.Contains(pushFacts, "same Apple Account") {
		t.Errorf("missing renewal instructions: %s", pushFacts)
	}
	// A push claim is never a notification record: push notifies through its
	// audit fact, so its claim ID is not renderable.
	for _, unknown := range []uuid.UUID{pushClaim, uuid.New()} {
		if _, _, err := dispatcher.notificationMessageData(ctx, MDMCredentialExpiring, unknown); err == nil {
			t.Fatalf("record %s rendered, want unavailable", unknown)
		}
	}
}

// A TLS chain claim renders through the same catalogue entry from the alarm
// table with its own credential name and window; it carries no host or
// certificate name because the claim holds none.
func TestCredentialExpiringRendersAppleBusinessKeyClaims(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	harness := testdb.StartEmpty(t)
	applyNotificationSchema(ctx, t, harness)
	for _, name := range []string{"000000001031_mdm_credential_expiry_alarms.sql", "000000001095_mdm_tls_chain_expiry_alarm.sql", "000000001133_apple_business.sql"} {
		fragment, err := os.ReadFile("../../db/schema/" + name) // #nosec G304 -- fixed repository fixture names.
		if err != nil {
			t.Fatal(err)
		}
		statements := string(fragment)
		if name == "000000001133_apple_business.sql" {
			// Only the alarm kind widening: the rest needs the full schema.
			statements, _, _ = strings.Cut(statements, "CREATE TABLE apple_business_credential_observations")
		}
		if _, err := harness.MigrationPool().Exec(ctx, statements); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	pool := harness.ApplicationPool()
	claim := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_credential_expiry_alarms(id,credential_kind,expires_at,alarm_window,recorded_at) VALUES($1,'apple-business-api',$2,'14d',clock_timestamp())`, claim, time.Date(2031, time.June, 1, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	dispatcher := &Dispatcher{pool: pool, publicOrigin: "https://control.example.test"}
	_, data, err := dispatcher.notificationMessageData(ctx, MDMCredentialExpiring, claim)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, fact := range data.Facts {
		b.WriteString(fact.Label + "=" + fact.Value + ";")
	}
	for _, want := range []string{"Credential=Apple Business API key;", "Key expires=", "Alarm window=14 days before expiry;"} {
		if !strings.Contains(b.String(), want) {
			t.Fatalf("Apple Business facts %q missing %q", b.String(), want)
		}
	}
}

// An Apps and Books token claim renders from the alarm table alone: the email
// names the credential, its expiry and its window, never a location.
func TestCredentialExpiringRendersAppsBooksTokenClaims(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	harness := testdb.StartEmpty(t)
	applyNotificationSchema(ctx, t, harness)
	for _, name := range []string{"000000001031_mdm_credential_expiry_alarms.sql", "000000001201_mdm_apps_books_token_expiry_alarm.sql"} {
		fragment, err := os.ReadFile("../../db/schema/" + name) // #nosec G304 -- fixed repository fixture names.
		if err != nil {
			t.Fatal(err)
		}
		if _, err := harness.MigrationPool().Exec(ctx, string(fragment)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	pool := harness.ApplicationPool()
	claim := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_credential_expiry_alarms(id,credential_kind,expires_at,alarm_window,recorded_at) VALUES($1,'apps-and-books-token',$2,'60d',clock_timestamp())`, claim, time.Date(2031, time.June, 1, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	dispatcher := &Dispatcher{pool: pool, publicOrigin: "https://control.example.test"}
	_, data, err := dispatcher.notificationMessageData(ctx, MDMCredentialExpiring, claim)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, fact := range data.Facts {
		b.WriteString(fact.Label + "=" + fact.Value + ";")
	}
	for _, want := range []string{"Credential=Apps and Books token;", "Token expires=", "Alarm window=60 days before expiry;"} {
		if !strings.Contains(b.String(), want) {
			t.Fatalf("Apps and Books facts %q missing %q", b.String(), want)
		}
	}
}

func TestCredentialExpiringRendersTLSChainClaims(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	harness := testdb.StartEmpty(t)
	applyNotificationSchema(ctx, t, harness)
	for _, name := range []string{"000000001031_mdm_credential_expiry_alarms.sql", "000000001095_mdm_tls_chain_expiry_alarm.sql"} {
		fragment, err := os.ReadFile("../../db/schema/" + name) // #nosec G304 -- fixed repository fixture names.
		if err != nil {
			t.Fatal(err)
		}
		if _, err := harness.MigrationPool().Exec(ctx, string(fragment)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	pool := harness.ApplicationPool()
	expiresAt := time.Date(2031, time.June, 1, 12, 0, 0, 0, time.UTC)
	claim := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_credential_expiry_alarms(id,credential_kind,expires_at,alarm_window,recorded_at) VALUES($1,'tls-chain',$2,'7d',clock_timestamp())`, claim, expiresAt); err != nil {
		t.Fatal(err)
	}
	dispatcher := &Dispatcher{pool: pool, publicOrigin: "https://control.example.test"}
	presentation, data, err := dispatcher.notificationMessageData(ctx, MDMCredentialExpiring, claim)
	if err != nil {
		t.Fatal(err)
	}
	if presentation.Subject != "BrewMDM MDM: Credential needs attention" {
		t.Fatalf("subject=%q", presentation.Subject)
	}
	var b strings.Builder
	for _, fact := range data.Facts {
		b.WriteString(fact.Label + "=" + fact.Value + ";")
	}
	for _, want := range []string{"Credential=TLS certificate chain;", "Chain expires=", "Alarm window=7 days before expiry;"} {
		if !strings.Contains(b.String(), want) {
			t.Fatalf("TLS facts %q missing %q", b.String(), want)
		}
	}
}
