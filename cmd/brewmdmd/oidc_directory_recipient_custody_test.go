package main

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/email/emailtmpl"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
	"github.com/m7kni/brewmdm-control-plane/internal/report"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	reportlimits "github.com/m7kni/brewmdm-protocol/go/report"
)

func TestDirectoryRecipientYieldsToVerifiedWriterAndSuppressesFrozenDelivery(t *testing.T) {
	const (
		olderAddress   = "retired-directory@example.test"
		currentAddress = "current-directory@example.test"
		olderSubject   = "retired-directory-subject"
		currentWriter  = "current-verified-subject"
		olderWriter    = "retired-verified-subject"
	)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	harness, idp := startLedgerSchemaHarness(t), newFixtureIdentityProvider(t)
	pool, client := harness.ApplicationPool(), idp.server.Client()
	values := oidcOnlyEnvironment(idp.server.URL)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ownerID := seedOrdinaryOIDCOwner(ctx, t, harness, idp)
	users := map[string]uuid.UUID{ordinaryOIDCOwnerSubject: ownerID}
	for _, subject := range []string{olderSubject, currentWriter, olderWriter} {
		user := uuid.New()
		_, err := pool.Exec(ctx, `INSERT INTO users(id, role) VALUES ($1, 'operator')`, user)
		must(err)
		_, err = pool.Exec(ctx, `INSERT INTO oidc_identities(connection_id, issuer, subject, user_id)
SELECT id, issuer, $1, $2 FROM oidc_connections WHERE state='active'`, subject, user)
		must(err)
		users[subject] = user
	}
	idp.claims = map[string]map[string]any{
		ordinaryOIDCOwnerSubject: {"email": currentAddress},
		olderSubject:             {"email": olderAddress},
		currentWriter:            {"email": currentAddress, "email_verified": true},
		olderWriter:              {"email": olderAddress, "email_verified": true},
	}
	trustConfig, err := config.LoadOIDCStartupTrust(environmentLookup(values))
	must(err)
	trust, err := oidc.NewStartupTrust(trustConfig)
	must(err)
	_, err = oidc.PreflightStartupBinding(ctx, pool, trust, client)
	must(err)
	_, err = oidc.ApplyStartupBinding(ctx, pool, trust, audit.NewPostgresAppender())
	must(err)
	process, err := startOIDCOnly(ctx, t, harness, values, client)
	must(err)
	console := &firstOwnerConsole{t: t, idp: idp, handler: process.handler}

	directorySignIn := func(subject string) string {
		t.Helper()
		console.signIn(subject)
		var id string
		must(pool.QueryRow(ctx, `SELECT id::text FROM user_email_identities
WHERE user_id=$1 AND source='oidc_directory' AND state='directory'`, users[subject]).Scan(&id))
		return id
	}
	// Put the older contact into its historical state without relying on
	// a second set of claims or on expiry. Retirement itself is not under test.
	retire := func(id string) {
		t.Helper()
		result, err := pool.Exec(ctx, `UPDATE user_email_identities SET state='disabled', disabled_at=clock_timestamp() WHERE id=$1`, id)
		must(err)
		if result.RowsAffected() != 1 {
			t.Fatal("did not retire the fixture contact")
		}
	}
	olderID := directorySignIn(olderSubject)
	retire(olderID)
	currentID := directorySignIn(ordinaryOIDCOwnerSubject)
	var sessionID string
	must(pool.QueryRow(ctx, `SELECT id::text FROM sessions WHERE user_id=$1 AND scope='general' AND revoked_at IS NULL`, ownerID).Scan(&sessionID))

	limits := report.Limits{
		MaximumWindowSeconds:          reportlimits.ReportV1MaximumWindowSeconds,
		DefaultWindowSeconds:          reportlimits.ReportV1DefaultWindowSeconds,
		MaximumRowsPerReport:          reportlimits.ReportV1MaximumRowsPerReport,
		MaximumExportBytes:            reportlimits.ReportV1MaximumExportBytes,
		ScheduleCadenceMinimumSeconds: reportlimits.ReportV1ScheduleCadenceMinimumSeconds,
		DefaultScheduleCadenceSeconds: reportlimits.ReportV1DefaultScheduleCadenceSeconds,
		MaximumRecipientsPerSchedule:  reportlimits.ReportV1MaximumRecipientsPerSchedule,
	}
	schedules, err := report.NewScheduleService(pool, limits, reportEmailAvailability{enabled: true})
	must(err)
	input := report.ScheduleInput{Types: []report.Type{report.CompliancePosture},
		WindowSeconds: limits.DefaultWindowSeconds, CadenceSeconds: limits.DefaultScheduleCadenceSeconds,
		RecipientEmailIdentityIDs: []string{currentID}}
	saved, err := schedules.Create(ctx, ownerID.String(), sessionID, "custody-create", input)
	must(err)
	if !slices.Equal(saved.Recipients, []report.ScheduleRecipient{{EmailIdentityID: currentID, Delivery: report.DeliveryAvailable}}) {
		t.Fatal("the directory version was not saved as an available recipient before the collision")
	}

	// Freeze the selected ID with the real outbox writer. Use the database's
	// saved creation time for an already-due fixture occurrence: the next
	// scheduled run is in the future, and the digest must be generated by insert time.
	due := saved.CreatedAt
	intent := report.DigestIntent{ScheduleID: saved.ID, DueAt: due,
		Documents: []report.Document{{Type: report.CompliancePosture, GeneratedAt: due,
			Window: report.Window{Start: due.Add(-time.Hour), End: due},
			Rows:   []report.Row{{"kind": "summary", "compliant": 1, "nonCompliant": 0, "unknown": 0}}}},
		RecipientEmailIdentityIDs: []string{saved.Recipients[0].EmailIdentityID}}
	must(storepkg.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return report.NewPostgreSQLDigestOutboxWriter().EnqueueReportDigest(ctx, tx, intent)
	}))
	var delivery outbox.Delivery
	delivery.Topic = outbox.TopicReportDigestReady
	must(pool.QueryRow(ctx, `SELECT id::text FROM report_digests WHERE schedule_id=$1 AND due_at=$2`, saved.ID, due).Scan(&delivery.ReportDigestID))

	verifiedSignIn := func(subject, directoryID, wantDirectoryState string) string {
		t.Helper()
		console.signIn(subject)
		var state, strongerID string
		if err := pool.QueryRow(ctx, `SELECT directory.state, strong.id::text
FROM user_email_identities directory JOIN user_email_identities strong
  ON strong.blind_index_version=directory.blind_index_version AND strong.blind_index=directory.blind_index
WHERE directory.id=$1 AND directory.source='oidc_directory'
  AND strong.user_id=$2 AND strong.source='oidc' AND strong.state='verified'`, directoryID, users[subject]).Scan(&state, &strongerID); err != nil || state != wantDirectoryState {
			t.Fatalf("verified write beside %s directory version: directory state %q, lookup error %v", wantDirectoryState, state, err)
		}
		return strongerID
	}
	// This callback runs after opening the still-eligible contact and before
	// the last eligibility check. Commit a real verified sign-in here so the
	// final check, not the initial claim or contact open, must stop delivery.
	var strongerID string
	process.services.reportDelivery.WithContact(func(context.Context) emailtmpl.Contact {
		strongerID = verifiedSignIn(currentWriter, currentID, "directory")
		return emailtmpl.Contact{}
	})
	must(process.services.reportDelivery.Dispatch(ctx, delivery))
	var frozenID, state string
	var attempts int
	must(pool.QueryRow(ctx, `SELECT email_identity_id::text, state, attempt_count
FROM report_digest_recipients WHERE report_digest_id=$1`, delivery.ReportDigestID).Scan(&frozenID, &state, &attempts))
	if frozenID != currentID || state != "suppressed" || attempts != 1 || len(process.mail.messages) != 0 {
		t.Fatalf("frozen delivery: original ID %t, state %q, attempts %d, sends %d", frozenID == currentID, state, attempts, len(process.mail.messages))
	}

	assertUnavailable := func(phase, newKey string) {
		t.Helper()
		list, err := schedules.List(ctx, ownerID.String(), sessionID, report.ScheduleListInput{})
		must(err)
		if len(list.Items) != 1 || list.Items[0].ID != saved.ID ||
			!slices.Equal(list.Items[0].Recipients, []report.ScheduleRecipient{{EmailIdentityID: currentID, Delivery: report.DeliveryUnavailable}}) {
			t.Fatalf("%s: saved ID was not kept as unavailable", phase)
		}
		if _, err := schedules.Create(ctx, ownerID.String(), sessionID, newKey, input); !errors.Is(err, report.ErrInvalidInput) {
			t.Fatalf("%s: a new schedule with the stale recipient returned %v, want invalid input", phase, err)
		}
	}
	assertUnavailable("current stronger contact", "custody-reject-current")

	retire(strongerID)
	assertUnavailable("retired stronger contact", "custody-reject-history")
	verifiedSignIn(olderWriter, olderID, "disabled")
	must(process.services.reportDelivery.Dispatch(ctx, delivery))
	if len(process.mail.messages) != 0 {
		t.Fatal("replay sent to the frozen directory recipient or rerouted it")
	}
}
