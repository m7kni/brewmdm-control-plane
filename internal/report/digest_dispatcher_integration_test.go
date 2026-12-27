package report

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/csv"
	"errors"
	"fmt"
	"html"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/email"
	"github.com/m7kni/brewmdm-control-plane/internal/email/emailtmpl"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
	"github.com/m7kni/brewmdm-control-plane/internal/quota"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	emaillimits "github.com/m7kni/brewmdm-protocol/go/email"
)

func TestDigestDispatcherOpensActiveIdentityAdmitsQuotaAndSendsOnce(t *testing.T) {
	t.Parallel()
	ctx, harness, manager, identityID, delivery := prepareDigestDelivery(t, "verified")
	sender := &recordingDigestSender{}
	dispatcher := newTestDigestDispatcher(t, harness, manager, sender)
	dispatcher.WithContact(func(context.Context) emailtmpl.Contact {
		return emailtmpl.Contact{OrganisationName: "Example Ltd", HelpDeskName: "Example IT", SupportEmail: "help@example.test", SupportPhone: "+44 20 7946 0000", SupportLink: "https://help.example.test/mac"}
	})
	if err := dispatcher.Dispatch(ctx, delivery); err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	if len(sender.messages) != 1 || len(sender.messages[0].To) != 1 || sender.messages[0].To[0] != "digest-recipient@example.test" || len(sender.messages[0].CSVAttachments) != 0 {
		t.Fatalf("sent messages = %#v", sender.messages)
	}
	if sender.messages[0].Headers["X-BrewMDM-Correlation"] != delivery.ReportDigestID {
		t.Fatalf("digest correlation header = %q, want %q", sender.messages[0].Headers["X-BrewMDM-Correlation"], delivery.ReportDigestID)
	}
	if sender.messages[0].Subject != "BrewMDM reports: Scheduled report ready" || !strings.Contains(sender.messages[0].HTML, `<table role="presentation"`) ||
		!strings.Contains(sender.messages[0].HTML, "https://control.example.test") || !strings.Contains(sender.messages[0].Text, "Sent by the BrewMDM control plane") {
		t.Fatalf("digest message contract = %#v", sender.messages[0])
	}
	for _, body := range []string{sender.messages[0].Text, sender.messages[0].HTML} {
		for _, value := range []string{"Example Ltd uses BrewMDM", "Example IT", "help@example.test", "+44 20 7946 0000", "https://help.example.test/mac"} {
			if !strings.Contains(html.UnescapeString(body), value) {
				t.Fatalf("the message does not show %q", value)
			}
		}
	}
	if sender.messages[0].From != (email.Address{Address: "reports@example.test", Name: "BrewMDM"}) {
		t.Fatalf("the support contact changed the sender: %+v", sender.messages[0].From)
	}
	if got := digestRecipientState(ctx, t, harness, delivery.ReportDigestID, identityID.String()); got != "sent" {
		t.Fatalf("recipient state = %q, want sent", got)
	}
	var accountSends, addressSends int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT sent_count FROM account_email_send_quota_bucket WHERE singleton), (SELECT sent_count FROM address_email_send_quota_buckets)`).Scan(&accountSends, &addressSends); err != nil {
		t.Fatalf("read quota admission: %v", err)
	}
	if accountSends != 1 || addressSends != 1 {
		t.Fatalf("quota sends = %d/%d, want 1/1", accountSends, addressSends)
	}
	if err := dispatcher.Dispatch(ctx, delivery); err != nil {
		t.Fatalf("replay Dispatch: %v", err)
	}
	if len(sender.messages) != 1 {
		t.Fatalf("successful replay resent digest %d times", len(sender.messages))
	}
}

func TestDigestDispatcherRejectsInactiveIdentityWithoutSending(t *testing.T) {
	t.Parallel()
	ctx, harness, manager, identityID, delivery := prepareDigestDelivery(t, "disabled")
	sender := &recordingDigestSender{}
	dispatcher := newTestDigestDispatcher(t, harness, manager, sender)
	if err := dispatcher.Dispatch(ctx, delivery); err != nil {
		t.Fatalf("inactive Dispatch: %v", err)
	}
	if len(sender.messages) != 0 {
		t.Fatalf("inactive identity sent messages = %#v", sender.messages)
	}
	if got := digestRecipientState(ctx, t, harness, delivery.ReportDigestID, identityID.String()); got != "suppressed" {
		t.Fatalf("recipient state = %q, want suppressed", got)
	}
}

func TestDigestDispatcherRetriesAQueuedRecipientSkippedUnderLock(t *testing.T) {
	t.Parallel()
	ctx, harness, manager, identityID, delivery := prepareDigestDelivery(t, "verified")
	sender := &recordingDigestSender{}
	dispatcher := newTestDigestDispatcher(t, harness, manager, sender)
	// A competing worker has taken the lock but may still roll back its claim.
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var locked uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT email_identity_id FROM report_digest_recipients
WHERE report_digest_id=$1::uuid AND state='queued' FOR UPDATE`, delivery.ReportDigestID).Scan(&locked); err != nil || locked != identityID {
		t.Fatalf("lock queued recipient: %v", err)
	}
	attempt, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	err = dispatcher.Dispatch(attempt, delivery)
	if !errors.Is(err, ErrUnavailable) || attempt.Err() != nil || len(sender.messages) != 0 {
		t.Fatalf("dispatch with a locked recipient = %v, context = %v, sends = %d", err, attempt.Err(), len(sender.messages))
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	restarted := newTestDigestDispatcher(t, harness, manager, sender)
	if err := restarted.Dispatch(ctx, delivery); err != nil {
		t.Fatalf("replay after rollback: %v", err)
	}
	if got := digestRecipientState(ctx, t, harness, delivery.ReportDigestID, identityID.String()); got != "sent" || len(sender.messages) != 1 {
		t.Fatalf("recipient state = %q, sends = %d", got, len(sender.messages))
	}
}

func TestDigestDispatcherAmbiguousReceiptRemainsLeasedAndNeverResends(t *testing.T) {
	t.Parallel()
	ctx, harness, manager, identityID, delivery := prepareDigestDelivery(t, "verified")
	sender := &recordingDigestSender{err: errors.New("provider outcome unavailable")}
	dispatcher := newTestDigestDispatcher(t, harness, manager, sender)
	if err := dispatcher.Dispatch(ctx, delivery); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("ambiguous Dispatch error = %v, want unavailable", err)
	}
	if got := digestRecipientState(ctx, t, harness, delivery.ReportDigestID, identityID.String()); got != "leased" {
		t.Fatalf("recipient state = %q, want leased", got)
	}
	if err := dispatcher.Dispatch(ctx, delivery); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("ambiguous replay error = %v, want unavailable", err)
	}
	if len(sender.messages) != 1 {
		t.Fatalf("ambiguous replay attempted %d sends, want one", len(sender.messages))
	}
}

func TestDigestDispatcherPermanentBounceOverridesQueuedReceipt(t *testing.T) {
	t.Parallel()
	ctx, harness, manager, identityID, delivery := prepareDigestDelivery(t, "verified")
	recipient := "digest-recipient@example.test"
	sender := &recordingDigestSender{receipt: &email.Receipt{
		Queued:           []string{recipient},
		PermanentBounces: []string{recipient},
	}}
	dispatcher := newTestDigestDispatcher(t, harness, manager, sender)
	if err := dispatcher.Dispatch(ctx, delivery); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("permanent-bounce Dispatch error = %v, want unavailable", err)
	}
	if got := digestRecipientState(ctx, t, harness, delivery.ReportDigestID, identityID.String()); got != "leased" {
		t.Fatalf("recipient state = %q, want leased", got)
	}
}

func TestDigestDispatcherSendsOnlyReportHeadlines(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)
	window := Window{Start: start, End: end}
	generated := end.Add(15 * time.Minute)
	document := func(kind Type, rows ...Row) Document {
		return Document{Type: kind, Window: window, GeneratedAt: generated, Availability: Availability{Complete: true}, Rows: rows}
	}
	ctx, harness, manager, _, delivery := prepareDigestDelivery(t, "verified",
		document(CompliancePosture, row("summary", "compliant", 5, "nonCompliant", 2, "unknown", 1)),
		document(SoftwareInventory, row("package-version", "package", "synthetic-detail", "deviceCount", 4), row("package-version", "deviceCount", 6)),
		document(PolicyViolations, row("required-absent", "deviceID", "synthetic-detail"), row("present-not-allowed"), row("present-not-allowed"), row("present-not-allowed-aggregate", "deviceCount", 2)),
		document(OperationOutcomes,
			row("package-outcome", "outcome", "succeeded", "operationCount", 6, "totalOperationCount", 9),
			row("package-outcome", "outcome", "failed", "operationCount", 3, "totalOperationCount", 9),
			row("target-outcome", "outcome", "succeeded", "operationCount", 6),
			row("target-outcome", "outcome", "failed", "operationCount", 3)),
		document(EndpointUpdateVariants, row("endpoint-update-variant", "endpointUpdateVariant", "production", "deviceName", "synthetic-detail"), row("endpoint-update-variant", "endpointUpdateVariant", "test")),
		document(PatchCompliance, row("fleet", "affectedDevices", 2, "devices", 9, "openFindings", 7, "overdueFindings", 3, "fixedFindings", 4, "timeToPatchDenominator", 4), row("group", "affectedDevices", 2, "devices", 3)),
	)
	sender := &recordingDigestSender{}
	if err := newTestDigestDispatcher(t, harness, manager, sender).Dispatch(ctx, delivery); err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	if len(sender.messages) != 1 {
		t.Fatalf("sent %d messages, want one", len(sender.messages))
	}
	for _, body := range []string{sender.messages[0].Text, sender.messages[0].HTML} {
		const snapshot = "\nSnapshot: 2026-02-01T00:15:00Z"
		const windowLabel = "\nReport window: 2026-01-01T00:00:00Z to 2026-02-01T00:00:00Z (end excluded)"
		want := strings.Join([]string{
			"Compliance posture: 5 of 8 devices compliant; 2 non-compliant, 1 unknown." + snapshot,
			"Software inventory: 2 package-version records across 10 package-device installations." + snapshot,
			"Policy violations: Missing required packages: 1; disallowed packages present: 2 (device and package pairs)." + snapshot,
			"Operation outcomes: 6 of 9 terminal operation targets succeeded." + windowLabel,
			"Agent update variants: Macs on production: 1; Macs on test: 1." + snapshot,
			"Patch compliance: 2 of 9 devices affected; 7 open findings, 3 overdue; 4 fixed in window (4 fixes measured)." + windowLabel,
		}, "\n\n")
		if !strings.Contains(body, want) {
			t.Error("digest is missing the ordered headlines with their saved timestamps")
		}
		for _, detail := range []string{"synthetic-detail", "totalOperationCount", "timeToPatchDenominator"} {
			if strings.Contains(body, detail) {
				t.Errorf("digest exposed report detail %q outside the headline counts", detail)
			}
		}
	}
}

func TestDigestDispatcherLabelsIncompleteReportWindow(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)
	ctx, harness, manager, _, delivery := prepareDigestDelivery(t, "verified", Document{
		Type: OperationOutcomes, Window: Window{Start: start, End: end}, GeneratedAt: end,
		Availability: Availability{Complete: false},
		Rows:         []Row{row("package-outcome", "outcome", "succeeded", "operationCount", 6)},
	})
	sender := &recordingDigestSender{}
	if err := newTestDigestDispatcher(t, harness, manager, sender).Dispatch(ctx, delivery); err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	if len(sender.messages) != 1 {
		t.Fatalf("sent %d messages, want one", len(sender.messages))
	}
	for _, body := range []string{sender.messages[0].Text, sender.messages[0].HTML} {
		if !strings.Contains(body, "Operation outcomes: Counts unavailable for this incomplete report window.") ||
			strings.Contains(body, "0 of 0") || strings.Contains(body, "6 of 6") || strings.Contains(body, "operationCount") {
			t.Error("an incomplete window must be reported as unavailable rather than as an empty fleet")
		}
	}
}

func TestDigestDispatcherAttachesBoundedCSVFilesWhenEnabled(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)
	window := Window{Start: start, End: end}
	generated := end.Add(15 * time.Minute)
	documents := []Document{
		{
			Type: CompliancePosture, Window: window, GeneratedAt: generated, Availability: Availability{Complete: true},
			Rows: []Row{row("summary", "compliant", 5, "nonCompliant", 2, "unknown", 1)},
		},
		{
			Type: SoftwareInventory, Window: window, GeneratedAt: generated, Availability: Availability{Complete: true},
			Rows: []Row{row("package-version", "packageKind", "formula", "package", "homebrew/core/jq", "version", "1.7", "deviceCount", int64(9007199254740993), "permitted", true)},
		},
	}
	ctx, harness, manager, identityID, delivery := prepareDigestDeliveryWithAttachment(t, "verified", true, documents...)
	sender := &recordingDigestSender{}
	if err := newTestDigestDispatcher(t, harness, manager, sender).Dispatch(ctx, delivery); err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	if len(sender.messages) != 1 {
		t.Fatalf("sent %d messages, want one", len(sender.messages))
	}
	message := sender.messages[0]
	for _, body := range []string{message.Text, message.HTML} {
		if !strings.Contains(body, "Compliance posture: 5 of 8 devices compliant; 2 non-compliant, 1 unknown.") ||
			!strings.Contains(body, "Software inventory: 1 package-version records across 9007199254740993 package-device installations.") {
			t.Error("digest with CSV attachments did not preserve headline figures")
		}
	}
	if len(message.CSVAttachments) != 2 {
		t.Fatalf("CSV attachments = %d, want 2", len(message.CSVAttachments))
	}
	if message.CSVAttachments[0].Filename != "compliance-posture-2026-01-01-to-2026-02-01.csv" {
		t.Fatalf("first attachment filename = %q", message.CSVAttachments[0].Filename)
	}
	if message.CSVAttachments[1].Filename != "software-inventory-2026-01-01-to-2026-02-01.csv" {
		t.Fatalf("second attachment filename = %q", message.CSVAttachments[1].Filename)
	}
	firstRows, err := csv.NewReader(bytes.NewReader(message.CSVAttachments[0].Content)).ReadAll()
	if err != nil {
		t.Fatalf("parse first CSV: %v", err)
	}
	wantFirst := [][]string{
		{"kind", "rule", "compliant", "nonCompliant", "stale", "unknown", "excepted", "switchedOff", "reason", "deviceCount", "at", "status", "reportCount"},
		{"summary", "", "5", "2", "", "1", "", "", "", "", "", "", ""},
	}
	if !reflect.DeepEqual(firstRows, wantFirst) {
		t.Fatalf("first CSV = %#v, want %#v", firstRows, wantFirst)
	}
	secondRows, err := csv.NewReader(bytes.NewReader(message.CSVAttachments[1].Content)).ReadAll()
	if err != nil {
		t.Fatalf("parse second CSV: %v", err)
	}
	wantSecond := [][]string{
		{"kind", "packageKind", "package", "version", "deviceCount", "permitted"},
		{"package-version", "formula", "homebrew/core/jq", "1.7", "9007199254740993", "true"},
	}
	if !reflect.DeepEqual(secondRows, wantSecond) {
		t.Fatalf("second CSV = %#v, want %#v", secondRows, wantSecond)
	}
	if got := digestRecipientState(ctx, t, harness, delivery.ReportDigestID, identityID.String()); got != "sent" {
		t.Fatalf("recipient state = %q, want sent", got)
	}
}

func TestDigestDispatcherOmitsOversizedCSVAttachmentsAndKeepsHeadlines(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)
	window := Window{Start: start, End: end}
	generated := end.Add(15 * time.Minute)

	t.Run("oversized payload falls back before sending", func(t *testing.T) {
		const chunkBytes = 65536
		rowCount := int(emaillimits.EmailV1SmtpMaximumMessageBytes)/chunkBytes + 2
		padding := strings.Repeat("a", chunkBytes)
		rows := make([]Row, 0, rowCount)
		for i := range rowCount {
			rows = append(rows, row("package-version", "packageKind", "formula", "package", fmt.Sprintf("pkg-%04d-%s", i, padding), "version", "1.0", "deviceCount", 1, "permitted", true))
		}
		ctx, harness, manager, identityID, delivery := prepareDigestDeliveryWithAttachment(t, "verified", true, Document{
			Type: SoftwareInventory, Window: window, GeneratedAt: generated, Availability: Availability{Complete: true}, Rows: rows,
		})
		sender := &recordingDigestSender{}
		if err := newTestDigestDispatcher(t, harness, manager, sender).Dispatch(ctx, delivery); err != nil {
			t.Fatalf("Dispatch: %v", err)
		}
		if len(sender.messages) != 1 {
			t.Fatalf("sent %d messages, want one", len(sender.messages))
		}
		message := sender.messages[0]
		if len(message.CSVAttachments) != 0 {
			t.Fatalf("oversized CSV attachments = %d, want 0", len(message.CSVAttachments))
		}
		wantHeadline := fmt.Sprintf("Software inventory: %d package-version records across %d package-device installations.", rowCount, rowCount)
		for _, body := range []string{message.Text, message.HTML} {
			if !strings.Contains(body, wantHeadline) || !strings.Contains(body, digestAttachmentOmittedNotice) {
				t.Error("fallback notice missing headline counts or attachment omission notice")
			}
		}
		if got := digestRecipientState(ctx, t, harness, delivery.ReportDigestID, identityID.String()); got != "sent" {
			t.Fatalf("recipient state = %q, want sent", got)
		}
	})

	t.Run("transport ErrAttachmentTooLarge triggers notice without attachments", func(t *testing.T) {
		ctx, harness, manager, identityID, delivery := prepareDigestDeliveryWithAttachment(t, "verified", true, Document{
			Type: CompliancePosture, Window: window, GeneratedAt: generated, Availability: Availability{Complete: true},
			Rows: []Row{row("summary", "compliant", 3, "nonCompliant", 1, "unknown", 0)},
		})
		sender := &attachmentTooLargeOnceSender{}
		if err := newTestDigestDispatcher(t, harness, manager, sender).Dispatch(ctx, delivery); err != nil {
			t.Fatalf("Dispatch: %v", err)
		}
		if len(sender.attempts) != 2 {
			t.Fatalf("Send attempts = %d, want 2", len(sender.attempts))
		}
		if len(sender.attempts[0].CSVAttachments) != 1 || len(sender.attempts[1].CSVAttachments) != 0 {
			t.Fatalf("attempt attachments = %d then %d, want 1 then 0", len(sender.attempts[0].CSVAttachments), len(sender.attempts[1].CSVAttachments))
		}
		for _, body := range []string{sender.attempts[1].Text, sender.attempts[1].HTML} {
			if !strings.Contains(body, "Compliance posture: 3 of 4 devices compliant; 1 non-compliant, 0 unknown.") ||
				!strings.Contains(body, digestAttachmentOmittedNotice) {
				t.Error("fallback notice missing headline counts or attachment omission notice")
			}
		}
		if got := digestRecipientState(ctx, t, harness, delivery.ReportDigestID, identityID.String()); got != "sent" {
			t.Fatalf("recipient state = %q, want sent", got)
		}
	})
}

func TestDigestDispatcherWithAttachCSVStillSuppressesIneligibleContact(t *testing.T) {
	t.Parallel()
	ctx, harness, manager, identityID, delivery := prepareDigestDeliveryWithAttachment(t, "disabled", true)
	sender := &recordingDigestSender{}
	if err := newTestDigestDispatcher(t, harness, manager, sender).Dispatch(ctx, delivery); err != nil {
		t.Fatalf("Dispatch: %v", err)
	}
	if len(sender.messages) != 0 {
		t.Fatalf("inactive identity sent %d messages, want 0", len(sender.messages))
	}
	if got := digestRecipientState(ctx, t, harness, delivery.ReportDigestID, identityID.String()); got != "suppressed" {
		t.Fatalf("recipient state = %q, want suppressed", got)
	}
}

type attachmentTooLargeOnceSender struct {
	attempts []email.Message
}

func (sender *attachmentTooLargeOnceSender) Send(_ context.Context, message email.Message) (email.Receipt, error) {
	sender.attempts = append(sender.attempts, message)
	if len(message.CSVAttachments) > 0 {
		return email.Receipt{}, email.ErrAttachmentTooLarge
	}
	return email.Receipt{Queued: append([]string(nil), message.To...)}, nil
}

func prepareDigestDelivery(t *testing.T, identityState string, documents ...Document) (context.Context, *testdb.Harness, *brewcrypto.InstanceDEKManager, uuid.UUID, outbox.Delivery) {
	t.Helper()
	return prepareDigestDeliveryWithAttachment(t, identityState, false, documents...)
}

func prepareDigestDeliveryWithAttachment(t *testing.T, identityState string, attachCSV bool, documents ...Document) (context.Context, *testdb.Harness, *brewcrypto.InstanceDEKManager, uuid.UUID, outbox.Delivery) {
	t.Helper()
	ctx := context.Background()
	harness := startDigestSchema(t)
	var instanceID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID); err != nil {
		t.Fatalf("read instance identity: %v", err)
	}
	wrapping := bytes.Repeat([]byte{0x61}, sha256.Size)
	custody, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: wrapping})
	if err != nil {
		t.Fatalf("NewStaticKeyCustody: %v", err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instanceID, brewcrypto.NewEnvelopeStore(harness.ApplicationPool()), custody, cryptorand.Reader)
	if err != nil {
		t.Fatalf("NewInstanceDEKManager: %v", err)
	}
	if err := manager.Prepare(ctx); err != nil {
		t.Fatalf("prepare identity custody: %v", err)
	}
	creator, _, _ := seedScheduleAuthority(ctx, t, harness)
	identityID := uuid.New()
	sealed, err := manager.SealEmailIdentity(ctx, identityID.String(), []byte("digest-recipient@example.test"))
	if err != nil {
		t.Fatalf("seal recipient identity: %v", err)
	}
	recipientUser := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'operator',false FROM person`, recipientUser); err != nil {
		t.Fatalf("seed recipient user: %v", err)
	}
	seedOIDCContact(ctx, t, harness, recipientUser, identityID, identityState, sealed.Nonce, sealed.Ciphertext, sealed.Tag)
	scheduleID := uuid.New()
	due := time.Now().UTC().Add(-time.Minute)
	if len(documents) > 0 {
		due = documents[0].Window.End
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO report_schedules(id,created_by_user_id,cadence_seconds,window_seconds,next_due_at,created_at,updated_at,attach_csv) VALUES($1,$2,1,1,$3,$3,$3,$4)`, scheduleID, creator, due, attachCSV); err != nil {
		t.Fatalf("seed digest schedule: %v", err)
	}
	if len(documents) == 0 {
		documents = []Document{{Type: CompliancePosture, Window: Window{Start: due.Add(-time.Hour), End: due}, GeneratedAt: due, Rows: []Row{{"kind": "summary"}}}}
	}
	intent := DigestIntent{ScheduleID: scheduleID.String(), DueAt: due, Documents: documents, RecipientEmailIdentityIDs: []string{identityID.String()}}
	if err := storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error { return NewPostgreSQLDigestOutboxWriter().EnqueueReportDigest(ctx, tx, intent) }); err != nil {
		t.Fatalf("persist digest: %v", err)
	}
	var digestID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT id::text FROM report_digests WHERE schedule_id=$1`, scheduleID).Scan(&digestID); err != nil {
		t.Fatalf("read digest: %v", err)
	}
	return ctx, harness, manager, identityID, outbox.Delivery{ID: uuid.NewString(), Topic: outbox.TopicReportDigestReady, ReportDigestID: digestID}
}

func newTestDigestDispatcher(t *testing.T, harness *testdb.Harness, manager *brewcrypto.InstanceDEKManager, sender email.Sender) *DigestDispatcher {
	t.Helper()
	controller, err := quota.NewAccountController()
	if err != nil {
		t.Fatalf("NewAccountController: %v", err)
	}
	quotaKey := bytes.Repeat([]byte{0x52}, sha256.Size)
	dispatcher, err := NewDigestDispatcher(harness.ApplicationPool(), manager, sender, email.Address{Address: "reports@example.test", Name: "BrewMDM"}, "https://control.example.test", controller, quotaKey, obs.RecordReportDigestRecipient, true)
	if err != nil {
		t.Fatalf("NewDigestDispatcher: %v", err)
	}
	return dispatcher
}

func digestRecipientState(ctx context.Context, t *testing.T, harness *testdb.Harness, digestID, identityID string) string {
	t.Helper()
	var state string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state FROM report_digest_recipients WHERE report_digest_id=$1::uuid AND email_identity_id=$2::uuid`, digestID, identityID).Scan(&state); err != nil {
		t.Fatalf("read recipient state: %v", err)
	}
	return state
}

type recordingDigestSender struct {
	messages []email.Message
	err      error
	receipt  *email.Receipt
}

func (sender *recordingDigestSender) Send(_ context.Context, message email.Message) (email.Receipt, error) {
	sender.messages = append(sender.messages, message)
	if sender.err != nil {
		return email.Receipt{}, sender.err
	}
	if sender.receipt != nil {
		return *sender.receipt, nil
	}
	return email.Receipt{Queued: append([]string(nil), message.To...)}, nil
}

func TestQueuedDigestRequiresCSVAtEnqueueAndDelivery(t *testing.T) {
	for _, tc := range []struct {
		name    string
		enabled bool
	}{
		{"enable after enqueue", false},
		{"disable after enqueue", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, harness, manager, _, delivery := prepareDigestDeliveryWithAttachment(t, "verified", tc.enabled)
			if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE report_schedules SET attach_csv=$2 WHERE id=(SELECT schedule_id FROM report_digests WHERE id=$1)`, delivery.ReportDigestID, !tc.enabled); err != nil {
				t.Fatal(err)
			}
			sender := &recordingDigestSender{}
			if err := newTestDigestDispatcher(t, harness, manager, sender).Dispatch(ctx, delivery); err != nil {
				t.Fatal(err)
			}
			if len(sender.messages) != 1 {
				t.Fatalf("sent %d messages, want one", len(sender.messages))
			}
			if len(sender.messages[0].CSVAttachments) != 0 {
				t.Fatal("queued summary gained a CSV attachment after a schedule edit")
			}
		})
	}
}

type acceptedDigestSender struct {
	cancel context.CancelFunc
	calls  int
}

func (s *acceptedDigestSender) Send(_ context.Context, message email.Message) (email.Receipt, error) {
	s.calls++
	s.cancel()
	return email.Receipt{Queued: message.To}, nil
}

func TestDigestRecordsAcceptedRecipientWhenSendContextEnds(t *testing.T) {
	t.Parallel()
	ctx, h, manager, identity, d := prepareDigestDelivery(t, "verified")
	sendCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	sender := &acceptedDigestSender{cancel: cancel}
	dispatcher := newTestDigestDispatcher(t, h, manager, sender)
	// The next recipient claim can fail on cancellation. The accepted
	// recipient must have its terminal outcome before the lease is replayed.
	if err := dispatcher.Dispatch(sendCtx, d); err != nil && !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	if state := digestRecipientState(ctx, t, h, d.ReportDigestID, identity.String()); state != recipientSent {
		t.Fatalf("accepted recipient state=%s, want sent", state)
	}
	if err := dispatcher.Dispatch(ctx, d); err != nil || sender.calls != 1 {
		t.Fatalf("replay calls=%d: %v", sender.calls, err)
	}
}
