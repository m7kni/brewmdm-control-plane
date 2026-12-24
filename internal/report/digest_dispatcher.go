package report

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	emaillimits "github.com/m7kni/brewmdm-protocol/go/email"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/email"
	"github.com/m7kni/brewmdm-control-plane/internal/email/emailtmpl"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
	"github.com/m7kni/brewmdm-control-plane/internal/quota"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// DigestDispatcher implements the report branch of the existing outbox
// dispatcher. Composition must route only report.digest-ready deliveries here.
type DigestDispatcher struct {
	database     storepkg.Acquirer
	identities   *brewcrypto.InstanceDEKManager
	sender       email.Sender
	from         email.Address
	publicOrigin string
	quota        interface {
		AdmitEmailSend(context.Context, pgx.Tx, []byte) error
	}
	quotaKey []byte
	observe  RecipientObserver
	enabled  bool
	contact  func(context.Context) emailtmpl.Contact
}

// WithContact shows the support contact source answers on each message, read
// when it is sent. Without one a message shows none.
func (dispatcher *DigestDispatcher) WithContact(source func(context.Context) emailtmpl.Contact) *DigestDispatcher {
	dispatcher.contact = source
	return dispatcher
}

// RecipientObserver is told the final outcome of each digest recipient, never
// which recipient it was. The composition owns where it is recorded.
type RecipientObserver func(ctx context.Context, outcome string)

// The closed final outcomes of a digest recipient.
const (
	recipientSent       = "sent"
	recipientFailed     = "failed"
	recipientSuppressed = "suppressed"
)

func NewDigestDispatcher(database storepkg.Acquirer, identities *brewcrypto.InstanceDEKManager, sender email.Sender, from email.Address, publicOrigin string, accountQuota *quota.AccountController, quotaKey []byte, observe RecipientObserver, enabled bool) (*DigestDispatcher, error) {
	if database == nil || identities == nil || sender == nil || accountQuota == nil || len(quotaKey) == 0 || observe == nil {
		return nil, ErrUnavailable
	}
	if !enabled {
		return &DigestDispatcher{database: database, identities: identities, sender: sender, quota: accountQuota, quotaKey: append([]byte(nil), quotaKey...), observe: observe}, nil
	}
	if _, err := email.CanonicalRecipient(from.Address); err != nil || !validDigestOrigin(publicOrigin) {
		return nil, ErrUnavailable
	}
	return &DigestDispatcher{database: database, identities: identities, sender: sender, from: from, publicOrigin: publicOrigin, quota: accountQuota, quotaKey: append([]byte(nil), quotaKey...), observe: observe, enabled: true}, nil
}

func (dispatcher *DigestDispatcher) Dispatch(ctx context.Context, delivery outbox.Delivery) error {
	if dispatcher == nil || !dispatcher.enabled || dispatcher.database == nil || dispatcher.identities == nil || dispatcher.sender == nil || delivery.Topic != outbox.TopicReportDigestReady || !canonicalRecordID(delivery.ReportDigestID) {
		return ErrUnavailable
	}
	storedDocuments, attachCSV, err := dispatcher.digestPayload(ctx, delivery.ReportDigestID)
	if err != nil {
		return ErrUnavailable
	}
	parsedDocuments, err := parseDigestDocuments(storedDocuments)
	if err != nil {
		return ErrUnavailable
	}
	headlines := formatDigestHeadlines(parsedDocuments)
	var attachments []email.CSVAttachment
	if attachCSV && slices.ContainsFunc(parsedDocuments, func(doc *digestDocument) bool { return doc.RowsOmitted }) {
		headlines += "\n\n" + digestAttachmentOmittedNotice
	} else if attachCSV {
		attachments, err = digestCSVAttachments(parsedDocuments)
		if err != nil {
			return ErrUnavailable
		}
	}
	for {
		identityID, suppressed, err := dispatcher.claimRecipient(ctx, delivery.ReportDigestID)
		if err != nil {
			return ErrUnavailable
		}
		if suppressed {
			dispatcher.observe(ctx, recipientSuppressed)
			continue // a retired or ineligible contact is never sent
		}
		if identityID == "" {
			// SKIP LOCKED can miss a queued recipient whose claim later
			// rolls back. Keep the digest pending until every row is terminal.
			pending, err := dispatcher.hasPendingRecipient(ctx, delivery.ReportDigestID)
			if err != nil || pending {
				return ErrUnavailable
			}
			return nil
		}
		address, err := dispatcher.openRecipient(ctx, delivery.ReportDigestID, identityID)
		if errors.Is(err, errIneligibleContact) {
			dispatcher.suppressRecipient(ctx, delivery.ReportDigestID, identityID)
			continue
		}
		if err != nil {
			dispatcher.failRecipient(ctx, delivery.ReportDigestID, identityID)
			continue
		}
		digest, err := email.RecipientQuotaDigest(dispatcher.quotaKey, string(address))
		if err != nil {
			clearDigestBytes(address)
			dispatcher.failRecipient(ctx, delivery.ReportDigestID, identityID)
			continue
		}
		quotaErr := storepkg.WithTx(ctx, dispatcher.database, pgx.TxOptions{}, func(tx pgx.Tx) error { return dispatcher.quota.AdmitEmailSend(ctx, tx, digest) })
		clearDigestBytes(digest)
		if quotaErr != nil {
			clearDigestBytes(address)
			dispatcher.failRecipient(ctx, delivery.ReportDigestID, identityID)
			continue
		}
		var contact emailtmpl.Contact
		if dispatcher.contact != nil {
			contact = dispatcher.contact(ctx)
		}
		recipientAddress := string(address)
		clearDigestBytes(address)
		message, err := digestMessageWithAttachments(dispatcher.from, dispatcher.publicOrigin, recipientAddress, headlines, delivery.ReportDigestID, contact, attachments)
		if err != nil {
			dispatcher.failRecipient(ctx, delivery.ReportDigestID, identityID)
			continue
		}
		if len(attachments) > 0 && !digestAttachmentsFit(message.Text, message.HTML, attachments) {
			message, err = digestMessageWithAttachments(dispatcher.from, dispatcher.publicOrigin, recipientAddress, headlines+"\n\n"+digestAttachmentOmittedNotice, delivery.ReportDigestID, contact, nil)
			if err != nil {
				dispatcher.failRecipient(ctx, delivery.ReportDigestID, identityID)
				continue
			}
		}
		// Contact and user state are checked again at the moment of sending.
		if eligible, eligibleErr := dispatcher.contactEligible(ctx, identityID); eligibleErr != nil || !eligible {
			if eligibleErr == nil {
				dispatcher.suppressRecipient(ctx, delivery.ReportDigestID, identityID)
			} else {
				dispatcher.failRecipient(ctx, delivery.ReportDigestID, identityID)
			}
			continue
		}
		receipt, err := dispatcher.sender.Send(ctx, message)
		if errors.Is(err, email.ErrAttachmentTooLarge) && len(message.CSVAttachments) > 0 {
			// ErrAttachmentTooLarge is returned only before a transport attempt.
			// Fall back to a separately rendered notice without files.
			var fallbackErr error
			message, fallbackErr = digestMessageWithAttachments(dispatcher.from, dispatcher.publicOrigin, recipientAddress, headlines+"\n\n"+digestAttachmentOmittedNotice, delivery.ReportDigestID, contact, nil)
			if fallbackErr != nil {
				dispatcher.failRecipient(ctx, delivery.ReportDigestID, identityID)
				continue
			}
			receipt, err = dispatcher.sender.Send(ctx, message)
		}
		if err != nil || !acceptedDigestReceipt(receipt, message.To[0]) {
			// Provider failure is ambiguous. Preserve the leased state so any
			// outbox replay cannot send a duplicate message.
			return ErrUnavailable
		}
		// Acceptance is final even if the worker stops. Only the receipt
		// may outlive the request, never a send or the next claim.
		stampCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		err = dispatcher.setRecipientState(stampCtx, delivery.ReportDigestID, identityID, recipientSent)
		cancel()
		if err != nil {
			return ErrUnavailable
		}
	}
}

func (dispatcher *DigestDispatcher) hasPendingRecipient(ctx context.Context, digestID string) (bool, error) {
	var pending bool
	err := storepkg.WithTx(ctx, dispatcher.database, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM report_digest_recipients WHERE report_digest_id=$1::uuid AND state IN ('queued','leased'))`, digestID).Scan(&pending)
	})
	return pending, err
}

func (dispatcher *DigestDispatcher) digestPayload(ctx context.Context, digestID string) (string, bool, error) {
	var documents string
	var attachCSV bool
	err := storepkg.WithTx(ctx, dispatcher.database, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		// An edit can still turn attachments off. Never add one to a queued
		// summary or a legacy digest with no recorded choice.
		return tx.QueryRow(ctx, `SELECT d.documents::text,
       s.attach_csv AND COALESCE(d.documents #> '{0,attachCsv}' = 'true'::jsonb, false)
FROM report_digests d JOIN report_schedules s ON s.id = d.schedule_id
WHERE d.id=$1::uuid`, digestID).Scan(&documents, &attachCSV)
	})
	if err != nil || documents == "" {
		return "", false, ErrUnavailable
	}
	return documents, attachCSV, nil
}

var errIneligibleContact = errors.New("report contact is not eligible for delivery")

// claimRecipient leases the next queued recipient, or suppresses it in the
// same statement when its contact is retired, or its user is disabled or no
// longer holds a console role. Suppression is terminal.
func (dispatcher *DigestDispatcher) claimRecipient(ctx context.Context, digestID string) (string, bool, error) {
	var identityID, state string
	err := storepkg.WithTx(ctx, dispatcher.database, pgx.TxOptions{}, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `WITH candidate AS (
 SELECT email_identity_id, `+eligibleContactSQL("report_digest_recipients.email_identity_id")+` AS eligible
 FROM report_digest_recipients WHERE report_digest_id=$1::uuid AND state='queued'
 ORDER BY email_identity_id FOR UPDATE SKIP LOCKED LIMIT 1
) UPDATE report_digest_recipients recipient SET
 state=CASE WHEN candidate.eligible THEN 'leased' ELSE 'suppressed' END,
 attempt_count=CASE WHEN candidate.eligible THEN 1 ELSE 0 END,
 last_attempt_at=CASE WHEN candidate.eligible THEN clock_timestamp() END,
 suppressed_at=CASE WHEN candidate.eligible THEN NULL ELSE clock_timestamp() END
FROM candidate WHERE recipient.report_digest_id=$1::uuid AND recipient.email_identity_id=candidate.email_identity_id
RETURNING recipient.email_identity_id::text, recipient.state`, digestID).Scan(&identityID, &state)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return identityID, state == "suppressed", err
}

func (dispatcher *DigestDispatcher) contactEligible(ctx context.Context, identityID string) (bool, error) {
	var eligible bool
	err := storepkg.WithTx(ctx, dispatcher.database, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT `+eligibleContactSQL("$1::uuid"), identityID).Scan(&eligible)
	})
	return eligible, err
}

func (dispatcher *DigestDispatcher) suppressRecipient(ctx context.Context, digestID, identityID string) {
	var suppressed int64
	err := storepkg.WithTx(ctx, dispatcher.database, pgx.TxOptions{}, func(tx pgx.Tx) error {
		result, err := tx.Exec(ctx, `UPDATE report_digest_recipients SET state='suppressed', suppressed_at=clock_timestamp() WHERE report_digest_id=$1::uuid AND email_identity_id=$2::uuid AND state='leased'`, digestID, identityID)
		suppressed = result.RowsAffected()
		return err
	})
	if err == nil && suppressed == 1 {
		dispatcher.observe(ctx, recipientSuppressed)
	}
}

func (dispatcher *DigestDispatcher) openRecipient(ctx context.Context, digestID, identityID string) ([]byte, error) {
	var nonce, ciphertext, tag []byte
	var eligible bool
	err := storepkg.WithTx(ctx, dispatcher.database, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT identity.nonce, identity.ciphertext, identity.tag, `+eligibleContactSQL("identity.id")+`
FROM report_digest_recipients recipient JOIN user_email_identities identity ON identity.id=recipient.email_identity_id
WHERE recipient.report_digest_id=$1::uuid AND recipient.email_identity_id=$2::uuid AND recipient.state='leased'`, digestID, identityID).Scan(&nonce, &ciphertext, &tag, &eligible)
	})
	if err != nil {
		return nil, err
	}
	if !eligible {
		return nil, errIneligibleContact
	}
	defer clearDigestBytes(nonce)
	defer clearDigestBytes(ciphertext)
	defer clearDigestBytes(tag)
	plain, err := dispatcher.identities.OpenEmailIdentity(ctx, identityID, brewcrypto.SealedEmailIdentity{Nonce: nonce, Ciphertext: ciphertext, Tag: tag})
	if err != nil {
		return nil, err
	}
	canonical, err := email.CanonicalRecipient(string(plain))
	clearDigestBytes(plain)
	if err != nil {
		return nil, err
	}
	return []byte(canonical), nil
}

func (dispatcher *DigestDispatcher) failRecipient(ctx context.Context, digestID, identityID string) {
	_ = dispatcher.setRecipientState(ctx, digestID, identityID, recipientFailed)
}
func (dispatcher *DigestDispatcher) setRecipientState(ctx context.Context, digestID, identityID, state string) error {
	column := "sent_at"
	if state == recipientFailed {
		column = "failed_at"
	}
	err := storepkg.WithTx(ctx, dispatcher.database, pgx.TxOptions{}, func(tx pgx.Tx) error {
		result, err := tx.Exec(ctx, `UPDATE report_digest_recipients SET state=$3, `+column+`=clock_timestamp() WHERE report_digest_id=$1::uuid AND email_identity_id=$2::uuid AND state='leased' AND attempt_count=1`, digestID, identityID, state)
		if err != nil || result.RowsAffected() != 1 {
			return ErrUnavailable
		}
		return nil
	})
	if err == nil {
		dispatcher.observe(ctx, state)
	}
	return err
}

const digestAttachmentOmittedNotice = "CSV files were not attached because they exceed the email size limit. Open reports to export the full CSV."

func digestCSVAttachments(documents []*digestDocument) ([]email.CSVAttachment, error) {
	attachments := make([]email.CSVAttachment, 0, len(documents))
	for _, doc := range documents {
		if !Known(doc.Type) || doc.Window.Start.IsZero() || doc.Window.End.IsZero() {
			return nil, ErrUnavailable
		}
		raw, err := documentCSV(Document{
			Type:         doc.Type,
			Window:       doc.Window,
			GeneratedAt:  doc.GeneratedAt,
			Availability: doc.Availability,
			Rows:         doc.Rows,
		})
		if err != nil || len(raw) == 0 {
			return nil, ErrUnavailable
		}
		filename := fmt.Sprintf("%s-%s-to-%s.csv",
			doc.Type,
			doc.Window.Start.UTC().Format("2006-01-02"),
			doc.Window.End.UTC().Format("2006-01-02"),
		)
		attachments = append(attachments, email.CSVAttachment{
			Filename: filename,
			Content:  raw,
		})
	}
	return attachments, nil
}

func digestAttachmentsFit(text, html string, attachments []email.CSVAttachment) bool {
	if len(attachments) == 0 {
		return true
	}
	remaining := emaillimits.EmailV1SmtpMaximumMessageBytes
	for _, body := range []string{text, html} {
		if uint64(len(body)) > remaining {
			return false
		}
		remaining -= uint64(len(body))
	}
	for _, file := range attachments {
		if len(file.Content) == 0 {
			return false
		}
		for _, size := range []uint64{uint64(len(file.Filename)), 4 * ((uint64(len(file.Content)) + 2) / 3)} {
			if size > remaining {
				return false
			}
			remaining -= size
		}
	}
	return true
}

func digestMessage(from email.Address, publicOrigin, recipient, headlines, correlation string, contact emailtmpl.Contact) (email.Message, error) {
	return digestMessageWithAttachments(from, publicOrigin, recipient, headlines, correlation, contact, nil)
}

func digestMessageWithAttachments(from email.Address, publicOrigin, recipient, headlines, correlation string, contact emailtmpl.Contact, attachments []email.CSVAttachment) (email.Message, error) {
	data := emailtmpl.ScheduledReportData{
		Common: emailtmpl.Common{
			Preheader:    "Your scheduled BrewMDM report digest is ready.",
			Eyebrow:      "Scheduled report",
			Title:        "Scheduled report ready",
			PublicOrigin: publicOrigin,
			Contact:      contact,
		},
		Documents:  headlines,
		Link:       publicOrigin + "/reports",
		LinkLabel:  "Open reports",
		SafetyNote: "This digest only reports existing control-plane data; it did not change policy or endpoint state. If you did not expect it, tell your administrator.",
	}
	htmlBody, textBody, err := emailtmpl.Render("scheduled-report", data)
	if err != nil {
		return email.Message{}, ErrUnavailable
	}
	return email.Message{
		To: []string{recipient}, From: from, Subject: "BrewMDM reports: Scheduled report ready", Text: textBody,
		HTML:           htmlBody,
		Headers:        map[string]string{"X-BrewMDM-Correlation": correlation},
		CSVAttachments: attachments,
	}, nil
}

func validDigestOrigin(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil && parsed.Path == "" && parsed.RawQuery == "" && parsed.Fragment == "" && strings.TrimSpace(value) == value
}
func acceptedDigestReceipt(receipt email.Receipt, recipient string) bool {
	for _, value := range receipt.PermanentBounces {
		if value == recipient {
			return false
		}
	}
	for _, value := range receipt.Delivered {
		if value == recipient {
			return true
		}
	}
	for _, value := range receipt.Queued {
		if value == recipient {
			return true
		}
	}
	return false
}
func canonicalRecordID(value string) bool {
	return canonicalid.Valid(value)
}
func clearDigestBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

var _ outbox.Dispatcher = (*DigestDispatcher)(nil)
