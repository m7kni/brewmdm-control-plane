package report

import (
	"context"
	"encoding/json"
	"errors"
	"sort"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
)

// PostgreSQLDigestOutboxWriter atomically persists one immutable digest and
// its sole shared-outbox intent. It deliberately has no network dependency.
type PostgreSQLDigestOutboxWriter struct{ outbox *outbox.PostgresStore }

func NewPostgreSQLDigestOutboxWriter() *PostgreSQLDigestOutboxWriter {
	return &PostgreSQLDigestOutboxWriter{outbox: outbox.NewPostgresStore()}
}

func (writer *PostgreSQLDigestOutboxWriter) EnqueueReportDigest(ctx context.Context, tx pgx.Tx, intent DigestIntent) error {
	if writer == nil || writer.outbox == nil || tx == nil || !validDigestIntent(intent) {
		return ErrInvalidInput
	}
	documents, err := json.Marshal(intent.Documents)
	if err != nil {
		return ErrInvalidInput
	}
	generatedAt := intent.Documents[0].GeneratedAt.UTC()
	for _, document := range intent.Documents[1:] {
		if !document.GeneratedAt.UTC().Equal(generatedAt) {
			return ErrInvalidInput
		}
	}
	recipients := append([]string(nil), intent.RecipientEmailIdentityIDs...)
	sort.Strings(recipients)
	var digestID string
	inserted := false
	// Only an explicit CSV opt-in adds delivery metadata to the first
	// document. Summary digests keep the original report JSON. Ignore
	// the opt-in when comparing the caller's documents on replay.
	err = tx.QueryRow(ctx, `
INSERT INTO report_digests (id, schedule_id, due_at, generated_at, documents, created_at)
SELECT $1::uuid, id, $3, $4,
       CASE WHEN attach_csv THEN jsonb_set($5::jsonb, '{0,attachCsv}', 'true'::jsonb) ELSE $5::jsonb END,
       clock_timestamp()
FROM report_schedules WHERE id=$2::uuid
ON CONFLICT (schedule_id, due_at) DO NOTHING
RETURNING id::text, true`, uuid.NewString(), intent.ScheduleID, intent.DueAt.UTC(), generatedAt, documents).Scan(&digestID, &inserted)
	if errors.Is(err, pgx.ErrNoRows) {
		err = tx.QueryRow(ctx, `SELECT id::text FROM report_digests
WHERE schedule_id=$1::uuid AND due_at=$2 AND generated_at=$3
  AND documents #- '{0,attachCsv}' = $4::jsonb`, intent.ScheduleID, intent.DueAt.UTC(), generatedAt, documents).Scan(&digestID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		}
	}
	if err != nil {
		return errors.Join(ErrUnavailable, err)
	}
	if !inserted {
		var storedRecipients []string
		if err := tx.QueryRow(ctx, `SELECT COALESCE(array_agg(email_identity_id::text ORDER BY email_identity_id), ARRAY[]::text[]) FROM report_digest_recipients WHERE report_digest_id=$1::uuid`, digestID).Scan(&storedRecipients); err != nil || !equalStrings(storedRecipients, recipients) {
			return ErrConflict
		}
	}
	for _, identityID := range recipients {
		if _, err := tx.Exec(ctx, `INSERT INTO report_digest_recipients (report_digest_id, email_identity_id)
VALUES ($1::uuid, $2::uuid) ON CONFLICT (report_digest_id, email_identity_id) DO NOTHING`, digestID, identityID); err != nil {
			return errors.Join(ErrUnavailable, err)
		}
	}
	var recorded bool
	err = tx.QueryRow(ctx, `INSERT INTO report_digest_outbox_receipts (report_digest_id, recorded_at)
VALUES ($1::uuid, clock_timestamp()) ON CONFLICT (report_digest_id) DO NOTHING RETURNING true`, digestID).Scan(&recorded)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return errors.Join(ErrUnavailable, err)
	}
	if !recorded {
		return nil
	}
	event, err := outbox.ReportDigestReady(digestID)
	if err != nil {
		return ErrUnavailable
	}
	if err := writer.outbox.Enqueue(ctx, tx, event); err != nil {
		return errors.Join(ErrUnavailable, err)
	}
	return nil
}

func equalStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func validDigestIntent(intent DigestIntent) bool {
	if !canonicalid.Valid(intent.ScheduleID) || intent.DueAt.IsZero() || len(intent.Documents) == 0 || len(intent.RecipientEmailIdentityIDs) == 0 {
		return false
	}
	seenDocuments := map[Type]bool{}
	for _, document := range intent.Documents {
		if seenDocuments[document.Type] || document.Type == "" || !document.Window.Start.Before(document.Window.End) || document.GeneratedAt.IsZero() {
			return false
		}
		seenDocuments[document.Type] = true
	}
	seenRecipients := map[string]bool{}
	for _, identityID := range intent.RecipientEmailIdentityIDs {
		if !canonicalid.Valid(identityID) || seenRecipients[identityID] {
			return false
		}
		seenRecipients[identityID] = true
	}
	return true
}

var _ DigestOutboxWriter = (*PostgreSQLDigestOutboxWriter)(nil)
