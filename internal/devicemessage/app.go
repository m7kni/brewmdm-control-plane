package devicemessage

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// appRecipientSQL holds for an enrolment (e, device d) whose management app has
// signed in since it last authenticated, so that a notice can reach it.
const appRecipientSQL = `e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.enrolment_type IN ('device','user-enrollment-device') AND d.platform='ios'
 AND EXISTS (SELECT 1 FROM mdm_app_sessions s WHERE s.enrolment_id=e.id AND s.authentication_generation=d.authentication_generation)`

// AppNotice is one message as the management app on an iPhone or iPad reads it.
type AppNotice struct {
	ID           string     `json:"id"`
	Title        string     `json:"title"`
	Body         string     `json:"body"`
	DeadlineText *string    `json:"deadlineText,omitempty"`
	SentAt       time.Time  `json:"sentAt"`
	ExpiresAt    *time.Time `json:"expiresAt,omitempty"`
	Read         bool       `json:"read"`
}

// ListAppNotices reads the newest messages sent to one enrolment since it last
// authenticated, leaving out expired and withdrawn ones, and records their
// delivery. A later owner of a re-enrolled device reads none of the earlier ones.
func ListAppNotices(ctx context.Context, tx pgx.Tx, enrolment, generation uuid.UUID, limit int) ([]AppNotice, error) {
	rows, err := tx.Query(ctx, `SELECT m.id,m.title,m.body,m.deadline_text,m.created_at,m.expires_at,r.read_at IS NOT NULL
 FROM mdm_app_notice_recipients r JOIN device_messages m ON m.id=r.message_id
 WHERE r.enrolment_id=$1 AND r.authentication_generation=$2 AND m.withdrawn_at IS NULL AND m.expires_at>clock_timestamp()
 ORDER BY m.created_at DESC,m.id DESC LIMIT $3`, enrolment, generation, limit)
	if err != nil {
		return nil, err
	}
	ids := []uuid.UUID{}
	notices, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (AppNotice, error) {
		var notice AppNotice
		var id uuid.UUID
		var expires time.Time
		if err := row.Scan(&id, &notice.Title, &notice.Body, &notice.DeadlineText, &notice.SentAt, &expires, &notice.Read); err != nil {
			return AppNotice{}, err
		}
		expires = expires.UTC()
		notice.ID, notice.SentAt, notice.ExpiresAt = id.String(), notice.SentAt.UTC(), &expires
		ids = append(ids, id)
		return notice, nil
	})
	if err != nil || len(ids) == 0 {
		return notices, err
	}
	_, err = tx.Exec(ctx, `UPDATE mdm_app_notice_recipients SET delivered_at=clock_timestamp()
 WHERE enrolment_id=$1 AND message_id=ANY($2::uuid[]) AND delivered_at IS NULL`, enrolment, ids)
	return notices, err
}

// ReadAppNotice records that the app's user read a message; the first time
// stands. It answers ErrNotFound alike for a message that was not sent to this
// enrolment, is no longer shown or does not exist.
func ReadAppNotice(ctx context.Context, tx pgx.Tx, enrolment, generation, message uuid.UUID) error {
	tag, err := tx.Exec(ctx, `UPDATE mdm_app_notice_recipients r
 SET read_at=COALESCE(r.read_at,clock_timestamp()),delivered_at=COALESCE(r.delivered_at,clock_timestamp())
 FROM device_messages m WHERE m.id=r.message_id AND r.message_id=$3 AND r.enrolment_id=$1 AND r.authentication_generation=$2
 AND m.withdrawn_at IS NULL AND m.expires_at>clock_timestamp()`, enrolment, generation, message)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrNotFound
	}
	return nil
}
