package report

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Headline schedules admit current verified or directory OIDC contacts. The
// account needs an active console role and an active OIDC identity and
// connection. A directory contact additionally requires the bound issuer and
// loses to conflicting strong address history. The same predicate gates the
// picker, schedule writes and readback, and every delivery check.
//
// Until a deployment applies OIDC startup trust, no directory contact is
// eligible and an active local address stays eligible. Applying startup trust
// is one way. A retained retired connection keeps its digest, so
// replacing a namespace never revives a local address.
func eligibleContactSQL(idExpression string) string {
	return `(EXISTS (SELECT 1 FROM user_email_identities local_contact
 WHERE local_contact.id = ` + idExpression + ` AND local_contact.source = 'local' AND local_contact.state = 'active'
 AND NOT EXISTS (SELECT 1 FROM oidc_connections bound WHERE bound.trust_digest IS NOT NULL))
 OR EXISTS (SELECT 1 FROM user_email_identities oidc_contact
 JOIN users account ON account.id = oidc_contact.user_id
 JOIN oidc_identities provider ON provider.id = oidc_contact.oidc_identity_id AND provider.user_id = oidc_contact.user_id
 JOIN oidc_connections connection ON connection.id = provider.connection_id
 WHERE oidc_contact.id = ` + idExpression + `
 AND account.state = 'active' AND account.removed_at IS NULL
 AND EXISTS (SELECT FROM access_assignments a WHERE a.user_id = account.id)
 AND provider.state = 'active' AND connection.state = 'active'
 AND ((oidc_contact.source = 'oidc' AND oidc_contact.state = 'verified')
   OR (oidc_contact.source = 'oidc_directory' AND oidc_contact.state = 'directory'
       AND connection.trust_digest IS NOT NULL AND connection.issuer = provider.issuer
       AND NOT EXISTS (SELECT 1 FROM user_email_identities strong
           WHERE strong.blind_index_version = oidc_contact.blind_index_version
             AND strong.blind_index = oidc_contact.blind_index
             AND strong.source IN ('local', 'oidc')
             AND (strong.user_id <> oidc_contact.user_id OR strong.state <> 'disabled'))))))`
}

const (
	// DeliveryAvailable and DeliveryUnavailable are the closed per-recipient
	// delivery states of a schedule's read model.
	DeliveryAvailable   = "available"
	DeliveryUnavailable = "unavailable"
)

type recipientQuerier interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

// scheduleRecipientDelivery reports, for each recipient of a schedule,
// whether its contact can still receive a digest. A retired or ineligible
// contact is "unavailable": the report operator selects a replacement
// explicitly, and nothing substitutes one.
func scheduleRecipientDelivery(ctx context.Context, querier recipientQuerier, scheduleID string) (map[string]string, error) {
	rows, err := querier.Query(ctx, `SELECT recipient.email_identity_id::text, `+eligibleContactSQL("recipient.email_identity_id")+`
FROM report_schedule_recipients recipient WHERE recipient.schedule_id = $1::uuid`, scheduleID)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id string
		var eligible bool
		if err := rows.Scan(&id, &eligible); err != nil {
			return nil, ErrUnavailable
		}
		out[id] = DeliveryUnavailable
		if eligible {
			out[id] = DeliveryAvailable
		}
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return out, nil
}

// scheduleLastDigest counts the recipients of the schedule's latest digest by
// outcome, or returns nil before the first one. A queued or leased recipient is
// pending.
func scheduleLastDigest(ctx context.Context, querier interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, scheduleID string) (*ScheduleDigest, error) {
	var digest ScheduleDigest
	err := querier.QueryRow(ctx, `SELECT digest.due_at,
 count(*) FILTER (WHERE recipient.state = 'sent'),
 count(*) FILTER (WHERE recipient.state = 'failed'),
 count(*) FILTER (WHERE recipient.state = 'suppressed'),
 count(*) FILTER (WHERE recipient.state IN ('queued', 'leased'))
FROM report_digests digest LEFT JOIN report_digest_recipients recipient ON recipient.report_digest_id = digest.id
WHERE digest.id = (SELECT latest.id FROM report_digests latest WHERE latest.schedule_id = $1::uuid ORDER BY latest.due_at DESC LIMIT 1)
GROUP BY digest.id`, scheduleID).Scan(&digest.DueAt, &digest.Sent, &digest.Failed, &digest.Suppressed, &digest.Pending)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	digest.DueAt = digest.DueAt.UTC()
	return &digest, nil
}

// ContactOpener opens a sealed contact address under its record ID.
type ContactOpener interface {
	OpenEmailIdentity(ctx context.Context, recordID string, sealed brewcrypto.SealedEmailIdentity) ([]byte, error)
}

// SelectableRecipient is one choice in the recipient picker. Label is the
// masked address; the full address is never returned.
type SelectableRecipient struct {
	EmailIdentityID string `json:"emailIdentityId"`
	Label           string `json:"label"`
}

// RecipientList is one page of the picker read model. NextCursor continues it.
type RecipientList struct {
	Items      []SelectableRecipient `json:"items"`
	NextCursor *string               `json:"nextCursor"`
}

// recipientPlace is the contact a page of the directory ended at.
type recipientPlace struct {
	CreatedAt string `json:"createdAt"`
	ID        string `json:"id"`
}

func (place recipientPlace) cursor() (string, error) {
	raw, err := json.Marshal(place)
	if err != nil {
		return "", ErrUnavailable
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// parseRecipientCursor accepts only a cursor in the exact form cursor writes.
func parseRecipientCursor(value string) (time.Time, uuid.UUID, error) {
	limits, err := adminapi.LimitsV1()
	if err != nil {
		return time.Time{}, uuid.Nil, ErrUnavailable
	}
	var place recipientPlace
	raw, decodeErr := base64.RawURLEncoding.DecodeString(value)
	if uint64(len(value)) > limits.CursorUTF8Bytes || decodeErr != nil || json.Unmarshal(raw, &place) != nil {
		return time.Time{}, uuid.Nil, ErrInvalidInput
	}
	canonical, err := place.cursor()
	if err != nil {
		return time.Time{}, uuid.Nil, err
	}
	at, timeErr := time.Parse(time.RFC3339Nano, place.CreatedAt)
	id, idErr := canonicalid.Read(place.ID)
	if canonical != value || timeErr != nil || at.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano) != place.CreatedAt || idErr != nil {
		return time.Time{}, uuid.Nil, ErrInvalidInput
	}
	return at, id, nil
}

// RecipientDirectory lists the contacts a schedule may select, limit per page.
type RecipientDirectory struct {
	pool   *pgxpool.Pool
	opener ContactOpener
	limit  int
}

func NewRecipientDirectory(pool *pgxpool.Pool, opener ContactOpener, limit int) (*RecipientDirectory, error) {
	if pool == nil || opener == nil || limit < 1 {
		return nil, ErrInvalidInput
	}
	return &RecipientDirectory{pool: pool, opener: opener, limit: limit}, nil
}

// List returns one page of the contacts eligibleContactSQL admits, ordered by
// creation then ID. Both are fixed when a contact is recorded, so one retired or
// verified between two pages moves no other. cursor is empty, or the NextCursor
// of the page before: one that does not name a contact in its place is
// ErrInvalidInput. The contact it names need no longer be eligible. A page can
// hold fewer contacts than its bound, as one that cannot be read is left out.
func (directory *RecipientDirectory) List(ctx context.Context, cursor string) (RecipientList, error) {
	type sealedRow struct {
		id                     string
		createdAt              time.Time
		nonce, ciphertext, tag []byte
	}
	// Every contact is after this place: created_at is always finite.
	after, last := pgtype.Timestamptz{InfinityModifier: pgtype.NegativeInfinity, Valid: true}, uuid.Nil
	if cursor != "" {
		at, id, err := parseRecipientCursor(cursor)
		if err != nil {
			return RecipientList{}, err
		}
		after, last = pgtype.Timestamptz{Time: at, Valid: true}, id
	}
	var sealed []sealedRow
	err := storepkg.WithTx(ctx, directory.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if cursor != "" {
			var listed bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM user_email_identities WHERE id = $1 AND created_at = $2)`, last, after).Scan(&listed); err != nil {
				return ErrUnavailable
			}
			if !listed {
				return ErrInvalidInput
			}
		}
		rows, err := tx.Query(ctx, `SELECT contact.id::text, contact.created_at, contact.nonce, contact.ciphertext, contact.tag
FROM user_email_identities contact WHERE (contact.created_at, contact.id) > ($1, $2) AND `+eligibleContactSQL("contact.id")+`
ORDER BY contact.created_at, contact.id LIMIT $3`, after, last, directory.limit+1)
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		for rows.Next() {
			var row sealedRow
			if err := rows.Scan(&row.id, &row.createdAt, &row.nonce, &row.ciphertext, &row.tag); err != nil {
				return ErrUnavailable
			}
			sealed = append(sealed, row)
		}
		return rows.Err()
	})
	if errors.Is(err, ErrInvalidInput) {
		return RecipientList{}, ErrInvalidInput
	}
	if err != nil {
		return RecipientList{}, ErrUnavailable
	}
	list := RecipientList{Items: make([]SelectableRecipient, 0, len(sealed))}
	if len(sealed) > directory.limit {
		sealed = sealed[:directory.limit]
		end := sealed[directory.limit-1]
		next, err := recipientPlace{CreatedAt: end.createdAt.UTC().Format(time.RFC3339Nano), ID: end.id}.cursor()
		if err != nil {
			return RecipientList{}, err
		}
		list.NextCursor = &next
	}
	for _, row := range sealed {
		plain, err := directory.opener.OpenEmailIdentity(ctx, row.id, brewcrypto.SealedEmailIdentity{Nonce: row.nonce, Ciphertext: row.ciphertext, Tag: row.tag})
		if err != nil {
			continue // an unreadable contact is simply not selectable
		}
		label := MaskAddress(string(plain))
		clearDigestBytes(plain)
		if parsed, perr := canonicalid.Read(row.id); perr == nil && label != "" {
			list.Items = append(list.Items, SelectableRecipient{EmailIdentityID: parsed.String(), Label: label})
		}
	}
	return list, nil
}

// MaskAddress keeps the first character of the local part and the domain:
// "a***@example.test". It returns "" for anything that is not an address.
func MaskAddress(address string) string {
	at := strings.LastIndexByte(address, '@')
	if at < 1 || at == len(address)-1 {
		return ""
	}
	return address[:1] + "***" + address[at:]
}
