package deviceread

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// EnrolmentRebindRefusal is retained audit evidence, not a new hold. SubjectID
// names the actual audit subject; EnrolmentID is null until TokenUpdate creates
// a real device enrolment. ChannelHold is current, not the state at refusal.
type EnrolmentRebindRefusal struct {
	SubjectKind   string                `json:"subjectKind"`
	SubjectID     string                `json:"subjectId"`
	EnrolmentID   *string               `json:"enrolmentId"`
	Reason        string                `json:"reason"`
	LastRefusedAt time.Time             `json:"lastRefusedAt"`
	ChannelHold   *EnrolmentChannelHold `json:"channelHold"`
}
type EnrolmentRebindRefusalPage struct {
	Refusals   []EnrolmentRebindRefusal `json:"refusals"`
	NextCursor *string                  `json:"nextCursor"`
}

// ValidRebindRefusalCursor accepts only the opaque SHA-256 channel scan cursor,
// never a channel identifier or an enrolment UUID.
func ValidRebindRefusalCursor(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size && hex.EncodeToString(decoded) == value
}

// RebindRefusals scans at most pageItems channels per snapshot, including
// correlated devices. A scan page may contain no refusals and still have a
// continuation. Paging channels permits the existing name-based audit subjects
// to be joined in Go without an unbounded reverse-UUID scan, a new persisted
// mapping, a database extension or disclosing internal channel names.
func (service *Service) RebindRefusals(ctx context.Context, session auth.Session, cursor string, limits adminapi.Limits) (EnrolmentRebindRefusalPage, error) {
	page := EnrolmentRebindRefusalPage{Refusals: []EnrolmentRebindRefusal{}}
	if limits.PageItems == 0 || limits.PageItems >= math.MaxInt32 || limits.ResponseBytes == 0 || cursor != "" && (!ValidRebindRefusalCursor(cursor) || uint64(len(cursor)) > limits.CursorUTF8Bytes) {
		return page, ErrInvalidInput
	}
	err := service.withFleetRead(ctx, session, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT device_channel_id, encode(sha256(convert_to(device_channel_id,'UTF8')),'hex') AS scan_cursor
   FROM mdm_devices WHERE encode(sha256(convert_to(device_channel_id,'UTF8')),'hex') > $1
   ORDER BY scan_cursor LIMIT $2`, cursor, limits.PageItems+1)
		if err != nil {
			return ErrUnavailable
		}
		type channelRow struct{ channel, cursor string }
		channels := []channelRow{}
		for rows.Next() {
			var row channelRow
			if err := rows.Scan(&row.channel, &row.cursor); err != nil {
				rows.Close()
				return ErrUnavailable
			}
			channels = append(channels, row)
		}
		rows.Close()
		if rows.Err() != nil {
			return ErrUnavailable
		}
		if uint64(len(channels)) > limits.PageItems {
			channels = channels[:limits.PageItems]
			last := channels[len(channels)-1].cursor
			page.NextCursor = &last
		}
		// Resolve both kinds of subject in one pass over the audit events.
		names := make([]string, len(channels))
		subjects := make([]uuid.UUID, len(channels))
		for i, c := range channels {
			names[i] = c.channel
			subjects[i] = uuid.NewSHA1(uuid.NameSpaceURL, []byte("brewmdm:mdm-device:"+c.channel))
		}
		rows, err = tx.Query(ctx, `WITH channels AS (
 SELECT p.channel,p.subject,e.id AS enrolment,
   EXISTS (SELECT 1 FROM mdm_retirement_enrolments r WHERE r.enrolment_id=e.id AND NOT EXISTS
     (SELECT 1 FROM mdm_device_channel_reinstatements i WHERE i.retirement_id=r.retirement_id)) AS retired
 FROM unnest($1::text[],$2::uuid[]) AS p(channel,subject)
 LEFT JOIN mdm_enrolments e ON e.device_channel_id=p.channel AND e.user_channel_id IS NULL
), subjects AS (
 SELECT channel,enrolment,retired,subject,'device-channel' AS kind FROM channels
 UNION ALL
 SELECT channel,enrolment,retired,enrolment,'enrolment' FROM channels WHERE enrolment IS NOT NULL
)
SELECT DISTINCT ON (s.channel) s.channel,s.enrolment::text,s.retired,a.subject_id::text,s.kind,a.occurred_at
 FROM subjects s JOIN audit_events a ON a.subject_id=s.subject AND a.data->>'subjectKind'=s.kind
 WHERE a.event_type=$3 AND a.data->>'reason'=$4
 ORDER BY s.channel,a.occurred_at DESC,a.id DESC`, names, subjects, string(audit.MDMEnrolmentRebindRefused), audit.MDMRebindRefusedReason)
		if err != nil {
			return ErrUnavailable
		}
		type latest struct {
			refusal EnrolmentRebindRefusal
			retired bool
		}
		matches := make(map[string]latest)
		for rows.Next() {
			var name string
			var m latest
			if err := rows.Scan(&name, &m.refusal.EnrolmentID, &m.retired, &m.refusal.SubjectID, &m.refusal.SubjectKind, &m.refusal.LastRefusedAt); err != nil {
				rows.Close()
				return ErrUnavailable
			}
			matches[name] = m
		}
		if rows.Err() != nil {
			return ErrUnavailable
		}
		// Keep the scan cursor of each emitted row for adaptive response cutting.
		emittedCursors := []string{}
		for _, channel := range channels {
			match, ok := matches[channel.channel]
			if !ok {
				continue
			}
			refusal := match.refusal
			refusal.Reason = audit.MDMRebindRefusedReason
			refusal.LastRefusedAt = refusal.LastRefusedAt.UTC()
			if !match.retired {
				hold, err := mdm.ReadDeviceChannelHold(ctx, tx, channel.channel)
				if err != nil {
					return ErrUnavailable
				}
				refusal.ChannelHold = &EnrolmentChannelHold{State: ChannelHoldOpen}
				if hold.Held {
					refusal.ChannelHold.State = ChannelHoldHeld
					if hold.Until != nil {
						refusal.ChannelHold.State = ChannelHoldAwaitingTokenUpdate
						refusal.ChannelHold.HeldUntil = hold.Until
					}
				}
			}
			page.Refusals = append(page.Refusals, refusal)
			emittedCursors = append(emittedCursors, channel.cursor)
		}
		for {
			body, err := json.Marshal(page)
			if err != nil {
				return ErrUnavailable
			}
			if uint64(len(body)) <= limits.ResponseBytes {
				return nil
			}
			if len(page.Refusals) <= 1 {
				return ErrUnavailable
			}
			page.Refusals = page.Refusals[:len(page.Refusals)-1]
			last := emittedCursors[len(page.Refusals)-1]
			page.NextCursor = &last
		}
	})
	return page, err
}
