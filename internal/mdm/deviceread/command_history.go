package deviceread

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
)

// CommandHistoryPage contains retained MDM outcomes, never command bodies.
type CommandHistoryPage struct {
	Commands   []CommandHistoryItem `json:"commands"`
	NextCursor *string              `json:"nextCursor"`
}

// CommandHistoryItem is one server-queued command and its current state.
type CommandHistoryItem struct {
	CommandUUID string          `json:"commandUuid"`
	RequestType string          `json:"requestType"`
	QueuedAt    time.Time       `json:"queuedAt"`
	State       string          `json:"state"`
	Failure     *CommandFailure `json:"failure"`
}

// CommandFailure contains a safe explanation and the device's error domain and
// numeric code, if present. The code is text so JSON consumers preserve its
// full precision.
type CommandFailure struct {
	Domain *string `json:"domain"`
	Code   *string `json:"code"`
	Reason string  `json:"reason"`
}

const commandHistorySQL = `SELECT q.id, c.command_uuid, c.request_type, q.created_at,
 CASE
   WHEN q.closed_reason='requester-ended' THEN 'requester-ended'
   WHEN q.state='parked' AND q.park_reason='expired' THEN 'expired'
   WHEN q.state IN ('queued','in_flight') AND c.expires_at<=statement_timestamp() THEN 'expired'
   WHEN q.state='queued' AND r.status='NotNow' THEN 'deferred'
   WHEN q.state='in_flight' THEN 'sent'
   ELSE q.state
 END,
 CASE WHEN q.state='failed' THEN COALESCE(r.status,'') ELSE '' END,
 CASE WHEN q.state='failed' THEN r.raw_payload END
 FROM mdm_enrolment_queue q
 JOIN mdm_commands c ON c.id=q.command_id
 LEFT JOIN mdm_command_results r ON r.queue_id=q.id AND r.enrolment_id=q.enrolment_id AND r.command_id=q.command_id
 WHERE q.enrolment_id=$1 AND ($3='' OR c.command_uuid=$3)
 AND ($2::uuid IS NULL OR (q.created_at,q.queue_position) < (
   SELECT anchor.created_at,anchor.queue_position FROM mdm_enrolment_queue anchor WHERE anchor.enrolment_id=$1 AND anchor.id=$2
 ))
 ORDER BY q.created_at DESC, q.queue_position DESC LIMIT $4`

// CommandHistory reads only the requested device enrolment, reauthorising
// FleetRead in the same snapshot. A receipt lookup never widens that scope.
func (service *Service) CommandHistory(ctx context.Context, session auth.Session, enrolmentID, cursor, commandUUID string, limits adminapi.Limits) (CommandHistoryPage, error) {
	page := CommandHistoryPage{Commands: []CommandHistoryItem{}}
	id, err := parseUUID(enrolmentID)
	if err != nil || limits.PageItems == 0 || limits.PageItems >= math.MaxInt32 || limits.ResponseBytes == 0 ||
		(cursor != "" && (!canonicalid.Valid(cursor) || uint64(len(cursor)) > limits.CursorUTF8Bytes || commandUUID != "")) ||
		(commandUUID != "" && !canonicalid.Valid(commandUUID)) {
		return page, ErrInvalidInput
	}
	var anchor *uuid.UUID
	if cursor != "" {
		parsed, _ := canonicalid.Read(cursor)
		anchor = &parsed
	}
	err = service.withFleetRead(ctx, session, func(tx pgx.Tx) error {
		var exists bool
		err := tx.QueryRow(ctx, `SELECT true FROM mdm_enrolments WHERE id=$1 AND user_channel_id IS NULL`, id).Scan(&exists)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return ErrUnavailable
		}
		rows, err := tx.Query(ctx, commandHistorySQL, id, anchor, commandUUID, limits.PageItems+1)
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		var cursors []string
		for rows.Next() {
			if uint64(len(page.Commands)) == limits.PageItems {
				last := cursors[len(cursors)-1]
				page.NextCursor = &last
				break
			}
			var item CommandHistoryItem
			var queueID uuid.UUID
			var status string
			var raw []byte
			if err := rows.Scan(&queueID, &item.CommandUUID, &item.RequestType, &item.QueuedAt, &item.State, &status, &raw); err != nil {
				return ErrUnavailable
			}
			item.QueuedAt = item.QueuedAt.UTC()
			if item.State == "failed" {
				failure := command.HistoryFailure(status, raw)
				item.Failure = &CommandFailure{Domain: failure.Domain, Code: failure.Code, Reason: failure.Reason}
			}
			page.Commands = append(page.Commands, item)
			cursors = append(cursors, queueID.String())
		}
		if rows.Err() != nil {
			return ErrUnavailable
		}
		for {
			body, err := json.Marshal(page)
			if err != nil {
				return ErrUnavailable
			}
			if uint64(len(body)) <= limits.ResponseBytes {
				return nil
			}
			if len(page.Commands) <= 1 {
				return ErrUnavailable
			}
			page.Commands = page.Commands[:len(page.Commands)-1]
			last := cursors[len(page.Commands)-1]
			page.NextCursor = &last
		}
	})
	return page, err
}
