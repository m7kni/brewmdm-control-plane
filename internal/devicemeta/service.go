package devicemeta

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceassignment"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/applebusiness"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/devicemetadb"
)

type Service struct {
	pool          *pgxpool.Pool
	limits        Limits
	appleBusiness applebusiness.MDMServerID
}

func NewService(pool *pgxpool.Pool, limits Limits) (*Service, error) {
	if pool == nil || !limits.valid() || limits.PageItems >= uint64(math.MaxInt64) || limits.CursorUTF8Bytes >= uint64(math.MaxInt64) || limits.ResponseBytes >= uint64(math.MaxInt64) {
		return nil, ErrInvalidInput
	}
	return &Service{pool: pool, limits: limits}, nil
}

type PageInput struct {
	Search string
	Cursor string
}

type CustodianAssignment struct {
	ID               string     `json:"id"`
	DeviceID         string     `json:"deviceId"`
	Label            string     `json:"label"`
	EffectiveFrom    time.Time  `json:"effectiveFrom"`
	EffectiveUntil   *time.Time `json:"effectiveUntil"`
	AssignedByUserID string     `json:"assignedByUserId"`
	RecordedAt       time.Time  `json:"recordedAt"`
}

type CustodianPage struct {
	ReadOnlyFields []string              `json:"readOnlyFields,omitempty"`
	DeviceID       string                `json:"deviceId"`
	Items          []CustodianAssignment `json:"items"`
	NextCursor     *string               `json:"nextCursor"`
	// Directory is the device's directory assignment (#1587): the verified
	// holder when there is one, shared or unassigned otherwise. The label
	// Items above is advisory and never replaces it.
	Directory deviceassignment.View `json:"directory"`
}

type NoteRevision struct {
	ID             string    `json:"id"`
	RevisionNumber uint64    `json:"revisionNumber"`
	Action         string    `json:"action"`
	ActedByUserID  string    `json:"actedByUserId"`
	ActedAt        time.Time `json:"actedAt"`
}

type DeviceNote struct {
	ID               string       `json:"id"`
	DeviceID         string       `json:"deviceId"`
	CreatedByUserID  string       `json:"createdByUserId"`
	CreatedAt        time.Time    `json:"createdAt"`
	Redacted         bool         `json:"redacted"`
	RedactedAt       *time.Time   `json:"redactedAt"`
	RedactedByUserID *string      `json:"redactedByUserId"`
	Body             *string      `json:"body"`
	CurrentRevision  NoteRevision `json:"currentRevision"`
}

type NotePage struct {
	DeviceID   string       `json:"deviceId"`
	Items      []DeviceNote `json:"items"`
	NextCursor *string      `json:"nextCursor"`
}

type MutationReceipt struct {
	Action     string    `json:"action"`
	DeviceID   string    `json:"deviceId"`
	SubjectID  string    `json:"subjectId"`
	RecordedAt time.Time `json:"recordedAt"`
	Replayed   bool      `json:"replayed"`
}

type custodianCursor struct {
	DeviceID      string `json:"deviceId"`
	EffectiveFrom string `json:"effectiveFrom"`
	ID            string `json:"id"`
}

type noteCursor struct {
	DeviceID         string `json:"deviceId"`
	QueryFingerprint string `json:"queryFingerprint"`
	CreatedAt        string `json:"createdAt"`
	ID               string `json:"id"`
}

func (service *Service) ListCustodians(ctx context.Context, session auth.Session, deviceID string, input PageInput) (CustodianPage, error) {
	if !canonicalUUID(deviceID) || input.Search != "" {
		return CustodianPage{}, ErrInvalidInput
	}
	cursor, err := parseCustodianCursor(input.Cursor, service.limits.CursorUTF8Bytes, deviceID)
	if err != nil {
		return CustodianPage{}, err
	}
	result := CustodianPage{DeviceID: deviceID, Items: []CustodianAssignment{}}
	err = service.readSnapshot(ctx, session, func(tx pgx.Tx) error {
		if err := service.authorizeRead(ctx, tx, session, authz.FleetMetadataRead); err != nil {
			return err
		}
		if err := requireEndpointScope(ctx, tx, session, deviceID, "devicemeta.custodians.list", authz.FleetMetadataRead); err != nil {
			return err
		}
		if err := requireDevice(ctx, tx, deviceID, false); err != nil {
			return err
		}
		directory, err := deviceassignment.Read(ctx, tx, deviceID, int(service.limits.PageItems)) // #nosec G115 -- NewService bounds PageItems below MaxInt64.
		if err != nil {
			return ErrUnavailable
		}
		result.Directory = directory
		result.ReadOnlyFields, err = readOnlyFields(ctx, tx, session.UserID, fieldDirectory, FieldCustodian, FieldNotes)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
SELECT id::text, label, effective_from, effective_until, assigned_by_user_id::text, recorded_at
FROM device_custodian_assignments
WHERE device_id=$1::uuid
  AND ($2::timestamptz IS NULL OR (effective_from,id) < ($2::timestamptz,$3::uuid))
ORDER BY effective_from DESC,id DESC
LIMIT $4`, deviceID, cursor.effectiveFrom(), cursor.id(), service.pageQueryLimit())
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		for rows.Next() {
			var item CustodianAssignment
			if err := rows.Scan(&item.ID, &item.Label, &item.EffectiveFrom, &item.EffectiveUntil, &item.AssignedByUserID, &item.RecordedAt); err != nil {
				return ErrUnavailable
			}
			item.DeviceID, item.EffectiveFrom, item.RecordedAt = deviceID, item.EffectiveFrom.UTC(), item.RecordedAt.UTC()
			if item.EffectiveUntil != nil {
				value := item.EffectiveUntil.UTC()
				item.EffectiveUntil = &value
			}
			result.Items = append(result.Items, item)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		return service.boundCustodianPage(&result)
	})
	if err != nil {
		return CustodianPage{}, classify(err)
	}
	return result, nil
}

func (service *Service) ListNotes(ctx context.Context, session auth.Session, deviceID string, input PageInput) (NotePage, error) {
	if !canonicalUUID(deviceID) {
		return NotePage{}, ErrInvalidInput
	}
	query, cursor, err := service.normalizeNotePage(deviceID, input)
	if err != nil {
		return NotePage{}, err
	}
	result := NotePage{DeviceID: deviceID, Items: []DeviceNote{}}
	err = service.readSnapshot(ctx, session, func(tx pgx.Tx) error {
		if err := service.authorizeRead(ctx, tx, session, authz.FleetMetadataRead); err != nil {
			return err
		}
		if err := requireEndpointScope(ctx, tx, session, deviceID, "devicemeta.notes.list", authz.FleetMetadataRead); err != nil {
			return err
		}
		if err := requireDevice(ctx, tx, deviceID, false); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
SELECT entry.id::text,entry.created_by_user_id::text,entry.created_at,entry.redacted_at,entry.redacted_by_user_id::text,
       revision.id::text,revision.revision_number,revision.action,revision.body,revision.acted_by_user_id::text,revision.acted_at
FROM device_operator_note_entries entry
JOIN device_operator_note_revisions revision ON revision.entry_id=entry.id AND revision.revision_number=entry.current_revision_number
WHERE entry.device_id=$1::uuid
  AND ($2::text='' OR revision.body ILIKE '%' || $2::text || '%' ESCAPE E'\\')
  AND ($3::timestamptz IS NULL OR (entry.created_at,entry.id) < ($3::timestamptz,$4::uuid))
ORDER BY entry.created_at DESC,entry.id DESC
LIMIT $5`, deviceID, escapeLike(query.Search), cursor.createdAt(), cursor.id(), service.pageQueryLimit())
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		for rows.Next() {
			item, err := scanDeviceNote(rows, deviceID)
			if err != nil {
				return ErrUnavailable
			}
			result.Items = append(result.Items, item)
		}
		if err := rows.Err(); err != nil {
			return ErrUnavailable
		}
		return service.boundNotePage(&result, query.Search)
	})
	if err != nil {
		return NotePage{}, classify(err)
	}
	return result, nil
}

func (service *Service) AssignCustodian(ctx context.Context, session auth.Session, deviceID, idempotencyKey string, input CustodianInput) (MutationReceipt, error) {
	input, err := normalizeCustodianInput(input, service.limits)
	if err != nil || !canonicalUUID(deviceID) || !validIdempotencyKey(idempotencyKey) {
		return MutationReceipt{}, ErrInvalidInput
	}
	return service.mutate(ctx, session, mutationRequest{field: FieldCustodian, action: "custodian.assign", deviceID: deviceID, idempotencyKey: idempotencyKey, fingerprint: mutationFingerprint("custodian.assign", deviceID, input)}, authz.FleetMetadataManage, func(tx pgx.Tx, now time.Time) (mutationEffect, error) {
		if err := requireDevice(ctx, tx, deviceID, true); err != nil {
			return mutationEffect{}, err
		}
		id, at, err := assignCustodianTx(ctx, tx, session, deviceID, &input.Label, now)
		if err != nil {
			return mutationEffect{}, err
		}
		return mutationEffect{subjectID: id, recordedAt: at}, nil
	})
}

// assignCustodianTx ends the device's current custodian label and, unless label
// is nil, records the next one. The caller holds the device row FOR UPDATE.
func assignCustodianTx(ctx context.Context, tx pgx.Tx, session auth.Session, deviceID string, label *string, now time.Time) (string, time.Time, error) {
	assignmentAt := now
	var currentFrom time.Time
	if err := tx.QueryRow(ctx, `SELECT effective_from FROM device_custodian_assignments WHERE device_id=$1::uuid AND effective_until IS NULL`, deviceID).Scan(&currentFrom); err == nil {
		if !assignmentAt.After(currentFrom) {
			assignmentAt = currentFrom.Add(time.Microsecond)
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return "", time.Time{}, ErrUnavailable
	}
	if _, err := tx.Exec(ctx, `UPDATE device_custodian_assignments SET effective_until=$2 WHERE device_id=$1::uuid AND effective_until IS NULL`, deviceID, assignmentAt); err != nil {
		return "", time.Time{}, ErrUnavailable
	}
	if label == nil {
		return "", assignmentAt, nil
	}
	id := uuid.NewString()
	if _, err := tx.Exec(ctx, `INSERT INTO device_custodian_assignments(id,device_id,label,effective_from,assigned_by_user_id,recorded_at) VALUES($1::uuid,$2::uuid,$3,$4,$5::uuid,$4)`, id, deviceID, *label, assignmentAt, session.UserID); err != nil {
		return "", time.Time{}, classifyMutationError(err)
	}
	return id, assignmentAt, nil
}

func (service *Service) CreateNote(ctx context.Context, session auth.Session, deviceID, idempotencyKey string, input NoteCreateInput) (MutationReceipt, error) {
	input, err := normalizeNoteCreateInput(input, service.limits)
	if err != nil || !canonicalUUID(deviceID) || !validIdempotencyKey(idempotencyKey) {
		return MutationReceipt{}, ErrInvalidInput
	}
	return service.mutate(ctx, session, mutationRequest{field: FieldNotes, action: "note.create", deviceID: deviceID, idempotencyKey: idempotencyKey, fingerprint: mutationFingerprint("note.create", deviceID, input)}, authz.FleetMetadataManage, func(tx pgx.Tx, now time.Time) (mutationEffect, error) {
		if err := requireDevice(ctx, tx, deviceID, true); err != nil {
			return mutationEffect{}, err
		}
		entryID, err := createNoteTx(ctx, tx, deviceID, session.UserID, input.Body, now)
		if err != nil {
			return mutationEffect{}, err
		}
		return mutationEffect{subjectID: entryID, recordedAt: now}, nil
	})
}

func createNoteTx(ctx context.Context, tx pgx.Tx, deviceID, actorID, body string, now time.Time) (string, error) {
	entryID, revisionID := uuid.NewString(), uuid.NewString()
	if _, err := tx.Exec(ctx, `INSERT INTO device_operator_note_entries(id,device_id,created_by_user_id,created_at,current_revision_number) VALUES($1::uuid,$2::uuid,$3::uuid,$4,1)`, entryID, deviceID, actorID, now); err != nil {
		return "", classifyMutationError(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_operator_note_revisions(id,entry_id,revision_number,action,body,acted_by_user_id,acted_at) VALUES($1::uuid,$2::uuid,1,'create',$3,$4::uuid,$5)`, revisionID, entryID, body, actorID, now); err != nil {
		return "", classifyMutationError(err)
	}
	return entryID, nil
}

func (service *Service) SupersedeNote(ctx context.Context, session auth.Session, deviceID, noteID, idempotencyKey string, input NoteSupersedeInput) (MutationReceipt, error) {
	input, err := normalizeNoteSupersedeInput(input, service.limits)
	if err != nil || !canonicalUUID(deviceID) || !canonicalUUID(noteID) || !validIdempotencyKey(idempotencyKey) {
		return MutationReceipt{}, ErrInvalidInput
	}
	return service.mutate(ctx, session, mutationRequest{field: FieldNotes, action: "note.supersede", deviceID: deviceID, idempotencyKey: idempotencyKey, fingerprint: mutationFingerprint("note.supersede", deviceID, noteID, input)}, authz.FleetMetadataManage, func(tx pgx.Tx, now time.Time) (mutationEffect, error) {
		if err := requireDevice(ctx, tx, deviceID, true); err != nil {
			return mutationEffect{}, err
		}
		current, err := lockNote(ctx, tx, deviceID, noteID)
		if err != nil {
			return mutationEffect{}, err
		}
		if current.Redacted {
			return mutationEffect{}, ErrConflict
		}
		next := current.RevisionNumber + 1
		if _, err := tx.Exec(ctx, `UPDATE device_operator_note_entries SET current_revision_number=$2 WHERE id=$1::uuid AND redacted_at IS NULL`, noteID, next); err != nil {
			return mutationEffect{}, ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_operator_note_revisions(id,entry_id,revision_number,action,body,acted_by_user_id,acted_at) VALUES($1::uuid,$2::uuid,$3,'supersede',$4,$5::uuid,$6)`, uuid.NewString(), noteID, next, input.Body, session.UserID, now); err != nil {
			return mutationEffect{}, classifyMutationError(err)
		}
		return mutationEffect{subjectID: noteID, recordedAt: now}, nil
	})
}

func (service *Service) RedactNote(ctx context.Context, session auth.Session, deviceID, noteID, idempotencyKey string) (MutationReceipt, error) {
	if !canonicalUUID(deviceID) || !canonicalUUID(noteID) || !validIdempotencyKey(idempotencyKey) {
		return MutationReceipt{}, ErrInvalidInput
	}
	return service.mutate(ctx, session, mutationRequest{action: "note.redact", deviceID: deviceID, idempotencyKey: idempotencyKey, fingerprint: mutationFingerprint("note.redact", deviceID, noteID)}, authz.FleetMetadataRedact, func(tx pgx.Tx, now time.Time) (mutationEffect, error) {
		if err := requireDevice(ctx, tx, deviceID, true); err != nil {
			return mutationEffect{}, err
		}
		current, err := lockNote(ctx, tx, deviceID, noteID)
		if err != nil {
			return mutationEffect{}, err
		}
		if current.Redacted {
			return mutationEffect{}, ErrConflict
		}
		if err := requireSafeRedaction(ctx, tx, session.UserID, deviceID, noteID); err != nil {
			return mutationEffect{}, err
		}
		if _, err := tx.Exec(ctx, `UPDATE device_operator_note_entries SET redacted_at=$2,redacted_by_user_id=$3::uuid WHERE id=$1::uuid AND redacted_at IS NULL`, noteID, now, session.UserID); err != nil {
			return mutationEffect{}, ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `UPDATE device_operator_note_revisions SET body=NULL WHERE entry_id=$1::uuid AND body IS NOT NULL`, noteID); err != nil {
			return mutationEffect{}, ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_operator_note_revisions(id,entry_id,revision_number,action,body,acted_by_user_id,acted_at) VALUES($1::uuid,$2::uuid,$3,'redact',NULL,$4::uuid,$5)`, uuid.NewString(), noteID, current.RevisionNumber+1, session.UserID, now); err != nil {
			return mutationEffect{}, classifyMutationError(err)
		}
		if _, err := tx.Exec(ctx, `UPDATE device_operator_note_entries SET current_revision_number=$2 WHERE id=$1::uuid`, noteID, current.RevisionNumber+1); err != nil {
			return mutationEffect{}, ErrUnavailable
		}
		return mutationEffect{subjectID: noteID, recordedAt: now}, nil
	})
}

type mutationRequest struct {
	field          string
	action         string
	deviceID       string
	idempotencyKey string
	fingerprint    [sha256.Size]byte
}

type mutationEffect struct {
	subjectID  string
	recordedAt time.Time
}

func (service *Service) mutate(ctx context.Context, session auth.Session, request mutationRequest, capability authz.Capability, apply func(pgx.Tx, time.Time) (mutationEffect, error)) (MutationReceipt, error) {
	if session.UserID == "" || (session.ID == "" && session.AgentGrant == nil) {
		return MutationReceipt{}, ErrForbidden
	}
	key := request.idempotencyKey
	if session.AgentGrant != nil {
		key = session.AgentGrant.TokenID.String() + "\x00" + key
	}
	idempotency := sha256.Sum256([]byte("brewmdm.device-metadata.idempotency/v1\x00" + request.action + "\x00" + key))
	var result MutationReceipt
	err := storepkg.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
			return ErrUnavailable
		}
		now, err := service.authorizeMutation(ctx, tx, session, capability)
		if err != nil {
			return err
		}
		if err := requireEndpointScope(ctx, tx, session, request.deviceID, "devicemeta."+request.action, capability); err != nil {
			return err
		}
		if err := lockMutationReceipt(ctx, tx, idempotency[:]); err != nil {
			return err
		}
		queries := devicemetadb.New(tx)
		var prior []byte
		var subjectID string
		var recordedAt time.Time
		if request.action == "custodian.assign" {
			row, queryErr := queries.GetDeviceCustodianMutationReceipt(ctx, idempotency[:])
			err = queryErr
			if queryErr == nil && row.SubjectID.Valid && row.RecordedAt.Valid {
				prior = row.RequestFingerprint
				subjectID = uuid.UUID(row.SubjectID.Bytes).String()
				recordedAt = row.RecordedAt.Time
			}
		} else {
			row, queryErr := queries.GetDeviceNoteMutationReceipt(ctx, devicemetadb.GetDeviceNoteMutationReceiptParams{IdempotencyDigest: idempotency[:], Action: request.action})
			err = queryErr
			if queryErr == nil && row.SubjectID.Valid && row.RecordedAt.Valid {
				prior = row.RequestFingerprint
				subjectID = uuid.UUID(row.SubjectID.Bytes).String()
				recordedAt = row.RecordedAt.Time
			}
		}
		if err == nil {
			if !bytes.Equal(prior, request.fingerprint[:]) {
				return ErrConflict
			}
			result = MutationReceipt{Action: request.action, DeviceID: request.deviceID, SubjectID: subjectID, RecordedAt: recordedAt.UTC(), Replayed: true}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		if request.field != "" {
			if err := requireEditable(ctx, tx, session.UserID, request.field); err != nil {
				return err
			}
		}
		effect, err := apply(tx, now)
		if err != nil {
			return err
		}
		if !canonicalUUID(effect.subjectID) || effect.recordedAt.IsZero() {
			return ErrUnavailable
		}
		var useID *uuid.UUID
		if session.AgentGrant != nil {
			useID = &session.AgentGrant.UseID
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_metadata_mutation_receipts(idempotency_digest,request_fingerprint,action,device_id,subject_id,actor_user_id,recorded_at,agent_use_id) VALUES($1,$2,$3,$4::uuid,$5::uuid,$6::uuid,$7,$8)`, idempotency[:], request.fingerprint[:], request.action, request.deviceID, effect.subjectID, session.UserID, effect.recordedAt, useID); err != nil {
			return classifyMutationError(err)
		}
		result = MutationReceipt{Action: request.action, DeviceID: request.deviceID, SubjectID: effect.subjectID, RecordedAt: effect.recordedAt, Replayed: false}
		return nil
	})
	if err != nil {
		return MutationReceipt{}, classify(err)
	}
	return result, nil
}

func lockMutationReceipt(ctx context.Context, tx pgx.Tx, digest []byte) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(encode($1::bytea,'hex'),0))`, digest); err != nil {
		return ErrUnavailable
	}
	return nil
}

func (service *Service) readSnapshot(ctx context.Context, session auth.Session, operation func(pgx.Tx) error) error {
	if session.UserID == "" || (session.ID == "" && session.AgentGrant == nil) {
		return ErrForbidden
	}
	return storepkg.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, operation)
}

func (service *Service) authorizeRead(ctx context.Context, tx pgx.Tx, session auth.Session, capability authz.Capability) error {
	if session.AgentGrant != nil {
		if err := auth.RequireAgentGrant(ctx, tx, session, capability, false); err != nil {
			return ErrForbidden
		}
		return nil
	}
	userID, sessionID, err := sessionIDs(session)
	if err != nil {
		return ErrForbidden
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrUnavailable
	}
	if err := auth.RequireSessionCapabilityRead(ctx, tx, userID, sessionID, now, capability); errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	} else if err != nil {
		return ErrUnavailable
	}
	return nil
}

func (service *Service) authorizeMutation(ctx context.Context, tx pgx.Tx, session auth.Session, capability authz.Capability) (time.Time, error) {
	if session.AgentGrant != nil {
		if err := auth.RequireAgentGrant(ctx, tx, session, capability, true); err != nil {
			return time.Time{}, ErrForbidden
		}
		return storepkg.DatabaseNow(ctx, tx)
	}
	userID, sessionID, err := sessionIDs(session)
	if err != nil {
		return time.Time{}, ErrForbidden
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return time.Time{}, ErrUnavailable
	}
	if err := auth.RequireSessionCapability(ctx, tx, userID, sessionID, now, capability); errors.Is(err, auth.ErrSessionUnavailable) {
		return time.Time{}, ErrForbidden
	} else if err != nil {
		return time.Time{}, ErrUnavailable
	}
	return now, nil
}

func sessionIDs(session auth.Session) (uuid.UUID, uuid.UUID, error) {
	if session.Scope != authz.GeneralSession {
		return uuid.Nil, uuid.Nil, ErrForbidden
	}
	userID, err := canonicalid.Read(session.UserID)
	if err != nil {
		return uuid.Nil, uuid.Nil, ErrForbidden
	}
	sessionID, err := canonicalid.Read(session.ID)
	if err != nil {
		return uuid.Nil, uuid.Nil, ErrForbidden
	}
	return userID, sessionID, nil
}

func requireDevice(ctx context.Context, tx pgx.Tx, deviceID string, lock bool) error {
	query := `SELECT id FROM managed_endpoints WHERE id=$1::uuid`
	if lock {
		query += ` FOR UPDATE`
	}
	var id string
	if err := tx.QueryRow(ctx, query, deviceID).Scan(&id); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return ErrUnavailable
	}
	return nil
}

type lockedNote struct {
	RevisionNumber int64
	Redacted       bool
}

func lockNote(ctx context.Context, tx pgx.Tx, deviceID, noteID string) (lockedNote, error) {
	var result lockedNote
	var redactedAt *time.Time
	err := tx.QueryRow(ctx, `SELECT current_revision_number,redacted_at FROM device_operator_note_entries WHERE id=$1::uuid AND device_id=$2::uuid FOR UPDATE`, noteID, deviceID).Scan(&result.RevisionNumber, &redactedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return lockedNote{}, ErrNotFound
	}
	if err != nil || result.RevisionNumber < 1 {
		return lockedNote{}, ErrUnavailable
	}
	result.Redacted = redactedAt != nil
	return result, nil
}

func scanDeviceNote(row pgx.Row, deviceID string) (DeviceNote, error) {
	var note DeviceNote
	var revision int64
	var body *string
	if err := row.Scan(&note.ID, &note.CreatedByUserID, &note.CreatedAt, &note.RedactedAt, &note.RedactedByUserID, &note.CurrentRevision.ID, &revision, &note.CurrentRevision.Action, &body, &note.CurrentRevision.ActedByUserID, &note.CurrentRevision.ActedAt); err != nil {
		return DeviceNote{}, err
	}
	if revision < 1 {
		return DeviceNote{}, ErrUnavailable
	}
	note.DeviceID, note.CreatedAt, note.CurrentRevision.ActedAt = deviceID, note.CreatedAt.UTC(), note.CurrentRevision.ActedAt.UTC()
	note.CurrentRevision.RevisionNumber = uint64(revision)
	note.Redacted = note.RedactedAt != nil
	if note.Redacted {
		if body != nil {
			return DeviceNote{}, ErrUnavailable
		}
		value := note.RedactedAt.UTC()
		note.RedactedAt = &value
		return note, nil
	}
	if body == nil || note.CurrentRevision.Action == "redact" {
		return DeviceNote{}, ErrUnavailable
	}
	note.Body = body
	return note, nil
}

func (service *Service) pageQueryLimit() int64 {
	return int64(service.limits.PageItems + 1) // #nosec G115 -- NewService bounds PageItems below MaxInt64.
}

// The route has the final byte check, but collection shaping happens here so
// every list advances its keyset cursor before response serialization. A row
// that cannot fit by itself is refused instead of being silently truncated.
func (service *Service) boundCustodianPage(page *CustodianPage) error {
	if page == nil || len(page.Items) == 0 {
		return nil
	}
	hasMore := uint64(len(page.Items)) > service.limits.PageItems
	if hasMore {
		page.Items = page.Items[:service.limits.PageItems]
	}
	for {
		if hasMore {
			value, err := encodeCustodianCursor(page.DeviceID, page.Items[len(page.Items)-1])
			if err != nil || uint64(len(value)) > service.limits.CursorUTF8Bytes {
				return ErrUnavailable
			}
			page.NextCursor = &value
		}
		if pageEncodedBytes(page) <= service.limits.ResponseBytes {
			return nil
		}
		if len(page.Items) == 1 {
			return ErrUnavailable
		}
		page.Items = page.Items[:len(page.Items)-1]
		hasMore = true
	}
}

func (service *Service) boundNotePage(page *NotePage, search string) error {
	if page == nil || len(page.Items) == 0 {
		return nil
	}
	hasMore := uint64(len(page.Items)) > service.limits.PageItems
	if hasMore {
		page.Items = page.Items[:service.limits.PageItems]
	}
	for {
		if hasMore {
			value, err := encodeNoteCursor(page.DeviceID, search, page.Items[len(page.Items)-1])
			if err != nil || uint64(len(value)) > service.limits.CursorUTF8Bytes {
				return ErrUnavailable
			}
			page.NextCursor = &value
		}
		if pageEncodedBytes(page) <= service.limits.ResponseBytes {
			return nil
		}
		if len(page.Items) == 1 {
			return ErrUnavailable
		}
		page.Items = page.Items[:len(page.Items)-1]
		hasMore = true
	}
}

func (service *Service) normalizeNotePage(deviceID string, input PageInput) (PageInput, noteCursor, error) {
	if !validOptionalText(input.Search, service.limits.CursorUTF8Bytes) {
		return PageInput{}, noteCursor{}, ErrInvalidInput
	}
	cursor, err := parseNoteCursor(input.Cursor, service.limits.CursorUTF8Bytes, deviceID, input.Search)
	if err != nil {
		return PageInput{}, noteCursor{}, err
	}
	return input, cursor, nil
}

func parseCustodianCursor(value string, maximum uint64, deviceID string) (custodianCursor, error) {
	if value == "" {
		return custodianCursor{}, nil
	}
	raw, err := boundedCursor(value, maximum)
	if err != nil {
		return custodianCursor{}, err
	}
	var cursor custodianCursor
	if !decodeCanonicalCursor(raw, value, &cursor) || cursor.DeviceID != deviceID || !canonicalUUID(cursor.ID) {
		return custodianCursor{}, ErrInvalidInput
	}
	if _, err := canonicalTime(cursor.EffectiveFrom); err != nil {
		return custodianCursor{}, ErrInvalidInput
	}
	return cursor, nil
}

func parseNoteCursor(value string, maximum uint64, deviceID, search string) (noteCursor, error) {
	if value == "" {
		return noteCursor{}, nil
	}
	raw, err := boundedCursor(value, maximum)
	if err != nil {
		return noteCursor{}, err
	}
	var cursor noteCursor
	if !decodeCanonicalCursor(raw, value, &cursor) || cursor.DeviceID != deviceID || cursor.QueryFingerprint != noteQueryFingerprint(deviceID, search) || !canonicalUUID(cursor.ID) {
		return noteCursor{}, ErrInvalidInput
	}
	if _, err := canonicalTime(cursor.CreatedAt); err != nil {
		return noteCursor{}, ErrInvalidInput
	}
	return cursor, nil
}

func boundedCursor(value string, maximum uint64) ([]byte, error) {
	if !validOptionalText(value, maximum) || value == "" {
		return nil, ErrInvalidInput
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != value {
		return nil, ErrInvalidInput
	}
	return raw, nil
}

func decodeCanonicalCursor(raw []byte, encoded string, target any) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil || !errors.Is(decoder.Decode(&struct{}{}), io.EOF) {
		return false
	}
	canonical, err := json.Marshal(target)
	return err == nil && base64.RawURLEncoding.EncodeToString(canonical) == encoded
}

func encodeCustodianCursor(deviceID string, assignment CustodianAssignment) (string, error) {
	if !canonicalUUID(deviceID) || !canonicalUUID(assignment.ID) || assignment.EffectiveFrom.Location() != time.UTC {
		return "", ErrInvalidInput
	}
	raw, err := json.Marshal(custodianCursor{DeviceID: deviceID, EffectiveFrom: assignment.EffectiveFrom.Format(time.RFC3339Nano), ID: assignment.ID})
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func encodeNoteCursor(deviceID, search string, note DeviceNote) (string, error) {
	if !canonicalUUID(deviceID) || !canonicalUUID(note.ID) || note.CreatedAt.Location() != time.UTC {
		return "", ErrInvalidInput
	}
	raw, err := json.Marshal(noteCursor{DeviceID: deviceID, QueryFingerprint: noteQueryFingerprint(deviceID, search), CreatedAt: note.CreatedAt.Format(time.RFC3339Nano), ID: note.ID})
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func (cursor custodianCursor) effectiveFrom() any {
	if cursor.EffectiveFrom == "" {
		return nil
	}
	value, _ := canonicalTime(cursor.EffectiveFrom)
	return value
}

func (cursor custodianCursor) id() any {
	if cursor.ID == "" {
		return nil
	}
	return cursor.ID
}

func (cursor noteCursor) createdAt() any {
	if cursor.CreatedAt == "" {
		return nil
	}
	value, _ := canonicalTime(cursor.CreatedAt)
	return value
}

func (cursor noteCursor) id() any {
	if cursor.ID == "" {
		return nil
	}
	return cursor.ID
}

func canonicalTime(value string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || parsed.Location() != time.UTC || parsed.Format(time.RFC3339Nano) != value {
		return time.Time{}, ErrInvalidInput
	}
	return parsed, nil
}

func noteQueryFingerprint(deviceID, search string) string {
	hash := sha256.New()
	for _, field := range []string{"brewmdm.device-metadata.note-list/v1", deviceID, search} {
		var length [8]byte
		for index := range length {
			length[len(length)-1-index] = byte(uint64(len(field)) >> (uint(index) * 8)) // #nosec G115 -- the shift selects one encoded length byte.
		}
		_, _ = hash.Write(length[:])
		_, _ = hash.Write([]byte(field))
	}
	return base64.RawURLEncoding.EncodeToString(hash.Sum(nil))
}

func mutationFingerprint(values ...any) [sha256.Size]byte {
	raw, _ := json.Marshal(values)
	return sha256.Sum256(append([]byte("brewmdm.device-metadata.request/v1\x00"), raw...))
}

func validOptionalText(value string, maximum uint64) bool {
	return utf8.ValidString(value) && !strings.ContainsRune(value, '\x00') && uint64(len([]byte(value))) <= maximum
}

func escapeLike(value string) string {
	return strings.NewReplacer("\\", "\\\\", "%", "\\%", "_", "\\_").Replace(value)
}

func pageEncodedBytes(value any) uint64 {
	var document bytes.Buffer
	encoder := json.NewEncoder(&document)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(value) != nil {
		return math.MaxUint64
	}
	return uint64(document.Len()) // #nosec G115 -- bytes.Buffer.Len is nonnegative.
}

func validIdempotencyKey(value string) bool {
	return value != "" && utf8.ValidString(value) && !strings.ContainsRune(value, '\x00')
}

func canonicalUUID(value string) bool { return canonicalid.Valid(value) }

func classifyMutationError(err error) error {
	var postgres *pgconn.PgError
	if errors.As(err, &postgres) && postgres.Code == "23505" {
		return ErrConflict
	}
	return ErrUnavailable
}

func classify(err error) error {
	switch {
	case errors.Is(err, ErrInvalidInput), errors.Is(err, ErrForbidden), errors.Is(err, ErrNotFound), errors.Is(err, ErrConflict), errors.Is(err, ErrPayloadTooLarge), errors.Is(err, ErrUnresolved), errors.Is(err, ErrUnavailable):
		return err
	default:
		return ErrUnavailable
	}
}
