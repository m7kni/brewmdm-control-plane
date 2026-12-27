package devicemeta

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"mime"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

const maximumAttachmentFileNameBytes = 255

var attachmentMediaTypePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9!#$&^_.+-]{0,126}/[a-z0-9][a-z0-9!#$&^_.+-]{0,126}$`)

// Attachment describes one file stored on a device record without its bytes.
type Attachment struct {
	ID               string    `json:"id"`
	DeviceID         string    `json:"deviceId"`
	FileName         string    `json:"fileName"`
	MediaType        string    `json:"mediaType"`
	ByteSize         int64     `json:"byteSize"`
	SHA256           string    `json:"sha256"`
	UploadedByUserID string    `json:"uploadedByUserId"`
	UploadedAt       time.Time `json:"uploadedAt"`
}

// AttachmentList is a device's attachment list along with the protocol bounds
// the server enforces.
type AttachmentList struct {
	DeviceID               string       `json:"deviceId"`
	Items                  []Attachment `json:"items"`
	MaximumAttachmentBytes uint64       `json:"maximumAttachmentBytes"`
	MaximumPerDevice       uint64       `json:"maximumAttachmentsPerDevice"`
}

// AttachmentContent returns a stored attachment together with its file bytes.
type AttachmentContent struct {
	Attachment
	Content []byte
}

// AttachmentUpload is a candidate file to store on a device record.
type AttachmentUpload struct {
	FileName  string
	MediaType string
	Content   []byte
}

// ListAttachments returns every attachment metadata record on a device, newest first.
func (service *Service) ListAttachments(ctx context.Context, session auth.Session, deviceID string) (AttachmentList, error) {
	if !canonicalid.Valid(deviceID) {
		return AttachmentList{}, ErrInvalidInput
	}
	result := AttachmentList{
		DeviceID:               deviceID,
		Items:                  []Attachment{},
		MaximumAttachmentBytes: service.limits.AttachmentBytes,
		MaximumPerDevice:       service.limits.AttachmentsPerDevice,
	}
	err := service.readSnapshot(ctx, session, func(tx pgx.Tx) error {
		if err := service.authorizeRead(ctx, tx, session, authz.FleetMetadataRead); err != nil {
			return err
		}
		if err := requireEndpointScope(ctx, tx, session, deviceID, "devicemeta.attachments.list", authz.FleetMetadataRead); err != nil {
			return err
		}
		if err := requireDevice(ctx, tx, deviceID, false); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id::text, file_name, media_type, byte_size, encode(sha256, 'hex'), uploaded_by_user_id::text, uploaded_at
FROM device_attachments
WHERE device_id = $1::uuid
ORDER BY uploaded_at DESC, id DESC`, deviceID)
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		for rows.Next() {
			item := Attachment{DeviceID: deviceID}
			if err := rows.Scan(&item.ID, &item.FileName, &item.MediaType, &item.ByteSize, &item.SHA256, &item.UploadedByUserID, &item.UploadedAt); err != nil {
				return ErrUnavailable
			}
			item.UploadedAt = item.UploadedAt.UTC()
			result.Items = append(result.Items, item)
		}
		if rows.Err() != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return AttachmentList{}, classify(err)
	}
	return result, nil
}

// ReadAttachment returns one stored attachment's metadata and bytes.
func (service *Service) ReadAttachment(ctx context.Context, session auth.Session, deviceID, attachmentID string) (AttachmentContent, error) {
	if !canonicalid.Valid(deviceID) || !canonicalid.Valid(attachmentID) {
		return AttachmentContent{}, ErrInvalidInput
	}
	result := AttachmentContent{Attachment: Attachment{ID: attachmentID, DeviceID: deviceID}}
	err := service.readSnapshot(ctx, session, func(tx pgx.Tx) error {
		if err := service.authorizeRead(ctx, tx, session, authz.FleetMetadataRead); err != nil {
			return err
		}
		if err := requireEndpointScope(ctx, tx, session, deviceID, "devicemeta.attachments.read", authz.FleetMetadataRead); err != nil {
			return err
		}
		if err := requireDevice(ctx, tx, deviceID, false); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT file_name, media_type, byte_size, encode(sha256, 'hex'), content, uploaded_by_user_id::text, uploaded_at
FROM device_attachments
WHERE device_id = $1::uuid AND id = $2::uuid`, deviceID, attachmentID).Scan(
			&result.FileName, &result.MediaType, &result.ByteSize, &result.SHA256, &result.Content, &result.UploadedByUserID, &result.UploadedAt,
		); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return ErrUnavailable
		}
		result.UploadedAt = result.UploadedAt.UTC()
		return nil
	})
	if err != nil {
		return AttachmentContent{}, classify(err)
	}
	return result, nil
}

// AddAttachment validates and stores one attachment within the protocol limits
// and appends a device.attachment.added audit event in the same transaction.
func (service *Service) AddAttachment(ctx context.Context, session auth.Session, deviceID string, input AttachmentUpload) (Attachment, error) {
	if !canonicalid.Valid(deviceID) || len(input.Content) == 0 {
		return Attachment{}, ErrInvalidInput
	}
	fileName, ok := normalizeAttachmentFileName(input.FileName)
	if !ok {
		return Attachment{}, ErrInvalidInput
	}
	mediaType, ok := normalizeAttachmentMediaType(input.MediaType)
	if !ok {
		return Attachment{}, ErrInvalidInput
	}
	if service.limits.AttachmentBytes == 0 || uint64(len(input.Content)) > service.limits.AttachmentBytes {
		return Attachment{}, ErrPayloadTooLarge
	}
	if service.limits.AttachmentsPerDevice == 0 {
		return Attachment{}, ErrConflict
	}

	digest := sha256.Sum256(input.Content)
	shaHex := hex.EncodeToString(digest[:])
	byteSize := int64(len(input.Content))
	attachmentID := uuid.New()
	var created Attachment

	err := storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
			return ErrUnavailable
		}
		if _, err := service.authorizeMutation(ctx, tx, session, authz.FleetMetadataManage); err != nil {
			return err
		}
		if err := requireEndpointScope(ctx, tx, session, deviceID, "devicemeta.attachments.add", authz.FleetMetadataManage); err != nil {
			return err
		}
		if err := requireDevice(ctx, tx, deviceID, true); err != nil {
			return err
		}
		// Locking the device row can wait; prove authority again before writing.
		now, err := service.authorizeMutation(ctx, tx, session, authz.FleetMetadataManage)
		if err != nil {
			return err
		}
		if err := requireEndpointScope(ctx, tx, session, deviceID, "devicemeta.attachments.add", authz.FleetMetadataManage); err != nil {
			return err
		}
		var count int64
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM device_attachments WHERE device_id = $1::uuid`, deviceID).Scan(&count); err != nil {
			return ErrUnavailable
		}
		if count < 0 || uint64(count) >= service.limits.AttachmentsPerDevice {
			return ErrConflict
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_attachments (id, device_id, file_name, media_type, byte_size, sha256, content, uploaded_by_user_id, uploaded_at)
VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8::uuid, $9)`,
			attachmentID.String(), deviceID, fileName, mediaType, byteSize, digest[:], input.Content, session.UserID, now,
		); err != nil {
			return classifyMutationError(err)
		}
		if err := appendAttachmentAudit(ctx, tx, session, audit.DeviceAttachmentAdded, deviceID, attachmentID, byteSize, shaHex, now); err != nil {
			return err
		}
		if err := auth.RecordAgentResource(ctx, tx, attachmentID.String()); err != nil {
			return ErrUnavailable
		}
		created = Attachment{
			ID:               attachmentID.String(),
			DeviceID:         deviceID,
			FileName:         fileName,
			MediaType:        mediaType,
			ByteSize:         byteSize,
			SHA256:           shaHex,
			UploadedByUserID: session.UserID,
			UploadedAt:       now.UTC(),
		}
		return nil
	})
	if err != nil {
		return Attachment{}, classify(err)
	}
	return created, nil
}

// RemoveAttachment deletes one attachment from a device record and appends a
// device.attachment.removed audit event in the same transaction.
func (service *Service) RemoveAttachment(ctx context.Context, session auth.Session, deviceID, attachmentID string) error {
	if !canonicalid.Valid(deviceID) || !canonicalid.Valid(attachmentID) {
		return ErrInvalidInput
	}
	parsedAttachmentID, err := canonicalid.Read(attachmentID)
	if err != nil {
		return ErrInvalidInput
	}
	err = storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
			return ErrUnavailable
		}
		if _, err := service.authorizeMutation(ctx, tx, session, authz.FleetMetadataManage); err != nil {
			return err
		}
		if err := requireEndpointScope(ctx, tx, session, deviceID, "devicemeta.attachments.remove", authz.FleetMetadataManage); err != nil {
			return err
		}
		if err := requireDevice(ctx, tx, deviceID, true); err != nil {
			return err
		}
		now, err := service.authorizeMutation(ctx, tx, session, authz.FleetMetadataManage)
		if err != nil {
			return err
		}
		if err := requireEndpointScope(ctx, tx, session, deviceID, "devicemeta.attachments.remove", authz.FleetMetadataManage); err != nil {
			return err
		}
		var byteSize int64
		var shaHex string
		if err := tx.QueryRow(ctx, `DELETE FROM device_attachments
WHERE device_id = $1::uuid AND id = $2::uuid
RETURNING byte_size, encode(sha256, 'hex')`, deviceID, attachmentID).Scan(&byteSize, &shaHex); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return ErrUnavailable
		}
		if err := appendAttachmentAudit(ctx, tx, session, audit.DeviceAttachmentRemoved, deviceID, parsedAttachmentID, byteSize, shaHex, now); err != nil {
			return err
		}
		if err := auth.RecordAgentResource(ctx, tx, attachmentID); err != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return classify(err)
	}
	return nil
}

func normalizeAttachmentFileName(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "." || trimmed == ".." || !utf8.ValidString(trimmed) || len(trimmed) > maximumAttachmentFileNameBytes {
		return "", false
	}
	for _, r := range trimmed {
		if r == '/' || r == '\\' || r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			return "", false
		}
	}
	return trimmed, true
}

func normalizeAttachmentMediaType(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "application/octet-stream", true
	}
	mediaType, _, err := mime.ParseMediaType(trimmed)
	if err != nil || !attachmentMediaTypePattern.MatchString(mediaType) {
		return "", false
	}
	return mediaType, true
}

func appendAttachmentAudit(ctx context.Context, tx pgx.Tx, session auth.Session, event audit.FoundationEventName, deviceID string, attachmentID uuid.UUID, byteSize int64, shaHex string, now time.Time) error {
	actor, err := canonicalid.Read(session.UserID)
	if err != nil {
		return ErrForbidden
	}
	device, err := canonicalid.Read(deviceID)
	if err != nil {
		return ErrInvalidInput
	}
	fact := audit.DeviceAttachment{
		Event:      event,
		Actor:      actor,
		Device:     device,
		Attachment: attachmentID,
		ByteSize:   byteSize,
		SHA256:     shaHex,
		At:         now.UTC(),
	}
	if session.AgentGrant != nil {
		fact.AgentCredential = session.AgentGrant.TokenID
		fact.AgentUse = session.AgentGrant.UseID
		ctx = audit.WithAgentUse(ctx, session.AgentGrant.UseID)
	} else {
		sessionID, err := canonicalid.Read(session.ID)
		if err != nil {
			return ErrForbidden
		}
		fact.Session = sessionID
	}
	entry, err := audit.NewDeviceAttachment(fact)
	if err != nil {
		return ErrUnavailable
	}
	if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
		return ErrUnavailable
	}
	return nil
}
