package devicemeta

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

func TestDeviceAttachmentLifecycleSizeLimitCountLimitAndAudit(t *testing.T) {
	t.Parallel()
	harness := startDeviceMetadataSchema(t)
	ctx := context.Background()
	operator := seedDeviceMetadataSession(ctx, t, harness, "operator")
	auditor := seedDeviceMetadataSession(ctx, t, harness, "auditor")
	deviceID := seedDeviceMetadataEndpoint(ctx, t, harness, operator.UserID)

	shippedLimits, err := adminapi.DeviceAttachmentLimitsV1()
	if err != nil {
		t.Fatalf("DeviceAttachmentLimitsV1() = %v", err)
	}
	if shippedLimits.MaximumAttachmentBytes == 0 || shippedLimits.MaximumAttachmentsPerDevice == 0 {
		t.Fatalf("unexpected shipped limits = %#v", shippedLimits)
	}

	const maxBytes = 16
	const maxPerDevice = 2
	service, err := NewService(harness.ApplicationPool(), Limits{
		PageItems:               10,
		CursorUTF8Bytes:         1024,
		ResponseBytes:           4096,
		CustodianLabelUTF8Bytes: 128,
		NoteBodyUTF8Bytes:       512,
		AttachmentBytes:         maxBytes,
		AttachmentsPerDevice:    maxPerDevice,
	})
	if err != nil {
		t.Fatalf("NewService() = %v", err)
	}

	payload := []byte("invoice-bytes-01")
	digest := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(digest[:])

	added, err := service.AddAttachment(ctx, operator, deviceID, AttachmentUpload{
		FileName:  " invoice.pdf ",
		MediaType: "Application/PDF; charset=binary",
		Content:   payload,
	})
	if err != nil {
		t.Fatalf("AddAttachment() = %v", err)
	}
	if added.FileName != "invoice.pdf" || added.MediaType != "application/pdf" || added.ByteSize != int64(len(payload)) || added.SHA256 != wantSHA {
		t.Fatalf("added attachment = %#v", added)
	}

	listed, err := service.ListAttachments(ctx, auditor, deviceID)
	if err != nil {
		t.Fatalf("ListAttachments(auditor) = %v", err)
	}
	if len(listed.Items) != 1 || listed.Items[0].ID != added.ID || listed.MaximumAttachmentBytes != maxBytes || listed.MaximumPerDevice != maxPerDevice {
		t.Fatalf("ListAttachments() = %#v", listed)
	}

	downloaded, err := service.ReadAttachment(ctx, auditor, deviceID, added.ID)
	if err != nil {
		t.Fatalf("ReadAttachment(auditor) = %v", err)
	}
	if !bytes.Equal(downloaded.Content, payload) || downloaded.FileName != "invoice.pdf" || downloaded.SHA256 != wantSHA {
		t.Fatalf("ReadAttachment() = %#v", downloaded.Attachment)
	}

	// Oversized file is rejected against the configured limit.
	if _, err := service.AddAttachment(ctx, operator, deviceID, AttachmentUpload{
		FileName:  "too-big.bin",
		MediaType: "application/octet-stream",
		Content:   bytes.Repeat([]byte("a"), maxBytes+1),
	}); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("oversized AddAttachment() error = %v, want ErrPayloadTooLarge", err)
	}

	// Invalid file names, media types, empty files and unprivileged writes fail closed.
	for _, bad := range []AttachmentUpload{
		{FileName: "", MediaType: "text/plain", Content: []byte("ok")},
		{FileName: "../secret", MediaType: "text/plain", Content: []byte("ok")},
		{FileName: "bad\nname", MediaType: "text/plain", Content: []byte("ok")},
		{FileName: "ok.txt", MediaType: "not-a-mime", Content: []byte("ok")},
		{FileName: "empty.txt", MediaType: "text/plain", Content: nil},
	} {
		if _, err := service.AddAttachment(ctx, operator, deviceID, bad); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("AddAttachment(%q, %q) error = %v, want ErrInvalidInput", bad.FileName, bad.MediaType, err)
		}
	}
	if _, err := service.AddAttachment(ctx, auditor, deviceID, AttachmentUpload{FileName: "x.txt", Content: []byte("x")}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("auditor AddAttachment() error = %v, want ErrForbidden", err)
	}

	// Fill up to per-device cap, then refuse the next attachment with ErrConflict.
	second, err := service.AddAttachment(ctx, operator, deviceID, AttachmentUpload{
		FileName: "second.txt",
		Content:  []byte("two"),
	})
	if err != nil {
		t.Fatalf("second AddAttachment() = %v", err)
	}
	if _, err := service.AddAttachment(ctx, operator, deviceID, AttachmentUpload{
		FileName: "third.txt",
		Content:  []byte("three"),
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("over-cap AddAttachment() error = %v, want ErrConflict", err)
	}

	if err := service.RemoveAttachment(ctx, auditor, deviceID, second.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("auditor RemoveAttachment() error = %v, want ErrForbidden", err)
	}
	if err := service.RemoveAttachment(ctx, operator, deviceID, second.ID); err != nil {
		t.Fatalf("RemoveAttachment() = %v", err)
	}
	if err := service.RemoveAttachment(ctx, operator, deviceID, second.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("repeated RemoveAttachment() error = %v, want ErrNotFound", err)
	}
	if _, err := service.ReadAttachment(ctx, auditor, deviceID, second.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ReadAttachment(removed) error = %v, want ErrNotFound", err)
	}
	if _, err := service.ListAttachments(ctx, auditor, uuid.NewString()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ListAttachments(unknown device) error = %v, want ErrNotFound", err)
	}

	// Audit log contains added and removed events with id/size/sha256 only, never file names.
	rows, err := harness.ApplicationPool().Query(ctx, `SELECT event_type, subject_id::text, data::text
FROM audit_events
WHERE event_type IN ('device.attachment.added', 'device.attachment.removed')
ORDER BY occurred_at, id`)
	if err != nil {
		t.Fatalf("query audit_events: %v", err)
	}
	defer rows.Close()
	type auditRow struct {
		Event   string
		Subject string
		Data    string
	}
	var events []auditRow
	for rows.Next() {
		var row auditRow
		if err := rows.Scan(&row.Event, &row.Subject, &row.Data); err != nil {
			t.Fatalf("scan audit_events: %v", err)
		}
		events = append(events, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows audit_events: %v", err)
	}
	if len(events) != 3 {
		t.Fatalf("attachment audit events = %d, want 3: %#v", len(events), events)
	}
	for _, ev := range events {
		if ev.Subject != deviceID {
			t.Fatalf("audit subject = %q, want %q", ev.Subject, deviceID)
		}
		if strings.Contains(ev.Data, "invoice.pdf") || strings.Contains(ev.Data, "second.txt") || strings.Contains(ev.Data, "invoice-bytes") {
			t.Fatalf("audit payload leaked attachment name or bytes: %s", ev.Data)
		}
	}
	if events[0].Event != "device.attachment.added" || events[1].Event != "device.attachment.added" || events[2].Event != "device.attachment.removed" {
		t.Fatalf("unexpected audit sequence: %#v", events)
	}
	if !strings.Contains(events[0].Data, wantSHA) || !strings.Contains(events[0].Data, added.ID) {
		t.Fatalf("first audit payload missing id/sha256: %s", events[0].Data)
	}
}
