package devicemessage

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	wire "github.com/m7kni/brewmdm-protocol/go/companionnotices"
)

func TestNoticeWireKeepsEarliestOSPrefixAndMarksItIncomplete(t *testing.T) {
	t.Parallel()
	const first = "27.1"
	for _, tc := range []struct {
		name string
		rows []OSUpdate
		want int
	}{
		{
			name: "byte cap cannot skip a wide intervening version",
			rows: []OSUpdate{
				{TargetOSVersion: first, DeadlineLocal: "2026-12-10T10:00:00"},
				{TargetOSVersion: strings.Repeat("9", wire.CompanionNoticesV1ResponseBytes), DeadlineLocal: "2026-12-10T11:00:00"},
				{TargetOSVersion: "27.3", DeadlineLocal: "2026-12-10T12:00:00"},
			},
			want: 1,
		},
		{
			name: "row cap",
			rows: func() []OSUpdate {
				var out []OSUpdate
				for i := 1; i <= wire.CompanionNoticesV1DeviceChanges+1; i++ {
					out = append(out, OSUpdate{TargetOSVersion: fmt.Sprintf("27.%d", i), DeadlineLocal: "2026-12-10T10:00:00"})
				}
				return out
			}(),
			want: wire.CompanionNoticesV1DeviceChanges,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := encodeQuerySuccess(Notices{Messages: []DeviceMessage{}, PendingChanges: PendingChanges{
				OSUpdateState: OSUpdatesKnown, OSUpdates: tc.rows, Operations: []Operation{},
			}})
			if err != nil {
				t.Fatal(err)
			}
			packet, err := wire.DecodeQueryResponseV1(raw)
			if err != nil || packet.PendingChanges.OSUpdateState != wire.CompanionNoticesOSUpdateStateV1Unknown || len(packet.PendingChanges.OSUpdates) != tc.want {
				t.Fatalf("expected valid incomplete OS prefix of length %d: %v", tc.want, err)
			}
			for i, row := range packet.PendingChanges.OSUpdates {
				if row.TargetOSVersion != tc.rows[i].TargetOSVersion || row.DeadlineLocal != tc.rows[i].DeadlineLocal {
					t.Fatalf("row %d is not in original order: %+v", i, row)
				}
			}
		})
	}
}

func TestNoticeWireEncodesNilSlicesAsEmptyArraysAndValidatesReceipts(t *testing.T) {
	t.Parallel()
	raw, err := encodeQuerySuccess(Notices{PendingChanges: PendingChanges{OSUpdateState: OSUpdatesNotEnrolled}})
	if err != nil {
		t.Fatalf("encode empty notices: %v", err)
	}
	packet, err := wire.DecodeQueryResponseV1(raw)
	if err != nil || len(packet.Messages) != 0 || len(packet.PendingChanges.OSUpdates) != 0 || len(packet.PendingChanges.Operations) != 0 {
		t.Fatalf("decoded empty notices = %+v, %v", packet, err)
	}
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	later := now.Add(time.Minute)
	id := uuid.NewString()
	receiptRaw, err := encodeReceiptSuccess(Receipt{MessageID: id, DisplayedAt: now, AcknowledgedAt: &later})
	if err != nil {
		t.Fatalf("encode receipt: %v", err)
	}
	decoded, err := wire.DecodeReceiptResponseV1(receiptRaw)
	if err != nil || decoded.Receipt.MessageID != id || decoded.Receipt.AcknowledgedAt == nil {
		t.Fatalf("decoded receipt = %+v, %v", decoded, err)
	}
	earlier := now.Add(-time.Minute)
	if _, err := encodeReceiptSuccess(Receipt{MessageID: id, DisplayedAt: now, AcknowledgedAt: &earlier}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("out-of-order receipt error = %v, want ErrUnavailable", err)
	}
}
