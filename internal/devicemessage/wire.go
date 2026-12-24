package devicemessage

import (
	"encoding/json"

	wire "github.com/m7kni/brewmdm-protocol/go/companionnotices"
)

type noticePacket struct {
	SchemaVersion uint64 `json:"schemaVersion"`
	Notices
}

// Reserve the complete message and operation lists. If space runs out, keep
// only an earliest prefix of OS deadlines and mark the projection incomplete.
func encodeQuerySuccess(notices Notices) ([]byte, error) {
	const maximum = wire.CompanionNoticesV1ResponseBytes
	if notices.Messages == nil {
		notices.Messages = []DeviceMessage{}
	}
	if notices.PendingChanges.Operations == nil {
		notices.PendingChanges.Operations = []Operation{}
	}
	updates := notices.PendingChanges.OSUpdates
	if updates == nil {
		updates = []OSUpdate{}
	}
	notices.PendingChanges.OSUpdates = updates[:0]
	packet := noticePacket{wire.CompanionNoticesV1FormatVersion, notices}
	empty, err := json.Marshal(packet)
	if err != nil || len(empty) > maximum {
		return nil, ErrUnavailable
	}
	count := min(len(updates), wire.CompanionNoticesV1DeviceChanges)
	sizes := make([]int, 1, count+1)
	sizes[0] = len(empty)
	for _, update := range updates[:count] {
		used := sizes[len(sizes)-1]
		if len(update.TargetOSVersion) > maximum-used || update.TargetBuildVersion != nil && len(*update.TargetBuildVersion) > maximum-used {
			break
		}
		row, err := json.Marshal(update)
		if err != nil {
			return nil, ErrUnavailable
		}
		used += len(row)
		if len(sizes) > 1 {
			used++ // comma between array entries
		}
		if used > maximum {
			break
		}
		sizes = append(sizes, used)
	}
	kept := len(sizes) - 1
	if kept != len(updates) {
		extra := len(OSUpdatesUnknown) - len(packet.PendingChanges.OSUpdateState)
		packet.PendingChanges.OSUpdateState = OSUpdatesUnknown
		for kept > 0 && sizes[kept]+extra > maximum {
			kept--
		}
	}
	packet.PendingChanges.OSUpdates = updates[:kept]
	raw, err := json.Marshal(packet)
	if err != nil {
		return nil, ErrUnavailable
	}
	if _, err := wire.DecodeQueryResponseV1(raw); err != nil {
		return nil, ErrUnavailable
	}
	return raw, nil
}

func encodeReceiptSuccess(receipt Receipt) ([]byte, error) {
	raw, err := json.Marshal(struct {
		SchemaVersion uint64  `json:"schemaVersion"`
		Receipt       Receipt `json:"receipt"`
	}{wire.CompanionNoticesV1FormatVersion, receipt})
	if err != nil {
		return nil, ErrUnavailable
	}
	if _, err := wire.DecodeReceiptResponseV1(raw); err != nil {
		return nil, ErrUnavailable
	}
	return raw, nil
}
