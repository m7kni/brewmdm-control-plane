package adminapi

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"math"
	"sync"
)

//go:embed device-attachment-limits.v1.json
var deviceAttachmentLimitsJSON []byte

// DeviceAttachmentLimits bound the files attached to a device record (#2943).
// device-attachment-limits.v1.json is their only source.
type DeviceAttachmentLimits struct {
	MaximumAttachmentBytes      uint64
	MaximumAttachmentsPerDevice uint64
}

var deviceAttachmentLimitsOnce = sync.OnceValues(func() (DeviceAttachmentLimits, error) {
	return parseDeviceAttachmentLimits(deviceAttachmentLimitsJSON)
})

// DeviceAttachmentLimitsV1 reads the embedded limits strictly.
func DeviceAttachmentLimitsV1() (DeviceAttachmentLimits, error) {
	return deviceAttachmentLimitsOnce()
}

func parseDeviceAttachmentLimits(raw []byte) (DeviceAttachmentLimits, error) {
	invalid := errors.New("invalid device attachment limits")
	if duplicateJSONKeys(raw) {
		return DeviceAttachmentLimits{}, invalid
	}
	var document struct {
		FormatVersion               uint64 `json:"formatVersion"`
		MaximumAttachmentBytes      uint64 `json:"maximumAttachmentBytes"`
		MaximumAttachmentsPerDevice uint64 `json:"maximumAttachmentsPerDevice"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&document) != nil || decoder.Decode(&struct{}{}) != io.EOF || document.FormatVersion != 1 {
		return DeviceAttachmentLimits{}, invalid
	}
	if document.MaximumAttachmentBytes == 0 || document.MaximumAttachmentBytes >= uint64(math.MaxInt32) ||
		document.MaximumAttachmentsPerDevice == 0 || document.MaximumAttachmentsPerDevice > 1000 {
		return DeviceAttachmentLimits{}, invalid
	}
	return DeviceAttachmentLimits{
		MaximumAttachmentBytes:      document.MaximumAttachmentBytes,
		MaximumAttachmentsPerDevice: document.MaximumAttachmentsPerDevice,
	}, nil
}
