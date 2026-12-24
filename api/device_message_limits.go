package adminapi

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
)

//go:embed device-message-limits.v1.json
var deviceMessageLimitsJSON []byte

// DeviceMessageLimits bound the messages an Owner sends to the companion app and
// what one device reads back. The companion protocol sets message expiry.
type DeviceMessageLimits struct {
	TitleMaximumCharacters        int
	BodyMaximumCharacters         int
	DeadlineTextMaximumCharacters int
	// MaximumRecipients bounds the devices one message is sent to.
	MaximumRecipients int
	// DeviceMessages and DeviceChanges bound what one device reads at a time.
	DeviceMessages int
	DeviceChanges  int
	// LocalUsersPerDevice bounds the local users one device may report for one
	// message.
	LocalUsersPerDevice int
}

// DeviceMessageLimitsV1 reads the embedded limits strictly.
func DeviceMessageLimitsV1() (DeviceMessageLimits, error) {
	return parseDeviceMessageLimits(deviceMessageLimitsJSON)
}

func parseDeviceMessageLimits(raw []byte) (DeviceMessageLimits, error) {
	invalid := errors.New("invalid device message limits")
	if duplicateJSONKeys(raw) {
		return DeviceMessageLimits{}, invalid
	}
	var document struct {
		FormatVersion                 int `json:"formatVersion"`
		TitleMaximumCharacters        int `json:"titleMaximumCharacters"`
		BodyMaximumCharacters         int `json:"bodyMaximumCharacters"`
		DeadlineTextMaximumCharacters int `json:"deadlineTextMaximumCharacters"`
		MaximumRecipients             int `json:"maximumRecipients"`
		DeviceMessages                int `json:"deviceMessages"`
		DeviceChanges                 int `json:"deviceChanges"`
		LocalUsersPerDevice           int `json:"localUsersPerDevice"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&document) != nil || decoder.Decode(&struct{}{}) != io.EOF || document.FormatVersion != 1 {
		return DeviceMessageLimits{}, invalid
	}
	for _, bound := range []int{document.TitleMaximumCharacters, document.BodyMaximumCharacters, document.DeadlineTextMaximumCharacters, document.MaximumRecipients, document.DeviceMessages, document.DeviceChanges, document.LocalUsersPerDevice} {
		if bound < 1 {
			return DeviceMessageLimits{}, invalid
		}
	}
	return DeviceMessageLimits{
		TitleMaximumCharacters:        document.TitleMaximumCharacters,
		BodyMaximumCharacters:         document.BodyMaximumCharacters,
		DeadlineTextMaximumCharacters: document.DeadlineTextMaximumCharacters,
		MaximumRecipients:             document.MaximumRecipients,
		DeviceMessages:                document.DeviceMessages,
		DeviceChanges:                 document.DeviceChanges,
		LocalUsersPerDevice:           document.LocalUsersPerDevice,
	}, nil
}
