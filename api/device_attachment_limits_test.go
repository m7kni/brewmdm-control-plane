package adminapi

import (
	"strings"
	"testing"
)

func TestDeviceAttachmentLimitsAreReadStrictly(t *testing.T) {
	t.Parallel()
	limits, err := DeviceAttachmentLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if limits.MaximumAttachmentBytes != 10485760 || limits.MaximumAttachmentsPerDevice != 50 {
		t.Fatalf("limits = %#v, want 10485760 bytes and 50 attachments", limits)
	}
	source := string(deviceAttachmentLimitsJSON)
	for name, raw := range map[string]string{
		"zero bytes":     strings.Replace(source, `"maximumAttachmentBytes": 10485760`, `"maximumAttachmentBytes": 0`, 1),
		"overflow bytes": strings.Replace(source, `"maximumAttachmentBytes": 10485760`, `"maximumAttachmentBytes": 2147483648`, 1),
		"zero items":     strings.Replace(source, `"maximumAttachmentsPerDevice": 50`, `"maximumAttachmentsPerDevice": 0`, 1),
		"missing member": strings.Replace(source, "  \"maximumAttachmentsPerDevice\": 50\n", "", 1),
		"unknown member": strings.Replace(source, "{", `{"unknown": 1,`, 1),
		"duplicate":      strings.Replace(source, "{", `{"formatVersion": 1,`, 1),
		"version":        strings.Replace(source, `"formatVersion": 1`, `"formatVersion": 2`, 1),
		"trailing":       source + "{}",
	} {
		if raw == source {
			t.Fatalf("%s: the fixture did not change", name)
		}
		if _, err := parseDeviceAttachmentLimits([]byte(raw)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
