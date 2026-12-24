package adminapi

import (
	"bytes"
	"testing"
)

func TestManagedScriptLimitsStrictReader(t *testing.T) {
	limits, err := ManagedScriptLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if limits.Protocol.BodyBytes != 65536 || limits.Protocol.TimeoutMillisecondsMaximum != 3600000 || limits.Protocol.OutputBytesPerStreamMaximum != 16384 ||
		limits.Protocol.IntervalSecondsMinimum != 300 || limits.Protocol.ResultIngressBytes != 262144 {
		t.Fatalf("protocol limits = %+v", limits.Protocol)
	}
	source := managedScriptLimitsJSON
	for name, raw := range map[string][]byte{
		"version":    bytes.Replace(source, []byte(`"formatVersion": 1`), []byte(`"formatVersion": 2`), 1),
		"unknown":    bytes.Replace(source, []byte(`"pageSize"`), []byte(`"unknown"`), 1),
		"zero":       bytes.Replace(source, []byte(`"parameters": 32`), []byte(`"parameters": 0`), 1),
		"null":       bytes.Replace(source, []byte(`"parameters": 32`), []byte(`"parameters": null`), 1),
		"small body": bytes.Replace(source, []byte(`"requestBytes": 786432`), []byte(`"requestBytes": 4096`), 1),
		"interval":   bytes.Replace(source, []byte(`"intervalSecondsMinimum": 300`), []byte(`"intervalSecondsMinimum": 40000000`), 1),
		"missing":    bytes.Replace(source, []byte(`"signalMaximum": 127`), []byte(`"signalMaximumX": 127`), 1),
		"trailing":   append(append([]byte{}, source...), []byte(`{}`)...),
	} {
		if _, err := parseManagedScriptLimits(raw); err == nil {
			t.Errorf("%s: invalid limits admitted", name)
		}
	}
}
