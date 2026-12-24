package layerread

import (
	"bytes"
	"testing"
)

func TestGroupOverlapLimitsStrictReader(t *testing.T) {
	limits, err := GroupOverlapLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if limits != (GroupOverlapLimits{Groups: 10, Members: 50, Bodies: 512, BodyBytes: 16777216}) {
		t.Fatalf("limits = %+v", limits)
	}
	source := groupOverlapLimitsJSON
	replace := func(old, with string) []byte {
		out := bytes.Replace(source, []byte(old), []byte(with), 1)
		if bytes.Equal(out, source) {
			t.Fatalf("%s is not in the limits file", old)
		}
		return out
	}
	for name, raw := range map[string][]byte{
		"version":  replace(`"formatVersion": 1`, `"formatVersion": 2`),
		"unknown":  replace(`"bodies"`, `"unknown"`),
		"zero":     replace(`"groups": 10`, `"groups": 0`),
		"negative": replace(`"members": 50`, `"members": -1`),
		"null":     replace(`"bodyBytes": 16777216`, `"bodyBytes": null`),
		"missing":  replace("\"groups\": 10,\n", ""),
		"trailing": append(append([]byte{}, source...), []byte(`{}`)...),
	} {
		if _, err := parseGroupOverlapLimits(raw); err == nil {
			t.Errorf("%s: invalid limits admitted", name)
		}
	}
}
