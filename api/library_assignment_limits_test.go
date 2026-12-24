package adminapi

import (
	"bytes"
	"testing"
)

func TestLibraryAssignmentLimitsStrictReader(t *testing.T) {
	limits, err := LibraryAssignmentLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if limits.GroupsPerAsset != 64 || limits.SavedCheckGroups != 32 || limits.AssignmentRows != 2000 || limits.CountedAssets != 2000 || limits.RequestBytes != 65536 || limits.AdamIDBytes != 256 || limits.PricingParamBytes != 256 || limits.RemovalTargets != 10000 {
		t.Fatalf("limits = %+v", limits)
	}
	source := libraryAssignmentLimitsJSON
	for name, raw := range map[string][]byte{
		"version": bytes.Replace(source, []byte(`"formatVersion": 1`), []byte(`"formatVersion": 2`), 1),
		"unknown": bytes.Replace(source, []byte(`"countedAssets"`), []byte(`"unknown"`), 1),
		"zero":    bytes.Replace(source, []byte(`"groupsPerAsset": 64`), []byte(`"groupsPerAsset": 0`), 1),
		"null":    bytes.Replace(source, []byte(`"groupsPerAsset": 64`), []byte(`"groupsPerAsset": null`), 1),
		"missing": bytes.Replace(source, []byte(`,
  "savedCheckGroups": 32`), nil, 1),
		"asset over rows": bytes.Replace(source, []byte(`"groupsPerAsset": 64`), []byte(`"groupsPerAsset": 3000`), 1),
		"body too small":  bytes.Replace(source, []byte(`"requestBytes": 65536`), []byte(`"requestBytes": 1024`), 1),
		"adam zero":       bytes.Replace(source, []byte(`"adamIdBytes": 256`), []byte(`"adamIdBytes": 0`), 1),
		"pricing missing": bytes.Replace(source, []byte(`  "pricingParamBytes": 256,
`), nil, 1),
		"trailing": append(append([]byte{}, source...), []byte(`{}`)...),
	} {
		if _, err := parseLibraryAssignmentLimits(raw); err == nil {
			t.Errorf("%s: invalid limits admitted", name)
		}
	}
}
