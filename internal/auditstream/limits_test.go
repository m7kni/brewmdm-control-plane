package auditstream

import "testing"

func TestEmbeddedLimitsAreValid(t *testing.T) {
	limits, err := LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if limits.MinimumSecretBytes < 16 || limits.IsolateAfterRefusals < 1 || limits.SkipAfterRefusals < 1 {
		t.Fatalf("limits %+v", limits)
	}
}

func TestLimitsParserRefusesMalformedFiles(t *testing.T) {
	for name, raw := range map[string]string{
		"unknown member":  `{"formatVersion":1,"minimumSecretBytes":16,"isolateAfterRefusals":5,"skipAfterRefusals":10,"x":1}`,
		"missing member":  `{"formatVersion":1,"minimumSecretBytes":16,"isolateAfterRefusals":5}`,
		"repeated member": `{"formatVersion":1,"formatVersion":1,"minimumSecretBytes":16,"isolateAfterRefusals":5,"skipAfterRefusals":10}`,
		"wrong version":   `{"formatVersion":2,"minimumSecretBytes":16,"isolateAfterRefusals":5,"skipAfterRefusals":10}`,
		"short secret":    `{"formatVersion":1,"minimumSecretBytes":4,"isolateAfterRefusals":5,"skipAfterRefusals":10}`,
		"trailing data":   `{"formatVersion":1,"minimumSecretBytes":16,"isolateAfterRefusals":5,"skipAfterRefusals":10} {}`,
		"string number":   `{"formatVersion":1,"minimumSecretBytes":"16","isolateAfterRefusals":5,"skipAfterRefusals":10}`,
	} {
		if _, err := parseLimits([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
