package devicename

import (
	"strings"
	"testing"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

func TestRenderExpandsOnlyTheFourVariablesAndTreatsValuesAsData(t *testing.T) {
	facts := Facts{Serial: "TESTSERIAL", Model: "TESTMODEL", AssetTag: `Lab <42>`, AssignedUser: `Test & {{SERIAL}}`}
	got, ok := Render(`{{MODEL}}-{{SERIAL}} {{ASSET_TAG}} {{ASSIGNED_USER}}`, facts)
	if !ok || got != `TESTMODEL-TESTSERIAL Lab <42> Test & {{SERIAL}}` {
		t.Fatalf("rendered name = %q, ok=%t", got, ok)
	}
	limits, err := adminapi.MDMSettingsLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		template string
		facts    Facts
	}{
		{`{{UNKNOWN}}`, facts},
		{`{{SERIAL`, facts},
		{`{{SERIAL}}`, Facts{}},
		{`{{SERIAL}}`, Facts{Serial: "line\nbreak"}},
		// #nosec G115 -- the limits reader bounds all values below MaxInt.
		{`x{{SERIAL}}`, Facts{Serial: strings.Repeat("a", int(limits.DeviceNameUTF8Bytes))}},
	} {
		if got, ok := Render(tc.template, tc.facts); ok || got != "" {
			t.Errorf("unsafe or unresolved template %q produced a name", tc.template)
		}
	}
}
