package declarative

import "testing"

func TestProjectStatusReportFullAndIncrementalSemantics(t *testing.T) {
	t.Parallel()
	projection, err := ProjectStatusReport([]byte(`{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.test"]}}},"management.declarations":{"configurations":[{"identifier":"com.example.configuration","server-token":"one","active":true,"valid":"valid"}]}},"Errors":[],"FullReport":true}`))
	if err != nil || !projection.FullReport || len(projection.Facts) != 2 {
		t.Fatalf("projection=%#v err=%v", projection, err)
	}
	capabilities, ok := projection.CapabilityFact()
	if !ok || len(capabilities) == 0 {
		t.Fatalf("capabilities=%q ok=%t", capabilities, ok)
	}
}

func TestProjectStatusReportRemovalSentinelDeletesOnlyNamedPath(t *testing.T) {
	t.Parallel()
	projection, err := ProjectStatusReport([]byte(`{"StatusItems":{"package":{"list":[{"identifier":"com.example.removed","_removed":true},{"identifier":"com.example.kept","version":"1"}]}},"Errors":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(projection.Facts) != 1 || projection.Facts[0].Path != "package.list[com.example.kept]" {
		t.Fatalf("facts=%#v", projection.Facts)
	}
	if len(projection.DeletedPaths) != 1 || projection.DeletedPaths[0] != "package.list[com.example.removed]" {
		t.Fatalf("deletes=%#v", projection.DeletedPaths)
	}
}

func TestProjectStatusReportDropsNonBooleanRemovalAtItsNamedPath(t *testing.T) {
	t.Parallel()
	projection, err := ProjectStatusReport([]byte(`{"StatusItems":{"package.list":[{"identifier":"com.example.null","_removed":null}]},"Errors":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(projection.Facts) != 0 || projection.DroppedTally != 1 || len(projection.DeletedPaths) != 1 || projection.DeletedPaths[0] != "package.list[com.example.null]" {
		t.Fatalf("projection=%#v", projection)
	}
}

func TestProjectStatusReportAcceptsFlatAndNestedStatusItemKeys(t *testing.T) {
	t.Parallel()
	flat, err := ProjectStatusReport([]byte(`{"StatusItems":{"management.declarations":{"configurations":[]}},"Errors":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	nested, err := ProjectStatusReport([]byte(`{"StatusItems":{"management":{"declarations":{"configurations":[]}}},"Errors":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(flat.Facts) != 1 || len(nested.Facts) != 1 || flat.Facts[0].Path != nested.Facts[0].Path || string(flat.Facts[0].Value) != string(nested.Facts[0].Value) {
		t.Fatalf("flat=%#v nested=%#v", flat, nested)
	}
}
func TestProjectEnhancedLoggingEligibilityOnlyProjectsBooleans(t *testing.T) {
	t.Parallel()
	const name = "enhanced-logging.noninteractive-eligibility"
	cases := []struct {
		label, items, want string
	}{
		{"true flat", `{"enhanced-logging.noninteractive-eligibility":true}`, "true"},
		{"false nested", `{"enhanced-logging":{"noninteractive-eligibility":false}}`, "false"},
		{"string", `{"enhanced-logging.noninteractive-eligibility":"synthetic-marker"}`, ""},
		{"object", `{"enhanced-logging":{"noninteractive-eligibility":{"member":"synthetic-marker"}}}`, ""},
		{"null", `{"enhanced-logging.noninteractive-eligibility":null}`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			projection, err := ProjectStatusReport([]byte(`{"StatusItems":` + tc.items + `,"Errors":[]}`))
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "" {
				if len(projection.Facts) != 0 || len(projection.Items) != 0 || projection.DroppedTally != 1 || len(projection.DeletedPaths) != 1 || projection.DeletedPaths[0] != name {
					t.Fatal("malformed eligibility must withdraw the fact without projecting the value")
				}
			} else if len(projection.Facts) != 1 || projection.Facts[0].Path != name || string(projection.Facts[0].Value) != tc.want {
				t.Fatalf("expected one %s boolean fact", tc.want)
			}
		})
	}
}

func TestProjectStatusReportDropsUnknownSubtreeWithoutGuessingAPath(t *testing.T) {
	t.Parallel()
	projection, err := ProjectStatusReport([]byte(`{"StatusItems":{"unknown":{"child":"value"}},"Errors":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(projection.Facts) != 0 || projection.UnknownTally != 1 {
		t.Fatalf("projection=%#v", projection)
	}
}
func TestProjectStatusReportFindsGeneratedIncrementalArrayItems(t *testing.T) {
	t.Parallel()
	items := statusItems()
	if len(items.incremental) != 16 {
		t.Fatalf("incremental items=%d want=16", len(items.incremental))
	}
	for _, name := range []string{"package.list", "mdm.app", "security.certificate.list", "services.background-task"} {
		if !items.incremental[name] {
			t.Fatalf("missing generated incremental item %s", name)
		}
	}
}
