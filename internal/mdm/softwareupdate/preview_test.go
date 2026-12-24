package softwareupdate

import (
	"os"
	"reflect"
	"strconv"
	"testing"
	"time"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

func recordedCatalogue(t *testing.T) Catalogue {
	t.Helper()
	raw, err := os.ReadFile("testdata/gdmf-pmv-20260930.json")
	if err != nil {
		t.Fatal(err)
	}
	catalogue, err := ParseCatalogue(raw)
	if err != nil {
		t.Fatal(err)
	}
	return catalogue
}

const (
	laptopWorkload = "00000000-0000-4000-8000-0000000000a1"
	serverWorkload = "00000000-0000-4000-8000-0000000000a2"
	laptopSettings = "00000000-0000-4000-8000-0000000000b1"
	serverSettings = "00000000-0000-4000-8000-0000000000b2"
)

func previewPolicies() []PolicyInput {
	return []PolicyInput{
		{WorkloadID: laptopWorkload, Revision: "r1", DeclarationID: "d1", Identifier: "com.example.update.laptop", DeclarationType: EnforcementDeclarationType, Roles: []string{"laptop"}, Payload: []byte(`{"TargetOSVersion":"27.0.1","TargetLocalDateTime":"2026-10-20T09:00:00"}`)},
		{WorkloadID: serverWorkload, Revision: "r2", DeclarationID: "d2", Identifier: "com.example.update.server", DeclarationType: EnforcementDeclarationType, Roles: []string{"server"}, Payload: []byte(`{"TargetOSVersion":"27.0.1","TargetLocalDateTime":"2026-11-01T03:00:00"}`)},
		{WorkloadID: laptopSettings, Revision: "r3", DeclarationID: "d3", Identifier: "com.example.settings.laptop", DeclarationType: SettingsDeclarationType, Roles: []string{"laptop"}, Payload: []byte(`{"Notifications":true,"Deferrals":{"MajorPeriodInDays":1,"MinorPeriodInDays":1}}`)},
		{WorkloadID: serverSettings, Revision: "r4", DeclarationID: "d4", Identifier: "com.example.settings.server", DeclarationType: SettingsDeclarationType, Roles: []string{"server"}, Payload: []byte(`{"Notifications":false,"Deferrals":{"MajorPeriodInDays":10,"MinorPeriodInDays":10}}`)},
	}
}
func updateFacts(version, build, device string) *DeviceUpdateFacts {
	values := map[string]any{"device.operating-system.version": version, "device.operating-system.build-version": build}
	if device != "" {
		values["softwareupdate.device-id"] = device
	}
	facts := reportedFacts(values)
	return &facts
}
func refs(workloads ...string) []PolicyRef {
	result := []PolicyRef{}
	for _, workload := range workloads {
		result = append(result, PolicyRef{WorkloadID: workload})
	}
	return result
}
func yes() *bool { v := true; return &v }
func no() *bool  { v := false; return &v }

func previewInput(t *testing.T, devices ...DeviceInput) PreviewInput {
	t.Helper()
	catalogue := recordedCatalogue(t)
	limits, err := adminapi.CohortLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	factsMaxAge, err := time.ParseDuration(strconv.FormatUint(limits.FactsMaxAgeSeconds, 10) + "s")
	if err != nil {
		t.Fatal(err)
	}
	fetched := time.Date(2026, 9, 30, 11, 0, 0, 0, time.UTC)
	return PreviewInput{CatalogueCurrent: yes(), BootstrapFactsMaxAge: factsMaxAge, Now: time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC), Catalogue: &catalogue, CatalogueFetchedAt: &fetched, Policies: previewPolicies(), Devices: devices, Complete: true}
}
func deviceByID(t *testing.T, preview Preview, id string) DeviceView {
	t.Helper()
	for _, device := range preview.Devices {
		if device.ID == id {
			return device
		}
	}
	t.Fatalf("device %s missing from preview", id)
	return DeviceView{}
}
func roleByName(t *testing.T, preview Preview, name string) RoleView {
	t.Helper()
	for _, role := range preview.Roles {
		if role.Role == name {
			return role
		}
	}
	t.Fatalf("role %s missing from preview", name)
	return RoleView{}
}

func TestPreviewReproducesDistinctLaptopAndServerPolicies(t *testing.T) {
	preview := BuildPreview(previewInput(t,
		DeviceInput{ID: "laptop-1", Name: "L1", Role: "laptop", Effective: refs(laptopWorkload, laptopSettings), Facts: updateFacts("26.6.2", "25G83", "J700AP"), BootstrapTokenRequired: yes(), BootstrapEscrowed: true},
		DeviceInput{ID: "server-1", Name: "S1", Role: "server", Effective: refs(serverWorkload, serverSettings), Facts: updateFacts("26.6.2", "25G83", "J700AP"), BootstrapTokenRequired: yes(), BootstrapEscrowed: true},
	))
	laptop, server := deviceByID(t, preview, "laptop-1"), deviceByID(t, preview, "server-1")
	if laptop.DelayDays == nil || *laptop.DelayDays != 1 || server.DelayDays == nil || *server.DelayDays != 10 {
		t.Fatalf("delay policies not distinct: laptop=%v server=%v", laptop.DelayDays, server.DelayDays)
	}
	if laptop.Deadline == nil || laptop.Deadline.LocalDateTime != "2026-10-20T09:00:00" || laptop.Deadline.Basis != "device-local" || server.Deadline == nil || server.Deadline.LocalDateTime != "2026-11-01T03:00:00" {
		t.Fatalf("local deadlines lost: %+v %+v", laptop.Deadline, server.Deadline)
	}
	if laptop.Notifications != "enabled" || server.Notifications != "suppressed" {
		t.Fatalf("notification behaviour: laptop=%s server=%s", laptop.Notifications, server.Notifications)
	}
	if laptop.Enforcement.State != "single" || server.Enforcement.State != "single" || len(server.Enforcement.Policies) != 1 || server.Enforcement.Policies[0].WorkloadID != serverWorkload {
		t.Fatalf("enforcement state: %+v %+v", laptop.Enforcement, server.Enforcement)
	}
	for _, device := range []DeviceView{laptop, server} {
		a := device.Applicability
		if a.State != "applicable" || a.TargetOSVersion == nil || *a.TargetOSVersion != "27.0.1" || len(a.CandidateBuilds) == 0 {
			t.Fatalf("%s applicability from the recorded catalogue: %+v", device.ID, a)
		}
		if device.OS.State != "reported" || device.OS.Version == nil || *device.OS.Version != "26.6.2" || device.OS.Build == nil || *device.OS.Build != "25G83" {
			t.Fatalf("%s os evidence: %+v", device.ID, device.OS)
		}
	}
	l, s := roleByName(t, preview, "laptop"), roleByName(t, preview, "server")
	if !reflect.DeepEqual(l.DelayDays, []int64{1}) || !reflect.DeepEqual(s.DelayDays, []int64{10}) || l.DeviceCount != 1 || s.DeviceCount != 1 {
		t.Fatalf("role summaries: %+v %+v", l, s)
	}
	if !reflect.DeepEqual(l.Deadlines, []string{"2026-10-20T09:00:00"}) || !reflect.DeepEqual(s.Deadlines, []string{"2026-11-01T03:00:00"}) {
		t.Fatalf("role deadlines: %+v %+v", l.Deadlines, s.Deadlines)
	}
	if l.NotificationsEnabled != 1 || s.NotificationsSuppressed != 1 {
		t.Fatalf("role notification counts: %+v %+v", l, s)
	}
	counts := map[string]int{}
	for _, policy := range preview.Policies {
		counts[policy.WorkloadID] = policy.DeviceCount
		if !policy.Valid {
			t.Fatalf("policy %s unexpectedly invalid", policy.WorkloadID)
		}
	}
	if counts[laptopWorkload] != 1 || counts[serverSettings] != 1 {
		t.Fatalf("policy device counts: %+v", counts)
	}
	if preview.Catalogue.State != "current" || preview.Catalogue.FetchedAt == nil || !preview.Complete {
		t.Fatalf("catalogue/complete: %+v %v", preview.Catalogue, preview.Complete)
	}
}

func TestPreviewApplicabilityNeverInventsEligibility(t *testing.T) {
	cases := []struct {
		name   string
		facts  *DeviceUpdateFacts
		mutate func(*PreviewInput)
		state  string
	}{
		{"no facts at all", nil, nil, "unknown"},
		{"missing software update device id", updateFacts("26.6.2", "25G83", ""), nil, "unknown"},
		{"device not in the catalogue for the target", updateFacts("26.6.2", "25G83", "NOT-A-BOARD"), nil, "not-applicable"},
		{"already newer", updateFacts("27.1", "26B1", "J700AP"), nil, "already-newer"},
		{"already compliant", updateFacts("27.0.1", "26A434", "J700AP"), nil, "compliant"},
		{"catalogue unavailable", updateFacts("26.6.2", "25G83", "J700AP"), func(in *PreviewInput) { in.Catalogue = nil }, "unknown"},
	}
	for _, test := range cases {
		input := previewInput(t, DeviceInput{ID: "d", Role: "laptop", Effective: refs(laptopWorkload), Facts: test.facts})
		if test.mutate != nil {
			test.mutate(&input)
		}
		got := deviceByID(t, BuildPreview(input), "d").Applicability
		if got.State != test.state {
			t.Fatalf("%s: state %q (%s), want %q", test.name, got.State, got.Reason, test.state)
		}
		if got.State == "unknown" && got.Reason == "" {
			t.Fatalf("%s: unknown without a reason", test.name)
		}
		if got.State != "applicable" && len(got.CandidateBuilds) != 0 {
			t.Fatalf("%s: candidate builds on a non-applicable device: %+v", test.name, got)
		}
	}
	input := previewInput(t, DeviceInput{ID: "d", Role: "laptop", Effective: refs(laptopSettings), Facts: updateFacts("26.6.2", "25G83", "J700AP")})
	if got := deviceByID(t, BuildPreview(input), "d"); got.Applicability.State != "no-enforcement" || got.Deadline != nil || got.Enforcement.State != "none" {
		t.Fatalf("a settings-only device has no enforcement: %+v", got)
	}
}

func TestBootstrapReadinessStatesAreNeverReadyWithoutEvidence(t *testing.T) {
	observed := time.Date(2026, 9, 30, 10, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name     string
		required *bool
		escrowed bool
		state    string
		blocks   bool
	}{
		{"fact absent", nil, false, "unknown", true},
		{"fact absent but escrow present", nil, true, "unknown", true},
		{"not required", no(), false, "not-required", false},
		{"required and escrowed", yes(), true, "escrowed", false},
		{"required and missing", yes(), false, "missing", true},
	} {
		input := previewInput(t, DeviceInput{ID: "d", Role: "laptop", Effective: refs(laptopWorkload), Facts: updateFacts("26.6.2", "25G83", "J700AP"), BootstrapTokenRequired: test.required, BootstrapFactObservedAt: &observed, BootstrapEscrowed: test.escrowed})
		got := deviceByID(t, BuildPreview(input), "d").BootstrapToken
		if got.State != test.state || got.BlocksEnforcement != test.blocks || got.EscrowValidity != "unverified" || got.Escrowed != test.escrowed {
			t.Fatalf("%s: %+v", test.name, got)
		}
	}
	input := previewInput(t,
		DeviceInput{ID: "a", Role: "laptop", Effective: refs(laptopWorkload), BootstrapTokenRequired: yes(), BootstrapFactObservedAt: &observed, BootstrapEscrowed: false},
		DeviceInput{ID: "b", Role: "laptop", Effective: refs(laptopWorkload)},
		DeviceInput{ID: "c", Role: "laptop", Effective: refs(laptopWorkload), BootstrapTokenRequired: no(), BootstrapFactObservedAt: &observed},
	)
	got := roleByName(t, BuildPreview(input), "laptop").Bootstrap
	if got.Missing != 1 || got.Unknown != 1 || got.NotRequired != 1 || got.Escrowed != 0 {
		t.Fatalf("role bootstrap counts: %+v", got)
	}
}

func TestPreviewSurfacesTwoEnforcementsAndUnknownRole(t *testing.T) {
	input := previewInput(t,
		DeviceInput{ID: "both", Role: "laptop", Effective: refs(laptopWorkload, serverWorkload), Facts: updateFacts("26.6.2", "25G83", "J700AP")},
		DeviceInput{ID: "mystery", Role: "", Effective: nil},
	)
	preview := BuildPreview(input)
	both := deviceByID(t, preview, "both")
	if both.Enforcement.State != "conflict" || len(both.Enforcement.Policies) != 2 || both.Deadline != nil || both.Applicability.State != "unknown" {
		t.Fatalf("two enforcements must read as a conflict, not a deadline: %+v", both)
	}
	if roleByName(t, preview, "laptop").EnforcementConflicts != 1 {
		t.Fatalf("role conflict count: %+v", roleByName(t, preview, "laptop"))
	}
	mystery := deviceByID(t, preview, "mystery")
	if mystery.Role != "unknown" || mystery.Enforcement.State != "none" || mystery.Notifications != "unspecified" || mystery.BootstrapToken.State != "unknown" || mystery.OS.State != "unknown" {
		t.Fatalf("a device with no evidence must show unknown: %+v", mystery)
	}
	if roleByName(t, preview, "unknown").DeviceCount != 1 {
		t.Fatal("unknown role bucket missing")
	}
}

func TestPreviewMarksInvalidPoliciesAndTruncation(t *testing.T) {
	input := previewInput(t, DeviceInput{ID: "d", Role: "laptop", Effective: refs("bad"), Facts: updateFacts("26.6.2", "25G83", "J700AP")})
	input.Policies = append(input.Policies, PolicyInput{WorkloadID: "bad", Revision: "r9", DeclarationType: EnforcementDeclarationType, Payload: []byte(`{"TargetOSVersion":"27.1"}`)})
	input.Complete = false
	preview := BuildPreview(input)
	if preview.Complete {
		t.Fatal("truncated preview claimed complete")
	}
	for _, policy := range preview.Policies {
		if policy.WorkloadID == "bad" && (policy.Valid || policy.Enforcement != nil) {
			t.Fatalf("invalid payload presented as a policy: %+v", policy)
		}
	}
	if got := deviceByID(t, preview, "d"); got.Enforcement.State != "unknown" || got.Deadline != nil || got.Applicability.State != "unknown" {
		t.Fatalf("an unreadable effective policy must read unknown: %+v", got)
	}
}

func TestPreviewFollowsTheRevisionInEffectNotTheHead(t *testing.T) {
	input := previewInput(t, DeviceInput{ID: "d", Role: "laptop", Effective: []PolicyRef{{WorkloadID: laptopWorkload, RevisionID: "old"}}, Facts: updateFacts("26.6.2", "25G83", "J700AP")})
	input.Policies = []PolicyInput{
		{WorkloadID: laptopWorkload, RevisionID: "old", DeclarationType: EnforcementDeclarationType, Payload: []byte(`{"TargetOSVersion":"27.0.1","TargetLocalDateTime":"2026-10-20T09:00:00"}`)},
		{WorkloadID: laptopWorkload, RevisionID: "new", Head: true, DeclarationType: EnforcementDeclarationType, Payload: []byte(`{"TargetOSVersion":"27.0.1","TargetLocalDateTime":"2026-11-20T09:00:00"}`)},
	}
	preview := BuildPreview(input)
	device := deviceByID(t, preview, "d")
	if device.Deadline == nil || device.Deadline.LocalDateTime != "2026-10-20T09:00:00" || device.Enforcement.Policies[0].RevisionID != "old" {
		t.Fatalf("device reports the head instead of its effective revision: %+v", device)
	}
	counts := map[string]int{}
	heads := map[string]bool{}
	for _, policy := range preview.Policies {
		counts[policy.RevisionID] = policy.DeviceCount
		heads[policy.RevisionID] = policy.Head
	}
	if len(preview.Policies) != 2 || counts["old"] != 1 || counts["new"] != 0 || heads["old"] || !heads["new"] {
		t.Fatalf("per-revision counts: %+v", preview.Policies)
	}
	if got := roleByName(t, preview, "laptop").Deadlines; !reflect.DeepEqual(got, []string{"2026-10-20T09:00:00"}) {
		t.Fatalf("role deadlines follow the head: %v", got)
	}
}

func TestPreviewUnreadableSettingsPolicyIsUnknownNotUnspecified(t *testing.T) {
	input := previewInput(t, DeviceInput{ID: "d", Role: "laptop", Effective: refs("badsettings"), Facts: updateFacts("26.6.2", "25G83", "J700AP")})
	input.Policies = append(input.Policies, PolicyInput{WorkloadID: "badsettings", DeclarationType: SettingsDeclarationType, Payload: []byte(`{"Deferrals":{"CombinedPeriodInDays":-3}}`)})
	preview := BuildPreview(input)
	if got := deviceByID(t, preview, "d"); got.Notifications != "unknown" || got.DelayDays != nil {
		t.Fatalf("an unreadable settings policy must not read as unspecified: %+v", got)
	}
	if role := roleByName(t, preview, "laptop"); role.NotificationsUnknown != 1 || role.NotificationsUnspecified != 0 {
		t.Fatalf("role notification counts: %+v", role)
	}
}

func TestCatalogueStateReflectsAFailedLatestPoll(t *testing.T) {
	input := previewInput(t)
	if got := BuildPreview(input).Catalogue; got.State != "current" || got.LastErrorCode != nil {
		t.Fatalf("clean poll: %+v", got)
	}
	failure := "transport"
	input.CatalogueLastError = &failure
	got := BuildPreview(input).Catalogue
	if got.State != "unknown" || got.FetchedAt == nil || got.LastErrorCode == nil || *got.LastErrorCode != "transport" {
		t.Fatalf("a snapshot the latest poll failed to refresh must not read as current: %+v", got)
	}
}
