package posture_test

import (
	"bytes"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/benchmark"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
)

func benchmarkService(t *testing.T, p posture.Harness, releases ...benchmark.Release) *benchmark.Service {
	t.Helper()
	limits, err := adminapi.BenchmarkSourceLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	service, err := benchmark.NewService(p.Pool(), p.Service(), releases, nil, limits, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func publishedRelease(t *testing.T) benchmark.Release {
	t.Helper()
	releases, refused := benchmark.Published()
	if len(refused) != 0 {
		t.Fatalf("a shipped benchmark was refused: %+v", refused)
	}
	return releases[0]
}

func rulesWithout(verdict posture.Verdict) []posture.RuleResult {
	rules := slices.Clone(verdict.Rules)
	for index := range rules {
		rules[index].Evidence = nil
	}
	return rules
}

func TestAdditionalReviewedBenchmarksImportWithoutInventingEvidence(t *testing.T) {
	t.Parallel()
	p := posture.StartHarness(t)
	ctx, owner := t.Context(), p.Owner()
	releases, refused := benchmark.Published()
	if len(refused) != 0 {
		t.Fatalf("refused releases: %+v", refused)
	}
	service := benchmarkService(t, p, releases...)
	catalogue, err := service.Catalogue(ctx, p.Operator(), "")
	if err != nil {
		t.Fatal(err)
	}
	mac := p.Mac(time.Hour, time.Hour, posture.GoodMacFacts("true"))
	for baseline, want := range map[string]struct {
		revision    string
		unsupported int
	}{
		"800-171_macos_27.0":   {"sha256:2cf18d1c9c94112d6ea272c38b368ab10a00b26e68a21dde8a3891ad2692d533", 216},
		"disa_stig_macos_27.0": {"sha256:ed8f307da8cb80d9a72b896d5a10cdc74106c68eb40f511eb7a7c348fa19b297", 160},
	} {
		at := slices.IndexFunc(catalogue.Releases, func(item benchmark.CatalogueRelease) bool { return item.Baseline.ID == baseline })
		if at < 0 {
			t.Errorf("%s is missing from the served catalogue", baseline)
			continue
		}
		item := catalogue.Releases[at]
		if item.Revision != want.revision || item.Counts != (benchmark.Counts{Enforceable: 1, CheckOnly: 1, Unsupported: want.unsupported}) {
			t.Fatalf("catalogue entry %s: %+v", baseline, item)
		}
		record, err := service.Import(ctx, owner, item.Revision, item.Title)
		if err != nil || record.BaselineID != baseline || record.Revision != item.Revision || record.Version != 1 {
			t.Fatalf("import %s: %+v, %v", baseline, record, err)
		}
		policy, err := p.Service().CheckPolicy(ctx, owner, record.CheckPolicyID)
		if err != nil || len(policy.Groups) != 0 || !slices.Equal(policy.RuleIDs, []string{"system-integrity-protection", "firewall"}) {
			t.Fatalf("policy for %s: %+v, %v", baseline, policy, err)
		}
		profile, err := service.Profile(ctx, p.Operator(), item.Revision)
		if err != nil || !bytes.Contains(profile, []byte("EnableFirewall")) || bytes.Contains(profile, []byte("com.apple.MCX")) {
			t.Fatalf("profile for %s does not contain exactly the expected setting family: %v", baseline, err)
		}
		report, err := service.Device(ctx, p.Operator(), item.Revision, mac.String())
		if err != nil {
			t.Fatal(err)
		}
		if got := benchmarkLine(t, report.Report, "system_settings_filevault_enforce"); got.Disposition != benchmark.Unsupported || got.Evidence != benchmark.EvidenceCoverageGap || got.Result != nil {
			t.Errorf("FileVault for %s: %+v", baseline, got)
		}
	}
}

// An import brings in a versioned set: the revision's canonical bytes in the
// ledger and its posture checks as a new check policy. The policy is assigned
// to no group, so what every device is held to is unchanged.
func TestBenchmarkImportRecordsAVersionAndChangesNoDevice(t *testing.T) {
	t.Parallel()
	p := posture.StartHarness(t)
	ctx, owner := t.Context(), p.Owner()
	release := publishedRelease(t)
	service := benchmarkService(t, p, release)
	id := release.Revision.ID()
	mac := p.Mac(time.Hour, time.Hour, firewallOff())
	before := p.Verdict(mac)

	record, err := service.Import(ctx, owner, id, "Moderate v1")
	if err != nil {
		t.Fatalf("Import = %v", err)
	}
	if record.Version != 1 || record.Revision != id || record.BaselineID != "800-53r5_moderate_macos_27.0" || record.CheckPolicyName != "Moderate v1" || record.CheckPolicyRetired || record.CheckPolicyRevision != 1 || record.CheckPolicyCurrentRevision != 1 || record.ImportedBy != owner.UserID {
		t.Fatalf("record = %+v", record)
	}
	policy, err := p.Service().CheckPolicy(ctx, owner, record.CheckPolicyID)
	if err != nil || policy.Platform != "macos" || len(policy.Groups) != 0 || len(policy.History) != 1 ||
		!slices.Equal(policy.RuleIDs, []string{"system-integrity-protection", "firewall"}) {
		t.Fatalf("check policy = %+v, %v", policy, err)
	}
	after := p.Verdict(mac)
	if before.State != after.State || len(after.AppliedPolicies) != 0 || !reflect.DeepEqual(rulesWithout(before), rulesWithout(after)) {
		t.Fatalf("the import changed a verdict: %+v, was %+v", after, before)
	}
	if n := p.Count(`SELECT count(*) FROM posture_exceptions`) + p.Count(`SELECT count(*) FROM posture_cohort_exceptions`); n != 0 {
		t.Fatalf("the import granted %d exceptions", n)
	}

	catalogue, err := service.Catalogue(ctx, p.Operator(), "")
	if err != nil || len(catalogue.Releases) != 1 || len(catalogue.Imports) != 1 || catalogue.Imports[0].ID != record.ID || catalogue.Releases[0].Counts != (benchmark.Counts{Enforceable: 1, CheckOnly: 1, Unsupported: 229}) {
		t.Fatalf("catalogue = %+v, %v", catalogue, err)
	}

	// While its policy is live the revision is not imported twice, and the
	// refused import leaves no policy behind.
	if _, err := service.Import(ctx, owner, id, "Moderate again"); !errors.Is(err, posture.ErrConflict) {
		t.Fatalf("a second import = %v", err)
	}
	if n := p.Count(`SELECT count(*) FROM compliance_check_policies`); n != 1 {
		t.Fatalf("a refused import left %d policies", n)
	}
	// An Owner may change the imported policy: the import still says the
	// revision it made, and the one the policy is at now.
	if _, err := p.Service().UpdateCheckPolicy(ctx, owner, record.CheckPolicyID, posture.CheckPolicyRequest{Name: "Narrowed", Platform: "macos", RuleIDs: []string{"firewall"}, GroupIDs: []string{}, ExpectedRevision: 1}); err != nil {
		t.Fatal(err)
	}
	catalogue, err = service.Catalogue(ctx, owner, "")
	if err != nil || len(catalogue.Imports) != 1 || catalogue.Imports[0].CheckPolicyRevision != 1 || catalogue.Imports[0].CheckPolicyCurrentRevision != 2 || catalogue.Imports[0].CheckPolicyName != "Narrowed" {
		t.Fatalf("a changed policy = %+v, %v", catalogue.Imports, err)
	}
	if _, err := p.Service().RetireCheckPolicy(ctx, owner, record.CheckPolicyID, 2); err != nil {
		t.Fatal(err)
	}
	second, err := service.Import(ctx, owner, id, "Moderate v2")
	if err != nil || second.Version != 2 || second.CheckPolicyID == record.CheckPolicyID {
		t.Fatalf("an import after retirement = %+v, %v", second, err)
	}
	catalogue, err = service.Catalogue(ctx, owner, "")
	if err != nil || len(catalogue.Imports) != 2 || catalogue.Imports[0].Version != 2 || !catalogue.Imports[1].CheckPolicyRetired || catalogue.Imports[1].CheckPolicyRevision != 1 || catalogue.Imports[1].CheckPolicyCurrentRevision != 3 {
		t.Fatalf("imports = %+v, %v", catalogue.Imports, err)
	}

	// The name of a live policy is taken: neither row is written.
	if _, err := p.Service().RetireCheckPolicy(ctx, owner, second.CheckPolicyID, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Service().CreateCheckPolicy(ctx, owner, posture.CheckPolicyRequest{Name: "Taken", Platform: "macos", RuleIDs: []string{"firewall"}, GroupIDs: []string{}}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Import(ctx, owner, id, "taken"); !errors.Is(err, posture.ErrConflict) {
		t.Fatalf("a taken name = %v", err)
	}
	if n := p.Count(`SELECT count(*) FROM compliance_benchmark_imports`); n != 2 {
		t.Fatalf("imports recorded = %d", n)
	}
}

func TestBenchmarkCataloguePagesTiedImportsAndKeepsLiveState(t *testing.T) {
	t.Parallel()
	p := posture.StartHarness(t)
	ctx, owner := t.Context(), p.Owner()
	release := publishedRelease(t)
	limits, err := adminapi.BenchmarkSourceLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	limits.ImportPageItems = 1
	service, err := benchmark.NewService(p.Pool(), p.Service(), []benchmark.Release{release}, nil, limits, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// Give every row the same timestamp and order IDs opposite to version order.
	// The live import is on the last page; no page may infer status from its rows.
	keys := []uuid.UUID{
		uuid.MustParse("00000000-0000-4000-8000-000000000003"),
		uuid.MustParse("00000000-0000-4000-8000-000000000002"),
		uuid.MustParse("00000000-0000-4000-8000-000000000001"),
	}
	stamp := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for index, key := range keys {
		record, err := service.Import(ctx, owner, release.Revision.ID(), "Paged import")
		if err != nil {
			t.Fatal(err)
		}
		p.Exec(`UPDATE compliance_benchmark_imports SET id = $1, imported_at = $2 WHERE id = $3`, key, stamp, uuid.MustParse(record.ID))
		if index < len(keys)-1 {
			if _, err := p.Service().RetireCheckPolicy(ctx, owner, record.CheckPolicyID, record.CheckPolicyCurrentRevision); err != nil {
				t.Fatal(err)
			}
		}
	}
	reader, cursor := p.Operator(), ""
	for index, key := range keys {
		page, err := service.Catalogue(ctx, reader, cursor)
		if err != nil || len(page.Imports) != 1 || len(page.Releases) != 1 {
			t.Fatalf("page %d = %+v, %v", index, page, err)
		}
		if row := page.Imports[0]; row.ID != key.String() || row.Version != index+1 || !row.ImportedAt.Equal(stamp) {
			t.Fatalf("page %d row = %+v", index, row)
		}
		if status := page.Releases[0]; !status.HasLiveImport || status.LatestImportVersion != len(keys) {
			t.Fatalf("page %d status = %+v", index, status)
		}
		if (page.NextCursor == nil) != (index == len(keys)-1) {
			t.Fatalf("page %d cursor = %v", index, page.NextCursor)
		}
		if page.NextCursor != nil {
			cursor = *page.NextCursor
		}
	}
}

// Only an administrative session imports; every read needs fleet.read.
func TestBenchmarkImportIsAdministrativeAndReadsNeedFleetRead(t *testing.T) {
	t.Parallel()
	p := posture.StartHarness(t)
	ctx := t.Context()
	release := publishedRelease(t)
	service := benchmarkService(t, p, release)
	id := release.Revision.ID()
	for name, session := range map[string]auth.Session{"an operator": p.Operator(), "an unsigned admin": p.Unsigned("admin"), "an owner who never signed in": p.Unsigned("owner")} {
		if _, err := service.Import(ctx, session, id, "Refused"); !errors.Is(err, posture.ErrForbidden) {
			t.Errorf("%s imported: %v", name, err)
		}
	}
	if n := p.Count(`SELECT count(*) FROM compliance_check_policies`) + p.Count(`SELECT count(*) FROM compliance_benchmark_imports`); n != 0 {
		t.Fatalf("a refused import wrote %d rows", n)
	}
	if _, err := service.Import(ctx, p.Browser("admin"), id, "Approved"); err != nil {
		t.Fatalf("Admin import: %v", err)
	}
	ended := p.Browser("operator")
	p.Exec(`UPDATE sessions SET revoked_at = clock_timestamp() WHERE id = $1`, uuid.MustParse(ended.ID))
	if _, err := service.Catalogue(ctx, ended, ""); !errors.Is(err, posture.ErrForbidden) {
		t.Errorf("Catalogue = %v", err)
	}
	if _, err := service.Detail(ctx, ended, id); !errors.Is(err, posture.ErrForbidden) {
		t.Errorf("Detail = %v", err)
	}
	if _, err := service.Fleet(ctx, ended, id); !errors.Is(err, posture.ErrForbidden) {
		t.Errorf("Fleet = %v", err)
	}
	if _, err := service.Device(ctx, ended, id, uuid.NewString()); !errors.Is(err, posture.ErrForbidden) {
		t.Errorf("Device = %v", err)
	}
	if _, err := service.Profile(ctx, ended, id); !errors.Is(err, posture.ErrForbidden) {
		t.Errorf("Profile = %v", err)
	}
	unknown := "sha256:" + string(bytes.Repeat([]byte("0"), 64))
	if _, err := service.Detail(ctx, p.Operator(), unknown); !errors.Is(err, posture.ErrNotFound) {
		t.Errorf("an unknown revision = %v", err)
	}
	if _, err := service.Import(ctx, p.Owner(), unknown, "Unknown"); !errors.Is(err, posture.ErrNotFound) {
		t.Errorf("an unknown import = %v", err)
	}
	if _, err := service.Detail(ctx, p.Operator(), "not-a-revision"); !errors.Is(err, posture.ErrInvalidInput) {
		t.Errorf("an invalid revision = %v", err)
	}
}

// An imported revision stays readable from the ledger after BrewMDM stops
// shipping it, but its configuration is no longer rendered.
func TestBenchmarkImportSurvivesTheReleaseThatBroughtIt(t *testing.T) {
	t.Parallel()
	p := posture.StartHarness(t)
	ctx, owner := t.Context(), p.Owner()
	release := publishedRelease(t)
	id := release.Revision.ID()
	if _, err := benchmarkService(t, p, release).Import(ctx, owner, id, "Moderate v1"); err != nil {
		t.Fatal(err)
	}
	if raw, err := benchmarkService(t, p, release).Profile(ctx, owner, id); err != nil || !bytes.Contains(raw, []byte("EnableFirewall")) {
		t.Fatalf("Profile = %v", err)
	}
	later := benchmarkService(t, p, benchmark.Release{Title: "Later", Revision: fixtureRevision(t)})
	detail, err := later.Detail(ctx, owner, id)
	if err != nil || detail.Shipped || !reflect.DeepEqual(detail.Rules, release.Revision.Rules()) || detail.Attribution != benchmark.Attribution {
		t.Fatalf("Detail = shipped %v, %d rules, %v", detail.Shipped, len(detail.Rules), err)
	}
	if _, err := later.Profile(ctx, owner, id); !errors.Is(err, posture.ErrConflict) {
		t.Fatalf("Profile of an old import = %v", err)
	}
	if _, err := later.Import(ctx, owner, id, "Old"); !errors.Is(err, posture.ErrNotFound) {
		t.Fatalf("Import of a revision no longer shipped = %v", err)
	}
}

// A Mac on another macOS version than the reviewed one is not counted for any
// rule, whatever posture says, and one with no version is no evidence.
func TestBenchmarkCountsOnlyMacsOnTheReviewedVersion(t *testing.T) {
	t.Parallel()
	p := posture.StartHarness(t)
	ctx := t.Context()
	release := publishedRelease(t)
	service := benchmarkService(t, p, release)
	id := release.Revision.ID()
	runs := func(version string) uuid.UUID {
		t.Helper()
		mac := p.Mac(time.Hour, time.Hour, posture.GoodMacFacts("true"))
		p.Exec(`UPDATE mdm_devices SET os_version = NULLIF($2, '') WHERE device_channel_id = (SELECT device_channel_id FROM mdm_enrolments WHERE id = $1)`, mac, version)
		if version == "" {
			p.Exec(`DELETE FROM mdm_device_os_observations WHERE device_channel_id = (SELECT device_channel_id FROM mdm_enrolments WHERE id = $1)`, mac)
		} else {
			p.Exec(`UPDATE mdm_device_os_observations SET os_version = $2 WHERE device_channel_id = (SELECT device_channel_id FROM mdm_enrolments WHERE id = $1)`, mac, version)
		}
		return mac
	}
	runs("27.2.1")
	earlier := runs("26.7")
	runs("28.0")
	unreported := runs("")
	legacy := runs("")
	p.Exec(`UPDATE mdm_devices SET os_version = '27.0' WHERE device_channel_id = (SELECT device_channel_id FROM mdm_enrolments WHERE id = $1)`, legacy)
	previousGeneration := runs("27.0")
	p.Exec(`UPDATE mdm_devices SET authentication_generation = gen_random_uuid() WHERE device_channel_id = (SELECT device_channel_id FROM mdm_enrolments WHERE id = $1)`, previousGeneration)
	stale := runs("27.0")
	p.Exec(`UPDATE mdm_device_os_observations SET observed_at = clock_timestamp() - interval '1 year' WHERE device_channel_id = (SELECT device_channel_id FROM mdm_enrolments WHERE id = $1)`, stale)

	fleet, err := service.Fleet(ctx, p.Operator(), id)
	if err != nil || fleet.Macs != 7 {
		t.Fatalf("Fleet = %+v, %v", fleet, err)
	}
	for _, rule := range fleet.Rules {
		if rule.NotApplicable != 2 || rule.Unavailable != 4 || !reflect.DeepEqual(rule.States, map[posture.RuleState]int{posture.RuleCompliant: 1}) {
			t.Errorf("%s = %+v", rule.ID, rule)
		}
	}
	for enrolment, want := range map[uuid.UUID]benchmark.Evidence{
		earlier: benchmark.EvidenceNotApplicable, unreported: benchmark.EvidenceUnavailable,
		legacy: benchmark.EvidenceUnavailable, previousGeneration: benchmark.EvidenceUnavailable, stale: benchmark.EvidenceUnavailable,
	} {
		report, err := service.Device(ctx, p.Operator(), id, enrolment.String())
		if err != nil {
			t.Fatal(err)
		}
		if got := benchmarkLine(t, report.Report, "system_settings_firewall_enable"); got.Evidence != want || got.Result != nil {
			t.Errorf("firewall = %+v, want %s", got, want)
		}
	}
}

// When the posture policy moves on and no review has accepted it, the shipped
// release is refused alone: the service is still built, the catalogue says why,
// the imported revision is read with every mapped rule unavailable, and neither
// an import nor a configuration comes from it.
func TestADriftedReleaseLeavesTheImportReadableAndNothingCompliant(t *testing.T) {
	p := posture.StartHarness(t)
	ctx, owner := t.Context(), p.Owner()
	release := publishedRelease(t)
	id := release.Revision.ID()
	mac := p.Mac(time.Hour, time.Hour, posture.GoodMacFacts("true"))
	if _, err := benchmarkService(t, p, release).Import(ctx, owner, id, "Moderate v1"); err != nil {
		t.Fatal(err)
	}

	reviewed := posture.MacOSPolicy.Version
	posture.MacOSPolicy.Version++
	t.Cleanup(func() { posture.MacOSPolicy.Version = reviewed })
	releases, refused := benchmark.Published()
	drifted := []benchmark.RefusedRelease{
		{Name: "800-53r5_moderate_macos_27.0", Code: benchmark.RefusedPostureBinding},
		{Name: "800-171_macos_27.0", Code: benchmark.RefusedPostureBinding},
		{Name: "disa_stig_macos_27.0", Code: benchmark.RefusedPostureBinding},
	}
	if len(releases) != 0 || !slices.Equal(refused, drifted) {
		t.Fatalf("Published = %d releases, refused %+v", len(releases), refused)
	}
	limits, err := adminapi.BenchmarkSourceLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	service, err := benchmark.NewService(p.Pool(), p.Service(), releases, refused, limits, 30*time.Second)
	if err != nil {
		t.Fatalf("NewService = %v", err)
	}
	catalogue, err := service.Catalogue(ctx, p.Operator(), "")
	if err != nil || len(catalogue.Releases) != 0 || len(catalogue.Imports) != 1 || !slices.Equal(catalogue.RefusedReleases, drifted) {
		t.Fatalf("catalogue = %+v, %v", catalogue, err)
	}
	detail, err := service.Detail(ctx, p.Operator(), id)
	if err != nil || detail.Shipped || !reflect.DeepEqual(detail.Rules, release.Revision.Rules()) {
		t.Fatalf("Detail = shipped %v, %d rules, %v", detail.Shipped, len(detail.Rules), err)
	}
	report, err := service.Device(ctx, p.Operator(), id, mac.String())
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{"system_settings_firewall_enable", "os_sip_enable"} {
		if got := benchmarkLine(t, report.Report, rule); got.Evidence != benchmark.EvidenceUnavailable || got.Unavailable != benchmark.UnavailablePolicyMismatch || got.Result != nil {
			t.Errorf("%s = %+v", rule, got)
		}
	}
	fleet, err := service.Fleet(ctx, p.Operator(), id)
	if err != nil || fleet.Macs != 1 || len(fleet.Rules) != 2 {
		t.Fatalf("Fleet = %+v, %v", fleet, err)
	}
	for _, rule := range fleet.Rules {
		if rule.Unavailable != 1 || len(rule.States) != 0 {
			t.Errorf("%s = %+v", rule.ID, rule)
		}
	}
	if _, err := service.Import(ctx, owner, id, "Again"); !errors.Is(err, posture.ErrNotFound) {
		t.Errorf("Import = %v", err)
	}
	if _, err := service.Profile(ctx, owner, id); !errors.Is(err, posture.ErrConflict) {
		t.Errorf("Profile = %v", err)
	}
}

// A benchmark rule's result is the posture rule result: a device exception and
// a cohort exception show as excepted, the mismatch on another Mac shows as
// non-compliant, and a Mac whose assigned policy leaves a mapped rule out has
// no evidence for it. Nothing is counted as compliant that posture did not say
// is.
func TestBenchmarkFleetAndDeviceReuseVerdictsAndExceptions(t *testing.T) {
	t.Parallel()
	p := posture.StartHarness(t)
	ctx, owner := t.Context(), p.Owner()
	release := publishedRelease(t)
	service := benchmarkService(t, p, release)
	id := release.Revision.ID()
	expires := time.Now().UTC().Truncate(time.Second).Add(24 * time.Hour)

	good := p.Mac(time.Hour, time.Hour, posture.GoodMacFacts("true"))
	failing := p.Mac(time.Hour, time.Hour, firewallOff())
	waived := p.Mac(time.Hour, time.Hour, firewallOff())
	if _, err := p.Service().Grant(ctx, owner, posture.GrantRequest{EnrolmentID: waived.String(), RuleID: "firewall", ExpiresAt: expires}); err != nil {
		t.Fatal(err)
	}
	cohort := p.Mac(time.Hour, time.Hour, firewallOff())
	group := p.Group("Cohort", []uuid.UUID{cohort})
	if _, err := p.Service().GrantCohort(ctx, owner, posture.CohortGrantRequest{GroupID: group.String(), GroupRevision: 1, PolicyID: "macos", RuleID: "firewall", ExpiresAt: expires}); err != nil {
		t.Fatal(err)
	}
	narrow := p.Mac(time.Hour, time.Hour, firewallOff())
	narrowed := p.Group("Narrow", []uuid.UUID{narrow})
	if _, err := p.Service().CreateCheckPolicy(ctx, owner, posture.CheckPolicyRequest{Name: "Narrow", Platform: "macos", RuleIDs: []string{"storage-encryption"}, GroupIDs: []string{narrowed.String()}}); err != nil {
		t.Fatal(err)
	}

	fleet, err := service.Fleet(ctx, p.Operator(), id)
	if err != nil || fleet.Macs != 5 || len(fleet.Rules) != 2 {
		t.Fatalf("Fleet = %+v, %v", fleet, err)
	}
	byID := map[string]benchmark.FleetRule{}
	for _, rule := range fleet.Rules {
		byID[rule.ID] = rule
	}
	if got := byID["system_settings_firewall_enable"]; got.Unavailable != 1 || !reflect.DeepEqual(got.States, map[posture.RuleState]int{posture.RuleCompliant: 1, posture.RuleNonCompliant: 1, posture.RuleExcepted: 2}) {
		t.Fatalf("firewall = %+v", got)
	}
	// Every Mac reports FileVault on. That is one of the two facts the rule
	// requires, so no Mac is counted for it and each one shows the gap.
	if got, counted := byID["system_settings_filevault_enforce"]; counted {
		t.Fatalf("filevault = %+v", got)
	}
	if got := byID["os_sip_enable"]; got.Unavailable != 1 || got.States[posture.RuleCompliant] != 4 {
		t.Fatalf("sip = %+v", got)
	}

	encrypted, err := service.Device(ctx, p.Operator(), id, good.String())
	if err != nil {
		t.Fatal(err)
	}
	if got := benchmarkLine(t, encrypted.Report, "system_settings_filevault_enforce"); got.Evidence != benchmark.EvidenceCoverageGap || got.Result != nil || got.Disposition != benchmark.Unsupported {
		t.Fatalf("filevault = %+v", got)
	}
	line := func(enrolment uuid.UUID) benchmark.RuleReport {
		t.Helper()
		report, err := service.Device(ctx, p.Operator(), id, enrolment.String())
		if err != nil || len(report.Rules) != 231 || report.EnrolmentID != enrolment.String() {
			t.Fatalf("Device = %d rules, %v", len(report.Rules), err)
		}
		return benchmarkLine(t, report.Report, "system_settings_firewall_enable")
	}
	if got := line(good); got.Result == nil || got.Result.State != posture.RuleCompliant {
		t.Fatalf("good = %+v", got)
	}
	if got := line(failing); got.Result == nil || got.Result.State != posture.RuleNonCompliant || got.Result.Reason != posture.ReasonValueMismatch {
		t.Fatalf("failing = %+v", got)
	}
	if got := line(waived); got.Result == nil || got.Result.State != posture.RuleExcepted || got.Result.Exception == nil || got.Result.Exception.Scope != posture.ScopeDevice {
		t.Fatalf("waived = %+v", got)
	}
	if got := line(cohort); got.Result == nil || got.Result.State != posture.RuleExcepted || got.Result.Exception == nil || got.Result.Exception.Scope != posture.ScopeCohort {
		t.Fatalf("cohort = %+v", got)
	}
	if got := line(narrow); got.Result != nil || got.Evidence != benchmark.EvidenceUnavailable || got.Unavailable != benchmark.UnavailableRuleAbsent {
		t.Fatalf("narrow = %+v", got)
	}
	if _, err := service.Device(ctx, p.Operator(), id, uuid.NewString()); !errors.Is(err, posture.ErrNotFound) {
		t.Fatalf("an unknown device = %v", err)
	}
}
