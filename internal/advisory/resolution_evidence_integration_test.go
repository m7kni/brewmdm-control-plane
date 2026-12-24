package advisory

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/patchcompliance"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// resolutionFixture drives real refreshes of one advisory over curl on one or
// more Macs, then reads the resolutions the patch-compliance report counts.
type resolutionFixture struct {
	t       *testing.T
	ctx     context.Context
	harness *testdb.Harness
	service *Service
	owner   string
	mapper  Mapper
	macs    map[string]currentPackage
}

func newResolutionFixture(t *testing.T, macs ...string) *resolutionFixture {
	t.Helper()
	harness := startAdvisoryReadSchema(t)
	ctx := context.Background()
	owner := seedAdvisoryReadSession(ctx, t, harness)
	fixture := &resolutionFixture{t: t, ctx: ctx, harness: harness, service: &Service{pool: harness.ApplicationPool()}, owner: owner.UserID, mapper: NewCuratedMapper(), macs: map[string]currentPackage{}}
	for _, name := range macs {
		deviceID, observationID := seedAdvisoryReadObservation(ctx, t, harness, owner.UserID, name, "8.10.1")
		fixture.macs[name] = currentPackage{deviceID: uuid.MustParse(deviceID), observationID: uuid.MustParse(observationID), kind: "formula", tap: "homebrew/core", token: "curl", acceptedAt: time.Now().UTC()}
	}
	return fixture
}

// at is a Mac with curl installed at version, mapped unless unmapped is set.
func (fixture *resolutionFixture) at(mac, version string, unmapped ...bool) currentPackage {
	pkg := fixture.macs[mac]
	pkg.version = version
	if len(unmapped) == 0 {
		pkg.mapping = fixture.mapper.Map(HomebrewPackage{Kind: pkg.kind, Tap: pkg.tap, Token: pkg.token, Version: version})
		if pkg.mapping.Status != MappingMapped {
			fixture.t.Fatalf("curl %s is not mapped", version)
		}
	} else {
		pkg.mapping = Mapping{Status: MappingUnmapped}
	}
	return pkg
}

// refresh persists one available refresh that reports the advisory for each
// affected version, naming its fixed version when there is one.
func (fixture *resolutionFixture) refresh(affected map[string]string, packages ...currentPackage) {
	fixture.t.Helper()
	var findings []Finding
	for version, fixed := range affected {
		mapping := fixture.mapper.Map(HomebrewPackage{Kind: "formula", Tap: "homebrew/core", Token: "curl", Version: version})
		findings = append(findings, Finding{AdvisoryID: "OSV-A", Severity: "HIGH", AffectedRange: "[]", FixedVersion: fixed, Source: "osv.dev", Identity: mapping.Identity, MappingConfidence: ConfidenceCurated})
	}
	if _, err := fixture.service.persistAndPrune(fixture.ctx, packages, time.Time{}, ProviderResult{State: ProviderAvailable, Findings: findings}); err != nil {
		fixture.t.Fatalf("refresh: %v", err)
	}
}

func (fixture *resolutionFixture) outcomes() map[string]string {
	fixture.t.Helper()
	tx, err := fixture.harness.ApplicationPool().BeginTx(fixture.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		fixture.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(fixture.ctx) }()
	resolved, err := patchcompliance.LoadResolvedFindings(fixture.ctx, tx, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if err != nil {
		fixture.t.Fatalf("LoadResolvedFindings: %v", err)
	}
	out := map[string]string{}
	for _, finding := range resolved {
		for name, mac := range fixture.macs {
			if mac.deviceID == finding.DeviceID {
				out[name] = finding.Outcome
			}
		}
	}
	return out
}

func TestResolutionCountsAsAFixOnlyOnTheLastAffectedVersionAndFreshEvidence(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		run  func(fixture *resolutionFixture)
		want string
	}{
		{"the affected version was replaced by one the provider assessed clean", func(f *resolutionFixture) {
			f.refresh(map[string]string{"8.10.1": ""}, f.at("mac", "8.10.1"))
			f.refresh(nil, f.at("mac", "8.10.2"))
		}, patchcompliance.OutcomeFixed},
		{"a later affected version was replaced by the named fixed version", func(f *resolutionFixture) {
			f.refresh(map[string]string{"8.10.1": "8.12.0"}, f.at("mac", "8.10.1"))
			f.refresh(map[string]string{"8.11.0": "8.12.0"}, f.at("mac", "8.11.0"))
			f.refresh(nil, f.at("mac", "8.12.0"))
		}, patchcompliance.OutcomeFixed},
		{"upgraded while affected, then withdrawn with that version installed", func(f *resolutionFixture) {
			f.refresh(map[string]string{"8.10.1": ""}, f.at("mac", "8.10.1"))
			f.refresh(map[string]string{"8.11.0": ""}, f.at("mac", "8.11.0"))
			f.refresh(nil, f.at("mac", "8.11.0"))
		}, patchcompliance.OutcomeInsufficientEvidence},
		{"upgraded while affected, then the mapping was lost", func(f *resolutionFixture) {
			f.refresh(map[string]string{"8.10.1": ""}, f.at("mac", "8.10.1"))
			f.refresh(map[string]string{"8.11.0": ""}, f.at("mac", "8.11.0"))
			f.refresh(nil, f.at("mac", "8.11.0", true))
		}, patchcompliance.OutcomeInsufficientEvidence},
		{"upgraded and the mapping was lost in the same refresh", func(f *resolutionFixture) {
			f.refresh(map[string]string{"8.10.1": ""}, f.at("mac", "8.10.1"))
			f.refresh(nil, f.at("mac", "8.11.0", true))
		}, patchcompliance.OutcomeInsufficientEvidence},
		{"upgraded short of the named fixed version and withdrawn", func(f *resolutionFixture) {
			f.refresh(map[string]string{"8.10.1": "8.12.0"}, f.at("mac", "8.10.1"))
			f.refresh(nil, f.at("mac", "8.11.0"))
		}, patchcompliance.OutcomeInsufficientEvidence},
		{"the mapping was lost but the named fixed version is installed", func(f *resolutionFixture) {
			f.refresh(map[string]string{"8.10.1": "8.12.0"}, f.at("mac", "8.10.1"))
			f.refresh(nil, f.at("mac", "8.12.0_1", true))
		}, patchcompliance.OutcomeFixed},
		{"another Mac still has the affected version and it is no longer reported", func(f *resolutionFixture) {
			f.refresh(map[string]string{"8.10.1": ""}, f.at("mac", "8.10.1"), f.at("other", "8.10.1"))
			f.refresh(nil, f.at("mac", "8.11.0"), f.at("other", "8.10.1"))
		}, patchcompliance.OutcomeInsufficientEvidence},
		{"another Mac still has the affected version and it is still reported", func(f *resolutionFixture) {
			f.refresh(map[string]string{"8.10.1": ""}, f.at("mac", "8.10.1"), f.at("other", "8.10.1"))
			f.refresh(map[string]string{"8.10.1": ""}, f.at("mac", "8.11.0"), f.at("other", "8.10.1"))
		}, patchcompliance.OutcomeFixed},
		{"an unavailable refresh came between the last affected assessment and the fix", func(f *resolutionFixture) {
			f.refresh(map[string]string{"8.10.1": ""}, f.at("mac", "8.10.1"))
			if _, err := f.service.persistAndPrune(f.ctx, []currentPackage{f.at("mac", "8.11.0")}, time.Time{}, ProviderResult{State: ProviderUnavailable}); err != nil {
				f.t.Fatal(err)
			}
			f.refresh(nil, f.at("mac", "8.11.0"))
		}, patchcompliance.OutcomeFixed},
		{"the last affected assessment is no longer retained", func(f *resolutionFixture) {
			f.refresh(map[string]string{"8.10.1": ""}, f.at("mac", "8.10.1"))
			f.refresh(map[string]string{"8.11.0": ""}, f.at("mac", "8.11.0"))
			if _, err := f.harness.ApplicationPool().Exec(f.ctx, `DELETE FROM advisory_findings WHERE installed_version = '8.11.0'`); err != nil {
				f.t.Fatal(err)
			}
			f.refresh(nil, f.at("mac", "8.12.0"))
		}, patchcompliance.OutcomeInsufficientEvidence},
		{"the package was uninstalled", func(f *resolutionFixture) {
			f.refresh(map[string]string{"8.10.1": ""}, f.at("mac", "8.10.1"))
			f.refresh(nil)
		}, patchcompliance.OutcomeRemoved},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			fixture := newResolutionFixture(t, "mac", "other")
			item.run(fixture)
			if got := fixture.outcomes()["mac"]; got != item.want {
				t.Fatalf("outcome = %q, want %q", got, item.want)
			}
			// Later refreshes prune superseded assessments; the evidence a
			// resolution rests on stays with it, so its outcome does not change.
			fixture.refresh(nil, fixture.at("mac", "8.13.0"))
			fixture.refresh(nil, fixture.at("mac", "8.13.0"))
			if got := fixture.outcomes()["mac"]; got != item.want {
				t.Fatalf("outcome after later refreshes = %q, want %q", got, item.want)
			}
		})
	}
}

// A Mac that moves from one affected version to another keeps its detection
// and its clock; what is installed now is the latest affected assessment.
func TestOpenFindingReportsTheLatestAffectedVersionsAndKeepsItsDetection(t *testing.T) {
	t.Parallel()
	fixture := newResolutionFixture(t, "mac")
	open := func(at *time.Time) patchcompliance.OpenFinding {
		t.Helper()
		tx, err := fixture.harness.ApplicationPool().BeginTx(fixture.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(fixture.ctx) }()
		if at != nil {
			overdue, err := patchcompliance.LoadOverdue(fixture.ctx, tx, *at)
			if err != nil || len(overdue.Findings) != 1 {
				t.Fatalf("overdue findings = %#v, %v; want one", overdue.Findings, err)
			}
			return overdue.Findings[0].OpenFinding
		}
		findings, err := patchcompliance.LoadOpenFindings(fixture.ctx, tx)
		if err != nil || len(findings) != 1 {
			t.Fatalf("open findings = %#v, %v; want one", findings, err)
		}
		return findings[0]
	}
	wantVersions := func(finding patchcompliance.OpenFinding, want ...string) {
		t.Helper()
		if !reflect.DeepEqual(finding.InstalledVersions, want) {
			t.Fatalf("installed versions = %v, want %v", finding.InstalledVersions, want)
		}
	}
	detectedAt := time.Now().UTC().Add(-40 * 24 * time.Hour).Truncate(time.Microsecond)
	seedOpenDetection(fixture.ctx, t, fixture.harness, fixture.macs["mac"].deviceID.String(), "OSV-A", "high", detectedAt)
	// No assessment is retained yet: the detection's version.
	wantVersions(open(nil), "8.10.1")
	fixture.refresh(map[string]string{"8.10.1": ""}, fixture.at("mac", "8.10.1"))
	var assessed time.Time
	if err := fixture.harness.ApplicationPool().QueryRow(fixture.ctx, `SELECT max(completed_at) FROM advisory_refreshes`).Scan(&assessed); err != nil {
		t.Fatal(err)
	}
	fixture.refresh(map[string]string{"8.10.1": "", "8.11.0": ""}, fixture.at("mac", "8.10.1"), fixture.at("mac", "8.11.0"))
	wantVersions(open(nil), "8.10.1", "8.11.0")
	fixture.refresh(map[string]string{"8.11.0": ""}, fixture.at("mac", "8.11.0"))
	now := open(nil)
	wantVersions(now, "8.11.0")
	if !now.DetectedAt.Equal(detectedAt) {
		t.Fatalf("detected at %s, want the original detection %s", now.DetectedAt, detectedAt)
	}
	// An unavailable refresh assesses nothing and changes nothing.
	if _, err := fixture.service.persistAndPrune(fixture.ctx, []currentPackage{fixture.at("mac", "8.12.0")}, time.Time{}, ProviderResult{State: ProviderUnavailable}); err != nil {
		t.Fatal(err)
	}
	wantVersions(open(nil), "8.11.0")
	// The state at an earlier refresh keeps the versions of that refresh.
	wantVersions(open(&assessed), "8.10.1")
}
