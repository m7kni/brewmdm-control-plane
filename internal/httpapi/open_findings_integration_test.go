package httpapi

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/advisory"
	"github.com/m7kni/brewmdm-control-plane/internal/export"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
)

type versionedFindingAnswer struct{ findingAnswer }

func (a *versionedFindingAnswer) Query(ctx context.Context, packages []advisory.MappedPackage) (advisory.ProviderResult, error) {
	result, err := a.findingAnswer.Query(ctx, packages)
	for i, finding := range result.Findings {
		if finding.Identity.Version == "8.10.0" {
			result.Findings[i].Severity = "LOW"
		} else {
			result.Findings[i].Severity = "CRITICAL"
		}
	}
	return result, err
}

func TestMountedOpenFindingVersionGradesAfterExpiry(t *testing.T) {
	t.Parallel()
	f, router, _ := mountedFindingFixture(t, `{"installed":[{"version":"8.10.0"},{"version":"8.10.1"}]}`)
	pool := f.h.ApplicationPool()
	answer := &versionedFindingAnswer{findingAnswer{id: "OSV-A"}}
	service := advisory.NewService(pool, answer, answer)
	get := func(path string, dest any) {
		t.Helper()
		w := f.request(t, router, http.MethodGet, path, "")
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), dest) != nil {
			t.Fatalf("GET %s: %d %s", path, w.Code, w.Body)
		}
	}
	for _, expired := range []bool{false, true} {
		want := []string{"LOW", "CRITICAL"}
		if expired {
			answer.findingAnswer = findingAnswer{partial: true}
			want = []string{"UNRATED", "UNRATED"}
		}
		if _, err := service.Refresh(f.ctx); err != nil {
			t.Fatal(err)
		}
		if expired {
			if _, err := pool.Exec(f.ctx, `DELETE FROM advisory_findings WHERE device_id=$1 AND advisory_id='OSV-A'`, f.endpoint); err != nil {
				t.Fatal(err)
			}
		}
		var page advisory.PackageFindingPage
		get("/api/v1/vulnerabilities/packages", &page)
		if len(page.Items) != 1 || page.Items[0].AdvisoryID != "OSV-A" || page.Items[0].Severity != "CRITICAL" || page.Items[0].AffectedDevices != 1 || page.Items[0].AssessmentIncomplete != expired {
			t.Errorf("expired=%t: package grade = %+v", expired, page.Items)
		}
		var overview advisory.Overview
		get("/api/v1/vulnerabilities", &overview)
		w := f.requestBody(t, router, http.MethodPost, "/api/v1/exports", uuid.NewString(), `{"model":"vulnerability-findings"}`)
		var job export.Job
		if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &job) != nil {
			t.Fatalf("create: %d %s", w.Code, w.Body)
		}
		path := "/api/v1/exports/" + job.ID + "/"
		var document struct {
			Rows []struct {
				AdvisoryID, InstalledVersion, Severity string
				AssessmentIncomplete                   *bool
			}
		}
		get(path+"json", &document)
		w = f.request(t, router, http.MethodGet, path+"csv", "")
		records, err := csv.NewReader(w.Body).ReadAll()
		if err != nil || w.Code != 200 || len(records) != 3 || len(overview.Findings) != 2 || len(document.Rows) != 2 {
			t.Fatalf("expired=%t: want two versions, got overview=%+v JSON=%+v CSV=%v (%v)", expired, overview.Findings, document, records, err)
		}
		version := slices.Index(records[0], "installedVersion")
		grade := slices.Index(records[0], "severity")
		flag := slices.Index(records[0], "assessmentIncomplete")
		if version < 0 || grade < 0 || flag < 0 {
			t.Fatalf("CSV columns: %v", records[0])
		}
		for i, v := range []string{"8.10.0", "8.10.1"} {
			if item := overview.Findings[i]; item.AdvisoryID != "OSV-A" || item.InstalledVersion != v || item.Severity != want[i] {
				t.Errorf("expired=%t: overview=%+v, want %s %s", expired, item, v, want[i])
			}
			if row := document.Rows[i]; row.AdvisoryID != "OSV-A" || row.InstalledVersion != v || row.Severity != want[i] || row.AssessmentIncomplete == nil || *row.AssessmentIncomplete != expired {
				t.Errorf("expired=%t: JSON=%+v, want %s %s", expired, row, v, want[i])
			}
			if row := records[i+1]; row[version] != strconv.Quote(v) || row[grade] != strconv.Quote(want[i]) || row[flag] != strconv.FormatBool(expired) {
				t.Errorf("expired=%t: CSV=%v, want %s %s", expired, row, v, want[i])
			}
		}
	}
}

type findingAnswer struct {
	id      string
	partial bool
}

func (*findingAnswer) Map(pkg advisory.HomebrewPackage) advisory.Mapping {
	return advisory.Mapping{Status: advisory.MappingMapped, Identity: advisory.PackageIdentity{Ecosystem: "OSS-Fuzz", Name: pkg.Token, Version: pkg.Version}, Confidence: advisory.ConfidenceCurated, Provenance: "test", CatalogueVersion: "v1"}
}

func (a *findingAnswer) Query(_ context.Context, packages []advisory.MappedPackage) (advisory.ProviderResult, error) {
	result := advisory.ProviderResult{Provider: "osv", State: advisory.ProviderAvailable, Incomplete: map[advisory.PackageIdentity]struct{}{}}
	for _, pkg := range packages {
		if a.partial {
			result.Incomplete[pkg.Identity] = struct{}{}
		}
		if a.id != "" {
			result.Findings = append(result.Findings, advisory.Finding{Identity: pkg.Identity, AdvisoryID: a.id, Severity: "HIGH", Source: "osv.dev", MappingConfidence: advisory.ConfidenceCurated, AffectedRange: "[]"})
		}
	}
	return result, nil
}

func mountedFindingFixture(t *testing.T, facts string) (*facts2HTTP, http.Handler, uuid.UUID) {
	t.Helper()
	f := newFacts2HTTP(t)
	pool := f.h.ApplicationPool()
	router := f.router(t, 4<<20)
	if err := MountAdvisoryRoutes(router, AdvisoryRoutesConfig{Sessions: f.store, Reads: advisory.NewReadService(pool, 10), ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: 1 << 20}); err != nil {
		t.Fatal(err)
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(f.ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	obs := uuid.New()
	evidence := "sha256:" + uuid.NewString()
	exec(`INSERT INTO homebrew_inventory_evidence_descriptors (device_id,evidence_digest,codec,raw_byte_length,created_at) VALUES ($1,$2,'gzip',1,clock_timestamp())`, f.endpoint, evidence)
	exec(`INSERT INTO homebrew_inventory_observations (device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome) VALUES ($1,$2,now(),now(),now(),now(),'test','test','hash-test',$3,true,'baseline')`, f.endpoint, obs, evidence)
	exec(`INSERT INTO device_homebrew_inventory_heads (device_id,observation_id,history_observation_id,collected_at,content_hash,catalogue_metadata,accepted_at) VALUES ($1,$2,$2,now(),'hash-test','[]',now())`, f.endpoint, obs)
	exec(`INSERT INTO device_homebrew_inventory_current_packages (device_id,kind,tap_key,token,observation_id,first_observed_at,facts) VALUES ($1,'formula','homebrew/core','curl',$2,now(),$3::jsonb)`, f.endpoint, obs, facts)
	return f, router, obs
}

func TestMountedOpenFindingsAcrossIncompleteRefresh(t *testing.T) {
	t.Parallel()
	f, router, obs := mountedFindingFixture(t, `{"installed":[{"version":"8.10.1"}]}`)
	pool := f.h.ApplicationPool()
	answer := &findingAnswer{}
	service := advisory.NewService(pool, answer, answer)
	const first = "OSV-A"
	const second = "OSV-B"
	for _, step := range []struct {
		name    string
		answer  findingAnswer
		want    []string
		expired bool
	}{
		{"complete", findingAnswer{first, false}, []string{first}, false},
		{"partial", findingAnswer{second, true}, []string{first, second}, false},
		{"expired evidence", findingAnswer{"", true}, []string{first, second}, true},
		{"resolved", findingAnswer{}, nil, false},
	} {
		*answer = step.answer
		if _, err := service.Refresh(f.ctx); err != nil {
			t.Fatal(err)
		}
		if step.expired {
			if _, err := pool.Exec(f.ctx, `DELETE FROM advisory_findings WHERE device_id=$1 AND advisory_id='OSV-A'`, f.endpoint); err != nil {
				t.Fatal(err)
			}
		}
		t.Run(step.name, func(t *testing.T) {
			get := func(path string, dest any) {
				t.Helper()
				w := f.request(t, router, http.MethodGet, path, "")
				if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), dest) != nil {
					t.Fatalf("GET %s: %d %s", path, w.Code, w.Body)
				}
			}
			var page advisory.PackageFindingPage
			get("/api/v1/vulnerabilities/packages", &page)
			var ids []string
			for _, item := range page.Items {
				ids = append(ids, item.AdvisoryID)
				if item.Identity != "homebrew/core/curl" || item.AffectedDevices != 1 || item.PackageAffectedDevices != 1 || item.AssessmentIncomplete != answer.partial {
					t.Errorf("package = %+v", item)
				}
			}
			if !slices.Equal(ids, step.want) {
				t.Errorf("packages = %v, want %v", ids, step.want)
			}
			var overview advisory.Overview
			get("/api/v1/vulnerabilities", &overview)
			ids = nil
			for _, item := range overview.Findings {
				ids = append(ids, item.AdvisoryID)
				if item.InstalledVersion != "8.10.1" || item.AffectedInstallations != 1 || item.Severity != "HIGH" {
					t.Errorf("summary = %+v", item)
				}
			}
			if !slices.Equal(ids, step.want) {
				t.Errorf("summary = %v, want %v", ids, step.want)
			}
			const filter = "/api/v1/devices?vulnerabilityKind=formula&vulnerabilityIdentity="
			const identity = "homebrew%2Fcore%2Fcurl"
			for suffix, want := range map[string]bool{identity: len(step.want) > 0, identity + "&vulnerabilityAdvisoryId=OSV-A": len(step.want) > 0, identity + "&vulnerabilityAdvisoryId=OSV-OTHER": false, "other%2Ftap%2Fcurl": false} {
				var list ownerread.DevicePage
				get(filter+suffix, &list)
				if (want && (len(list.Items) != 1 || list.Items[0].ID != f.endpoint.String())) || (!want && len(list.Items) != 0) {
					t.Errorf("device filter %s returned %d devices, want match %t", suffix, len(list.Items), want)
				}
			}
			w := f.requestBody(t, router, http.MethodPost, "/api/v1/exports", uuid.NewString(), `{"model":"vulnerability-findings"}`)
			var job export.Job
			if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &job) != nil {
				t.Fatalf("create: %d %s", w.Code, w.Body)
			}
			path := "/api/v1/exports/" + job.ID + "/"
			var document struct {
				SchemaVersion string
				Rows          []struct {
					AdvisoryID, DeviceID, Severity string
					SourceObservationID            *string
					AssessmentIncomplete           *bool
				}
			}
			get(path+"json", &document)
			if document.SchemaVersion != "brewmdm.materialized-export/v1" || len(document.Rows) != len(step.want) {
				t.Errorf("export = %+v, want %v", document, step.want)
			}
			for i, row := range document.Rows {
				if i >= len(step.want) || row.AdvisoryID != step.want[i] || row.DeviceID != f.endpoint.String() || row.Severity != "HIGH" || row.AssessmentIncomplete == nil || *row.AssessmentIncomplete != answer.partial {
					t.Errorf("export row = %+v, want %v, incomplete %t", row, step.want, answer.partial)
				}
				if step.expired && row.AdvisoryID == first {
					if row.SourceObservationID != nil {
						t.Error("expired finding borrowed an observation")
					}
				} else if row.SourceObservationID == nil || *row.SourceObservationID != obs.String() {
					t.Error("missing original observation")
				}
			}
			w = f.request(t, router, http.MethodGet, path+"csv", "")
			records, err := csv.NewReader(w.Body).ReadAll()
			if err != nil || w.Code != 200 || len(records) != len(step.want)+1 {
				t.Fatalf("CSV: %d %v %v", w.Code, records, err)
			}
			flag := slices.Index(records[0], "assessmentIncomplete")
			id := slices.Index(records[0], "advisoryId")
			if flag < 0 || id < 0 {
				t.Fatalf("missing CSV columns: %v", records[0])
			}
			for i, row := range records[1:] {
				if row[flag] != strconv.FormatBool(answer.partial) || row[id] != strconv.Quote(step.want[i]) {
					t.Errorf("CSV row = %v", row)
				}
			}
		})
	}
}
