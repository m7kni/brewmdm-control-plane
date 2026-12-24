package advisory

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRefreshUsesExpandedCataloguePackageVersions(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	harness := startAdvisoryReadSchema(t)
	owner := seedAdvisoryReadSession(ctx, t, harness)
	device, observation := seedAdvisoryReadObservation(ctx, t, harness, owner.UserID, "catalogue-fixture", "0.2.6")
	// The fixture rewrites a package key, which the application role cannot update.
	fixtureWriter := harness.MigrationPool()
	if _, err := fixtureWriter.Exec(ctx, `UPDATE device_homebrew_inventory_current_packages
SET token = 'libyaml', facts = '{"installed":[{"version":"0.2.6"},{"version":"0.2.7"}]}'::jsonb
WHERE device_id = $1 AND token = 'curl'`, device); err != nil {
		t.Fatal(err)
	}
	if _, err := fixtureWriter.Exec(ctx, `INSERT INTO device_homebrew_inventory_current_packages
(device_id,kind,tap_key,token,observation_id,first_observed_at,facts)
VALUES ($1,'formula','fixture/tools','libyaml',$2,clock_timestamp(),'{"installed":[{"version":"0.2.6"}]}'),
       ($1,'formula','homebrew/core','espeak-ng',$2,clock_timestamp(),'{"installed":[{"version":"1.52.0"}]}')`, device, observation); err != nil {
		t.Fatal(err)
	}

	// Only the exact package ecosystem and matching version get an advisory.
	// This response is synthetic; 0.2.7 is not asserted to be a published fix.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/querybatch":
			var batch struct {
				Queries []struct {
					Package struct{ Ecosystem, Name string }
					Version string
				}
			}
			if err := json.NewDecoder(r.Body).Decode(&batch); err != nil || len(batch.Queries) != 3 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			results := make([]json.RawMessage, 0, len(batch.Queries))
			seen := make(map[PackageIdentity]bool)
			for _, q := range batch.Queries {
				id := PackageIdentity{Ecosystem: q.Package.Ecosystem, Name: q.Package.Name, Version: q.Version}
				if id.Ecosystem != "OSS-Fuzz" || seen[id] {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				seen[id] = true
				switch {
				case q.Package.Name == "libyaml" && q.Version == "0.2.6":
					results = append(results, json.RawMessage(`{"vulns":[{"id":"OSV-CATALOGUE-FIXTURE"}]}`))
				case q.Package.Name == "libyaml" && q.Version == "0.2.7",
					q.Package.Name == "espeak-ng" && q.Version == "1.52.0":
					results = append(results, json.RawMessage(`{}`))
				default:
					w.WriteHeader(http.StatusBadRequest)
					return
				}
			}
			_ = json.NewEncoder(w).Encode(map[string][]json.RawMessage{"results": results})
		case "GET /v1/vulns/OSV-CATALOGUE-FIXTURE":
			_, _ = w.Write([]byte(`{"id":"OSV-CATALOGUE-FIXTURE","affected":[{"package":{"ecosystem":"OSS-Fuzz","name":"libyaml"},"versions":["0.2.6"]}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	provider, err := NewOSVProvider(server.Client(), server.URL, 0)
	if err != nil {
		t.Fatal(err)
	}
	mapper, err := NewEmbeddedCatalogueMapper()
	if err != nil {
		t.Fatal(err)
	}
	pool := harness.ApplicationPool()
	receipt, err := NewService(pool, mapper, provider).Refresh(ctx)
	if err != nil || receipt.ProviderState != ProviderAvailable || receipt.FindingCount != 1 || receipt.UnmappedCount != 1 || receipt.AssessedCount != 4 {
		t.Fatalf("refresh = %#v, %v; want one finding, two zero-findings and one unmapped assessment", receipt, err)
	}

	for _, tc := range []struct{ tap, token, version, state, ecosystem, project, advisory string }{
		{"homebrew/core", "libyaml", "0.2.6", "findings", "OSS-Fuzz", "libyaml", "OSV-CATALOGUE-FIXTURE"},
		{"homebrew/core", "libyaml", "0.2.7", "zero-findings", "OSS-Fuzz", "libyaml", ""},
		{"homebrew/core", "espeak-ng", "1.52.0", "zero-findings", "OSS-Fuzz", "espeak-ng", ""},
		{"fixture/tools", "libyaml", "0.2.6", "unmapped", "", "", ""},
	} {
		var state, ecosystem, project, advisoryID, provenance string
		wantProvenance := ""
		if tc.ecosystem != "" {
			wantProvenance = "catalogue:2026-12-20.1:formula:homebrew/core/" + tc.token
		}
		err := pool.QueryRow(ctx, `SELECT a.assessment_state, coalesce(a.upstream_ecosystem,''), coalesce(a.upstream_name,''), coalesce(f.advisory_id,''), coalesce(a.mapping_provenance,'')
FROM advisory_package_assessments a
LEFT JOIN advisory_findings f USING (refresh_id,device_id,observation_id,kind,tap_key,token,installed_version)
WHERE a.refresh_id = $1 AND a.device_id = $2 AND a.tap_key = $3 AND a.token = $4 AND a.installed_version = $5`,
			receipt.ID, device, tc.tap, tc.token, tc.version).Scan(&state, &ecosystem, &project, &advisoryID, &provenance)
		if err != nil || state != tc.state || ecosystem != tc.ecosystem || project != tc.project || advisoryID != tc.advisory || provenance != wantProvenance {
			t.Errorf("%s/%s %s: assessment = (%q, %q, %q, %q, %q), err = %v", tc.tap, tc.token, tc.version, state, ecosystem, project, advisoryID, provenance, err)
		}
	}
}
