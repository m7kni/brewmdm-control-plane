package advisory

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// answeringOSV is a synthetic OSV that gives every query the current answer.
func answeringOSV(t *testing.T, answer *string) Provider {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/vulns/OSV-SYNTH-RANGE" {
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "OSV-SYNTH-RANGE", "affected": []any{map[string]any{
				"package":            map[string]string{"ecosystem": "OSS-Fuzz", "name": "espeak-ng"},
				"ecosystem_specific": map[string]string{"severity": "HIGH"},
			}}})
			return
		}
		var batch struct {
			Queries []json.RawMessage
		}
		if r.URL.Path != "/v1/querybatch" || json.NewDecoder(r.Body).Decode(&batch) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		results := make([]json.RawMessage, len(batch.Queries))
		for index := range results {
			results[index] = json.RawMessage(*answer)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	t.Cleanup(server.Close)
	provider, err := NewOSVProvider(server.Client(), server.URL, 0)
	if err != nil {
		t.Fatal(err)
	}
	return provider
}

func TestPartialAnswerKeepsItsFindingAndReportsTheGap(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	harness := startAdvisoryReadSchema(t)
	owner := seedAdvisoryReadSession(ctx, t, harness)
	device, _ := seedAdvisoryReadObservation(ctx, t, harness, owner.UserID, "partial-answer", "1.52.0")
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE device_homebrew_inventory_current_packages SET token = 'espeak-ng' WHERE device_id = $1`, device); err != nil {
		t.Fatal(err)
	}
	mapper, err := NewCatalogueMapper(newlyApprovedCatalogue(t))
	if err != nil {
		t.Fatal(err)
	}
	pool := harness.ApplicationPool()
	answer := ""
	service := NewService(pool, mapper, answeringOSV(t, &answer))
	for _, test := range []struct {
		name, answer string
		incomplete   bool
		states       AssessmentStates
	}{
		{"partial", `{"vulns":[{"id":"OSV-SYNTH-RANGE"}],"next_page_token":"more"}`, true, AssessmentStates{ProviderUnavailable: 1}},
		{"complete", `{"vulns":[{"id":"OSV-SYNTH-RANGE"}]}`, false, AssessmentStates{Findings: 1}},
	} {
		t.Run(test.name, func(t *testing.T) {
			answer = test.answer
			if receipt, err := service.Refresh(ctx); err != nil || receipt.FindingCount != 1 {
				t.Fatalf("refresh = %#v, %v; want one finding", receipt, err)
			}
			reader := NewReadService(pool, 20)
			overview, err := reader.Overview(ctx, owner)
			if err != nil || len(overview.Findings) != 1 || overview.Findings[0].AdvisoryID != "OSV-SYNTH-RANGE" {
				t.Fatalf("overview findings = %#v, %v; want the positive finding", overview.Findings, err)
			}
			if overview.States != test.states {
				t.Errorf("states = %#v, want %#v", overview.States, test.states)
			}
			page, err := reader.PackageFindings(ctx, owner)
			if err != nil {
				t.Fatal(err)
			}
			// Read the wire form: it is what the console and API clients get.
			payload, err := json.Marshal(page)
			if err != nil {
				t.Fatal(err)
			}
			var wire struct {
				Items []struct {
					AdvisoryID           string
					AssessmentIncomplete *bool
				}
			}
			if err := json.Unmarshal(payload, &wire); err != nil || len(wire.Items) != 1 || wire.Items[0].AdvisoryID != "OSV-SYNTH-RANGE" {
				t.Fatalf("package findings = %s, %v; want the positive finding", payload, err)
			}
			if got := wire.Items[0].AssessmentIncomplete; got == nil || *got != test.incomplete {
				t.Errorf("package findings = %s; want assessmentIncomplete %t", payload, test.incomplete)
			}
		})
	}
}
