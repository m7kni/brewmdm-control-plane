package fleetbrewfilesuite

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/remediation"
)

func TestRemediationSettingsStaleSaveLeavesCurrentSettingsAndAuditIntact(t *testing.T) {
	t.Parallel()
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		config.Remediation = &httpapi.RemediationRoutesConfig{Sessions: kit.sessions, Service: remediation.NewStore(kit.pool), ExpectedOrigin: agentKitOrigin}
	})
	const path = "/api/v1/remediation"
	type settingsView struct {
		Revision                                                            *int64
		GlobalEnabled, ManualHalted, FailureHalted, RemediateKnownExploited bool
		MinimumSeverity                                                     string
		MinimumConfidence                                                   float64
		MinimumDwellSeconds, MaximumEvidenceAgeSeconds                      uint64
		ExcludedPackages                                                    []string
		PromotedRings                                                       []string
		Items                                                               []struct {
			Ring                         string
			Enabled                      bool
			WaveLimit, RateWindowSeconds uint64
			Revision                     *int64
		}
	}
	read := func(t *testing.T) settingsView {
		t.Helper()
		var settings settingsView
		w := kit.console(http.MethodGet, path, "", "")
		if w.Code != http.StatusOK {
			t.Fatalf("read settings: %d %s", w.Code, w.Body)
		}
		if err := json.NewDecoder(w.Body).Decode(&settings); err != nil {
			t.Fatalf("decode settings: %v", err)
		}
		return settings
	}
	put := func(t *testing.T, path string, body map[string]any, revision *int64, want int) {
		t.Helper()
		// On the base the GET has no revision: send its valid unversioned
		// request so the stale-write check reaches the old unconditional save.
		if revision != nil {
			body["expectedRevision"] = *revision
		}
		payload, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		w := kit.console(http.MethodPut, path, string(payload), "")
		if w.Code != want {
			t.Fatalf("PUT %s: got %d %s, want %d", path, w.Code, w.Body, want)
		}
	}
	put(t, path+"/package-exclusions", map[string]any{"identity": "homebrew/core/jq", "excluded": true}, nil, http.StatusNoContent)
	put(t, path+"/promotions/early", map[string]any{"enabled": true, "reason": "Fixture promotion"}, nil, http.StatusNoContent)
	audits := func(t *testing.T, ring string) int {
		t.Helper()
		var n int
		if err := kit.pool.QueryRow(kit.ctx, `SELECT count(*) FROM remediation_configuration_audit WHERE action='settings' AND ring IS NOT DISTINCT FROM NULLIF($1,'')`, ring).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	t.Run("global", func(t *testing.T) {
		before := read(t)
		// A halt set after the editor's read is not a settings save and must survive it.
		if _, err := kit.pool.Exec(kit.ctx, `UPDATE remediation_global_settings SET failure_halted=true WHERE singleton`); err != nil {
			t.Fatal(err)
		}
		count := audits(t, "")
		body := map[string]any{"enabled": true, "manualHalted": true, "remediateKnownExploited": true, "minimumSeverity": "high", "minimumConfidence": 0.9, "minimumDwellSeconds": 3600, "maximumEvidenceAgeSeconds": 86400}
		put(t, path+"/global", body, before.Revision, http.StatusNoContent)
		body["minimumSeverity"] = "critical"
		body["manualHalted"] = false
		put(t, path+"/global", body, before.Revision, http.StatusConflict)
		delete(body, "expectedRevision")
		put(t, path+"/global", body, nil, http.StatusBadRequest)
		current := read(t)
		if current.Revision == nil || before.Revision == nil || *current.Revision == *before.Revision || !current.GlobalEnabled || !current.ManualHalted || !current.FailureHalted || !current.RemediateKnownExploited || current.MinimumSeverity != "high" || current.MinimumConfidence != 0.9 || current.MinimumDwellSeconds != 3600 || current.MaximumEvidenceAgeSeconds != 86400 || !slices.Equal(current.ExcludedPackages, []string{"homebrew/core/jq"}) || !slices.Equal(current.PromotedRings, []string{"early"}) || audits(t, "") != count+1 {
			t.Fatalf("global survivor or audit changed: %+v", current)
		}
	})
	t.Run("ring", func(t *testing.T) {
		// An absent ring has revision zero after the versioned GET is live.
		before := read(t)
		if len(before.Items) != 0 {
			t.Fatalf("expected no saved rings, got %+v", before.Items)
		}
		var empty *int64
		if before.Revision != nil {
			empty = new(int64)
		}
		count := audits(t, "canary")
		body := map[string]any{"enabled": true, "waveLimit": 5, "rateWindowSeconds": 3600}
		put(t, path+"/rings/canary", body, empty, http.StatusNoContent)
		first := read(t)
		if len(first.Items) != 1 {
			t.Fatalf("expected one saved ring, got %+v", first.Items)
		}
		body["rateWindowSeconds"] = 7200
		put(t, path+"/rings/canary", body, first.Items[0].Revision, http.StatusNoContent)
		body["enabled"] = false
		body["waveLimit"] = 1
		put(t, path+"/rings/canary", body, first.Items[0].Revision, http.StatusConflict)
		put(t, path+"/rings/canary", body, empty, http.StatusConflict)
		delete(body, "expectedRevision")
		put(t, path+"/rings/canary", body, nil, http.StatusBadRequest)
		current := read(t)
		if len(current.Items) != 1 {
			t.Fatalf("expected one saved ring, got %+v", current.Items)
		}
		ring := current.Items[0]
		if ring.Revision == nil || first.Items[0].Revision == nil || *ring.Revision == *first.Items[0].Revision || ring.Ring != "canary" || !ring.Enabled || ring.WaveLimit != 5 || ring.RateWindowSeconds != 7200 || audits(t, "canary") != count+2 {
			t.Fatalf("ring survivor or audit changed: %+v", ring)
		}
	})
}
