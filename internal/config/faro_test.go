package config_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

func TestFaroTelemetrySettings(t *testing.T) {
	t.Parallel()
	const origin = "https://faro-collector-test-west-1.grafana.net"
	const marker = "fixture_public-key7"
	const url = origin + "/collect/" + marker
	for _, tc := range []struct {
		name, collector, label, replay string
		wantLabel                      obs.Environment
		wantReplay                     bool
	}{
		{"absent", "", "", "", "", false},
		{"disabled", "", "", "false", "", false},
		{"inherit posture", url, "", "", "production", false},
		{"independent label", url, "preprod", "true", "preprod", true},
		{"ingestion only", url, "production", "false", "production", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := validConfiguration()
			values["BREWMDM_DEPLOYMENT_ENVIRONMENT"] = "production"
			if tc.collector != "" || tc.replay != "" {
				values["BREWMDM_FARO_COLLECTOR_URL"] = tc.collector
			}
			if tc.label != "" {
				values["BREWMDM_TELEMETRY_ENVIRONMENT"] = tc.label
			}
			if tc.replay != "" {
				values["BREWMDM_FARO_REPLAY_ENABLED"] = tc.replay
			}
			process, err := config.LoadOperational(mapLookup(values))
			if err != nil {
				t.Fatal("valid Faro configuration refused")
			}
			faro := process.Faro
			if faro.CollectorURL() != tc.collector || faro.Environment != tc.wantLabel || faro.ReplayEnabled != tc.wantReplay {
				t.Fatal("unexpected Faro collector, telemetry label or replay setting")
			}
			if strings.Contains(fmt.Sprintf("%+v %#v", process, process), marker) {
				t.Fatal("formatted configuration exposes the public ingestion key")
			}
		})
	}
}

func TestFaroRefusesNonCollectorURLs(t *testing.T) {
	t.Parallel()
	const host = "faro-collector-test-west-1.grafana.net"
	const origin = "https://" + host
	const keyPath = "/collect/fixture_public-key7"
	const url = origin + keyPath
	for name, raw := range map[string]string{
		"http":                "http://" + host + keyPath,
		"userinfo":            "https://user@" + host + keyPath,
		"port":                origin + ":443" + keyPath,
		"suffix":              origin + ".example.test" + keyPath,
		"subdomain":           "https://faro-collector-test.other.grafana.net" + keyPath,
		"long label":          "https://faro-collector-" + strings.Repeat("x", 70) + ".grafana.net" + keyPath,
		"empty region":        "https://faro-collector-.grafana.net" + keyPath,
		"missing key":         origin + "/collect/",
		"extra path":          url + "/more",
		"traversal":           origin + "/collect/..",
		"escaped path":        url + "%2F",
		"query":               url + "?q=1",
		"fragment":            url + "#",
		"markup":              url + `"><script>`,
		"header":              url + "\r\nX-Test: invalid",
		"trailing whitespace": url + " ",
	} {
		t.Run(name, func(t *testing.T) {
			values := validConfiguration()
			values["BREWMDM_FARO_COLLECTOR_URL"] = raw
			_, err := config.LoadOperational(mapLookup(values))
			key, cause, ok := config.FailureDetails(err)
			if !ok || key != "BREWMDM_FARO_COLLECTOR_URL" || cause != obs.CauseConfigProviderURL {
				t.Fatal("missing collector URL refusal")
			}
			if strings.Contains(err.Error(), "fixture_public-key7") {
				t.Fatal("collector refusal exposed the public ingestion key")
			}
		})
	}
}
