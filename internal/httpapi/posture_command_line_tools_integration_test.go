package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/devicefacts"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
)

func TestPostureCommandLineToolsMounted(t *testing.T) {
	t.Parallel()
	h := startLedgerSchemaHarness(t)
	limits, err := adminapi.PostureLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	service, err := posture.NewService(h.ApplicationPool(), limits)
	if err != nil {
		t.Fatal(err)
	}
	f := newLifecycleFactsFixture(t.Context(), t, h, func(config *RouterConfig) {
		config.Posture = &PostureRoutesConfig{Sessions: config.DeviceFacts.Sessions, Service: service, ExpectedOrigin: config.DeviceFacts.ExpectedOrigin}
	})
	id, bearer := uuid.NewString(), bytes.Repeat([]byte{3}, 32)
	f.seedEndpoint(t, id, "Fixture Mac", bearer, "macos", "/opt/homebrew")

	type verdictSummary struct {
		State  string
		Reason string
		Rules  []struct{ RuleID, State, Reason string }
	}
	type toolEvidence struct {
		State       string    `json:"state"`
		Version     *string   `json:"version"`
		CollectedAt time.Time `json:"collectedAt"`
	}
	read := func(target string, want *toolEvidence) verdictSummary {
		t.Helper()
		res := f.ownerRequest("/api/v1/posture/devices/" + target)
		var body struct {
			Device struct{ Verdict verdictSummary }
			Tools  json.RawMessage `json:"commandLineTools"`
		}
		if err := json.Unmarshal(res.Body.Bytes(), &body); res.Code != http.StatusOK || err != nil || len(body.Device.Verdict.Rules) == 0 {
			t.Fatalf("posture read: HTTP %d, decode %v: %s", res.Code, err, res.Body)
		}
		if want == nil {
			if body.Tools != nil {
				t.Fatalf("posture read reported tools from non-decisive evidence: %s", body.Tools)
			}
		} else {
			var got toolEvidence
			if err := json.Unmarshal(body.Tools, &got); err != nil || !reflect.DeepEqual(got, *want) || len(factsV4Members(t, body.Tools)) != 3 {
				t.Fatalf("posture read did not report the current v4 Command Line Tools observation: got %s, want %+v", body.Tools, want)
			}
		}
		return body.Device.Verdict
	}
	post := func(raw []byte, status int) {
		t.Helper()
		res := f.post(raw, bearer)
		if res.Code != status {
			t.Fatalf("report HTTP %d, want %d: %s", res.Code, status, res.Body)
		}
		if status == http.StatusOK {
			var receipt devicefacts.ReportResult
			if err := json.Unmarshal(res.Body.Bytes(), &receipt); err != nil || !receipt.BecameCurrent {
				t.Fatalf("report did not become the current head: %s", res.Body)
			}
		}
	}
	v4 := readDeviceFactsV4Fixture(t, "device-facts-macos-v4.json")
	postV4 := func(at time.Time, state string, version *string) {
		t.Helper()
		fields := factsV4Members(t, stampDeviceFactsV4Fixture(t, v4, at))
		var path any
		if state == "installed" {
			path = "/Library/Developer/CommandLineTools"
		}
		fields["commandLineTools"] = map[string]any{"state": state, "version": version, "path": path}
		raw, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		post(raw, http.StatusOK)
	}

	baseline := read(id, nil) // no report
	at := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	postV4(at.AddDate(-10, 0, 0), "not-installed", nil) // accepted now, but collected long ago
	read(id, nil)
	postV4(at, "not-installed", nil)
	missing := &toolEvidence{State: "not-installed", CollectedAt: at}
	if got := read(id, missing); !reflect.DeepEqual(got, baseline) {
		t.Fatalf("report-only observation changed verdict: before %+v, after %+v", baseline, got)
	}

	// The same agent's head serves the enrolled record only after a trusted link.
	enrolment, channel := uuid.NewString(), uuid.NewString()
	f.exec(t, `INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,authentication_generation)
	 VALUES ($1,'macOS','27.0','macos','Mac',gen_random_uuid())`, channel)
	f.exec(t, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,checked_out,topic,push_magic,token_hex,token_update_tally,last_seen_at)
	 VALUES ($1,$2,$2,'device',true,false,'topic','magic','aa',1,clock_timestamp())`, enrolment, channel)
	beforeLink := read(enrolment, nil)
	f.exec(t, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
	 VALUES (gen_random_uuid(),$1,$2,'verified','verified','{}',sha256(convert_to('fixture','UTF8')),clock_timestamp())`, channel, id)
	// Linking has its own impact on the existing Homebrew rules. Compare the
	// enrolled verdict across subsequent CLT observations after the link.
	linked := read(enrolment, missing)
	if len(linked.Rules) != len(beforeLink.Rules) {
		t.Fatal("finding appeared as a posture rule")
	}

	for i, state := range []string{"incomplete", "undetermined"} {
		postV4(at.Add(time.Duration(i+1)*time.Second), state, nil)
		if got := read(enrolment, nil); !reflect.DeepEqual(got, linked) {
			t.Fatalf("CLT changed enrolled verdict: before %+v, after %+v", linked, got)
		}
	}
	installedAt := at.Add(3 * time.Second)
	version := "27.0.0.0.1.1000000000"
	postV4(installedAt, "installed", &version)
	read(id, &toolEvidence{State: "installed", CollectedAt: installedAt, Version: &version})
	postV4(installedAt.Add(time.Second), "installed", nil)
	read(id, &toolEvidence{State: "installed", CollectedAt: installedAt.Add(time.Second)})

	legacy := readDeviceFactsV4Fixture(t, "device-facts-macos-v3.json")
	post(stampDeviceFactsV4Fixture(t, legacy, at.Add(5*time.Second)), http.StatusOK)
	read(enrolment, nil) // the superseded v4 report cannot supply a finding
	fields := factsV4Members(t, stampDeviceFactsV4Fixture(t, v4, at.Add(6*time.Second)))
	delete(fields, "commandLineTools")
	partial, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	post(partial, http.StatusBadRequest)
	read(enrolment, nil)

	res := f.ownerRequest("/api/v1/openapi.json")
	var document struct {
		Components struct {
			Schemas map[string]struct {
				Required   []string
				Properties map[string]json.RawMessage
			}
		}
	}
	if err := json.Unmarshal(res.Body.Bytes(), &document); res.Code != http.StatusOK || err != nil {
		t.Fatalf("OpenAPI read: HTTP %d, decode %v", res.Code, err)
	}
	schema := document.Components.Schemas["PostureDeviceView"]
	if schema.Properties["commandLineTools"] == nil || slices.Contains(schema.Required, "commandLineTools") || document.Components.Schemas["PostureVerdict"].Properties["commandLineTools"] != nil {
		t.Fatal("OpenAPI must describe the optional observation outside the posture verdict")
	}
}
