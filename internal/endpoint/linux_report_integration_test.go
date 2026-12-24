package endpoint_test

import (
	"bytes"
	"embed"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/devicefacts"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/inventory"
)

// linux-agent-reports.v1.json is copied unchanged from the Linux agent's
// Tests/Fixtures. A test there compares it with what the agent sends, so a
// change on either side needs a new copy here.
//
//go:embed testdata/linux-agent-reports.v1.json
var linuxAgentFixtures embed.FS

type linuxAgentReports struct {
	ReaderV10, ReaderV9          json.RawMessage
	Inventory, InventoryAfterGap json.RawMessage
	DeviceFacts                  json.RawMessage
}

// readLinuxAgentReports gives the fixture's messages to one device. Only the
// reader candidates name a device: a report belongs to the device of its session.
func readLinuxAgentReports(t *testing.T, device, key string) linuxAgentReports {
	t.Helper()
	raw, err := linuxAgentFixtures.ReadFile("testdata/linux-agent-reports.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	for placeholder, id := range map[string]string{
		"123e4567-e89b-42d3-a456-426614174004": device, "123e4567-e89b-42d3-a456-426614174005": key,
	} {
		if bytes.Count(raw, []byte(placeholder)) != 2 {
			t.Fatalf("the fixture does not name %s twice", placeholder)
		}
		raw = bytes.ReplaceAll(raw, []byte(placeholder), []byte(id))
	}
	var reports linuxAgentReports
	if err := json.Unmarshal(raw, &reports); err != nil {
		t.Fatal(err)
	}
	return reports
}

// A Linux machine enrols with its token, then opens sessions with its own key
// and sends what the Linux agent sends. The server keeps one device and one
// observation for each collection, however often a report arrives.
func TestLinuxAgentReportsReachItsDevice(t *testing.T) {
	fixture := newPreauthorizedEnrollmentFixture(t)
	pool := fixture.harness.ApplicationPool()
	token := mintLinuxTokensFor(t, fixture, "production", 1)[0]
	host := *newClaimingMac(t, newClaimRouter(t, fixture), "")
	host.variant = "production"
	enrolled := readyLinuxCompletion(t, host, token.Capability, "build host").enrol(t)

	agent := &projectionMac{f: fixture, key: host.key, router: chi.NewRouter(), device: uuid.MustParse(enrolled.DeviceID), keyID: uuid.MustParse(enrolled.KeyID)}
	routes, err := httpapi.NewAgentRoutesConfig(pool, audit.NewPostgresAppender(), testEnrollmentPolicyRecorder(), erasureHTTPTestOrigin)
	if err != nil {
		t.Fatal(err)
	}
	if err := httpapi.MountAgentRoutes(agent.router, routes); err != nil {
		t.Fatal(err)
	}
	authority := httpapi.NewAgentSessionAuthorizer(pool)
	if err := httpapi.MountAgentWaveTwoRoutes(agent.router, httpapi.AgentWaveTwoRoutesConfig{
		Authority: authority, Inventory: httpapi.NewAgentInventoryHTTPService(inventory.NewService(pool, audit.NewPostgresAppender())),
		Policy: struct{ httpapi.AgentPolicyHTTPService }{}, Compliance: httpapi.NewAgentComplianceHTTPService(nil),
	}); err != nil {
		t.Fatal(err)
	}
	if err := httpapi.MountDeviceFactsRoutes(agent.router, httpapi.DeviceFactsRoutesConfig{
		Authority: authority, Sessions: auth.NewStore(pool), Service: devicefacts.NewService(pool), ExpectedOrigin: erasureHTTPTestOrigin,
	}); err != nil {
		t.Fatal(err)
	}
	reports := readLinuxAgentReports(t, enrolled.DeviceID, enrolled.KeyID)

	// The agent offers the newer reader first. Only this named refusal makes it offer the older one.
	openSession := func(name string) string {
		t.Helper()
		refused := agent.send(http.MethodPost, "/agent/v1/authentication/challenges", "", "", reports.ReaderV10)
		var refusal struct{ Error string }
		if err := json.Unmarshal(refused.Body.Bytes(), &refusal); err != nil || refused.Code != http.StatusConflict || refusal.Error != "reader-pair-required" {
			t.Fatalf("%s: reader v10 = %d %s, want 409 reader-pair-required", name, refused.Code, refused.Body)
		}
		return agent.open(t, name, reports.ReaderV9)
	}
	report := func(session, path string, body []byte, want string) {
		t.Helper()
		response := agent.send(http.MethodPost, path, session, "", body)
		var answer struct{ Status string }
		if err := json.Unmarshal(response.Body.Bytes(), &answer); err != nil || response.Code != http.StatusOK || answer.Status != want {
			t.Fatalf("report to %s = %d %s, want %s", path, response.Code, response.Body, want)
		}
	}
	const inventoryPath, factsPath = "/agent/v1/inventory/homebrew/snapshots", "/agent/v1/device-facts"
	wantStored := func(observations, facts int, version string) {
		t.Helper()
		var devices, gotObservations, gotFacts int
		var current string
		if err := pool.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM managed_endpoints),
			(SELECT count(*) FROM homebrew_inventory_observations WHERE device_id=$1),(SELECT count(*) FROM device_fact_observations WHERE device_id=$1),
			(SELECT string_agg(facts->>'linkedVersion',',') FROM device_homebrew_inventory_current_packages WHERE device_id=$1)`, enrolled.DeviceID).Scan(&devices, &gotObservations, &gotFacts, &current); err != nil {
			t.Fatal(err)
		}
		if devices != 1 || gotObservations != observations || gotFacts != facts || current != version {
			t.Fatalf("stored %d devices, %d observations, %d facts, current tree %q; want 1, %d, %d, %q",
				devices, gotObservations, gotFacts, current, observations, facts, version)
		}
	}

	first := openSession("first")
	report(first, inventoryPath, reports.Inventory, "committed")
	report(first, inventoryPath, reports.Inventory, "replayed")
	report(first, factsPath, reports.DeviceFacts, "committed")
	report(first, factsPath, reports.DeviceFacts, "replayed")
	wantStored(1, 1, "2.2.1")

	// After the gap the agent has no session, and the one report that it makes then becomes current.
	if _, err := fixture.harness.MigrationPool().Exec(t.Context(), `UPDATE device_sessions SET status='revoked',revoked_at=clock_timestamp() WHERE device_id=$1`, enrolled.DeviceID); err != nil {
		t.Fatal(err)
	}
	if response := agent.send(http.MethodPost, inventoryPath, first, "", reports.InventoryAfterGap); response.Code != http.StatusUnauthorized {
		t.Fatalf("report with an ended session = %d, want 401", response.Code)
	}
	second := openSession("after-gap")
	report(second, inventoryPath, reports.InventoryAfterGap, "committed")
	report(second, inventoryPath, reports.InventoryAfterGap, "replayed")
	wantStored(2, 1, "2.2.2")
}
