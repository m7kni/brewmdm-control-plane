package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/conformance"
	"github.com/m7kni/brewmdm-control-plane/internal/versionceiling"
)

func TestVersionCeilingReadKeepsMissingRevisionsPerEndpoint(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	harness := startLedgerSchemaHarness(t)
	session := seedBaselineOwnerSession(ctx, t, harness, true)
	pool := harness.MigrationPool()
	exec := func(statement string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	digest := make([]byte, 32)
	exec(`INSERT INTO policy_signing_roots(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at)
		SELECT 1,instance_id,$1,$2,1,$3,$4,$5,'active',now() FROM brewmdm_instance_identity WHERE singleton`, make([]byte, 65), digest, make([]byte, 12), make([]byte, 32), make([]byte, 16))
	exec(`INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest)
		VALUES($1,1,$2,now(),1,'p',$3)`, uuid.New(), session.UserID, digest)
	exec(`UPDATE policy_state SET current_baseline_revision=1,active_signing_epoch=1 WHERE singleton`)
	exec(`INSERT INTO policy_version_ceilings(baseline_revision,package_kind,package_identity,maximum_version)
		VALUES(1,'formula','homebrew/core/example','8.4')`)

	seedEndpoint := func(name, installed string, stable *string, outdated bool, currentVersion *string) uuid.UUID {
		t.Helper()
		device, observation := uuid.New(), uuid.New()
		exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
			VALUES($1,$2,'test','active',$3,now(),'macos','/opt/homebrew')`, device, name, session.UserID)
		exec(`INSERT INTO homebrew_inventory_evidence_descriptors(device_id,evidence_digest,codec,raw_byte_length,created_at)
			VALUES($1,$2,'gzip',1,now())`, device, digest)
		exec(`INSERT INTO homebrew_inventory_observations(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
			VALUES($1,$2,now(),now(),now(),now(),'1','5','hash',$3,true,'baseline')`, device, observation, digest)
		exec(`INSERT INTO device_homebrew_inventory_heads(device_id,observation_id,history_observation_id,collected_at,content_hash,catalogue_metadata,accepted_at)
			VALUES($1,$2,$2,now(),'hash',jsonb_build_array(jsonb_build_object('kind','formula','identity','homebrew/core/example','availableVersion',$3::text)),now())`, device, observation, stable)
		if installed != "" {
			exec(`INSERT INTO device_homebrew_inventory_current_packages(device_id,kind,tap_key,token,observation_id,first_observed_at,facts)
				VALUES($1,'formula','homebrew/core','example',$2,now(),jsonb_build_object(
					'installed',jsonb_build_array(jsonb_build_object('version',$3::text,'installedOnRequest',true)),
					'outdated',$4::boolean,'currentVersion',$5::text))`, device, observation, installed, outdated, currentVersion)
		}
		return device
	}
	complete := "8.5_1"
	seedEndpoint("Complete version fixture", "8.0", new("8.5"), true, &complete)

	router := chi.NewRouter()
	if err := MountPolicyTermRoutes(router, &PolicyTermRoutesConfig{
		Sessions: fixedBaselineSessions{session: session}, AgentAuthority: policyTermAgentAuthorityStub{},
		Evidence: policyTermEvidenceStub{}, Activation: policyTermActivationStub{},
		Conformance: policyTermConformanceStub{list: func(context.Context, auth.Session) (conformance.Page, error) { return conformance.Page{}, nil }},
		Remediation: ownerOperationServiceStub{}, CeilingAuthoring: versionCeilingsStub{},
		Ceilings: versionceiling.NewService(harness.ApplicationPool(), 10), ExpectedOrigin: "https://control.example.test", ResponseBytes: 1 << 20,
	}); err != nil {
		t.Fatal(err)
	}
	readBody := func() []byte {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, "/api/v1/policy/version-ceilings", nil).WithContext(ctx)
		addOwnerWaveTwoCredentials(request)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("ceiling read: %d %s", response.Code, response.Body.String())
		}
		return response.Body.Bytes()
	}
	read := func() versionceiling.HeldItem {
		t.Helper()
		body := readBody()
		var page versionceiling.Page
		if err := json.Unmarshal(body, &page); err != nil || len(page.Items) != 1 {
			t.Fatalf("ceiling page: %s (%v)", body, err)
		}
		return page.Items[0]
	}
	assertNewest := func(got versionceiling.Newest, version string, omitted bool) {
		t.Helper()
		if got.State != "observed" || got.Version == nil || *got.Version != version || got.RevisionOmitted != omitted || got.HasIncomparableReports {
			encoded, _ := json.Marshal(got)
			t.Fatalf("newest available = %s; want observed %s with revisionOmitted=%t", encoded, version, omitted)
		}
	}
	// A complete report can resolve the catalogue version from the same endpoint.
	assertNewest(read().NewestAvailable, complete, false)

	// It cannot supply the missing revision for a different endpoint, even at
	// the same upstream version. Both devices still report an above-ceiling update.
	seedEndpoint("Upstream version fixture", "8.0", new("8.5"), true, nil)
	row := read()
	assertNewest(row.NewestAvailable, "8.5", true)
	if row.MaximumVersion != "8.4" || row.Devices != (versionceiling.DeviceCounts{Covered: 2, Installed: 2, HeldBack: 2}) ||
		!slices.Equal(row.Installed, []versionceiling.InstalledVersion{{Version: "8.0", Relation: "within", Devices: 2}}) {
		t.Fatalf("ceiling evidence changed: %+v", row)
	}

	// This endpoint already has the catalogue version and inventory says it
	// is current. Tightening the ceiling neither holds an update nor downgrades it.
	seedEndpoint("Already current version fixture", "8.6_1", new("8.6"), false, nil)
	row = read()
	assertNewest(row.NewestAvailable, "8.6", true)
	wantCounts := versionceiling.DeviceCounts{Covered: 3, Installed: 3, HeldBack: 2, AboveCeiling: 1}
	if row.Devices != wantCounts {
		t.Fatalf("ceiling counts = %+v; want %+v", row.Devices, wantCounts)
	}
	wantInstalled := []versionceiling.InstalledVersion{
		{Version: "8.0", Relation: "within", Devices: 2},
		{Version: "8.6_1", Relation: "above", Devices: 1},
	}
	if !slices.Equal(row.Installed, wantInstalled) {
		t.Fatalf("installed spread = %+v; want %+v", row.Installed, wantInstalled)
	}

	seedEndpoint("Above ceiling fixture", "", new("8.5"), true, nil)
	seedEndpoint("No version reported fixture", "", nil, true, nil)
	seedEndpoint("Incomparable version fixture", "", new("HEAD-abc"), true, nil)
	seedEndpoint("Within ceiling fixture", "", new("8.3"), true, nil)
	other := seedEndpoint("Different catalogue package fixture", "", nil, true, nil)
	exec(`UPDATE device_homebrew_inventory_heads SET catalogue_metadata='[{"kind":"formula","identity":"homebrew/core/other","availableVersion":null}]' WHERE device_id=$1`, other)

	row = read()
	if row.Devices.Covered != 8 || row.Devices.Installed != 3 || row.Devices.HeldBack != 2 ||
		row.Devices.Unproven != 0 || row.Devices.AboveCeiling != 1 || !slices.Equal(row.Installed, wantInstalled) {
		t.Fatalf("catalogue changed installed evidence: %+v", row)
	}
	var wire struct {
		Items []struct {
			Devices struct {
				InstallAboveCeiling *uint64 `json:"installAboveCeiling"`
				InstallUnproven     *uint64 `json:"installUnproven"`
			} `json:"devices"`
		} `json:"items"`
	}
	body := readBody()
	if err := json.Unmarshal(body, &wire); err != nil || len(wire.Items) != 1 {
		t.Fatalf("catalogue ceiling page: %s (%v)", body, err)
	}
	counts := wire.Items[0].Devices
	if counts.InstallAboveCeiling == nil || *counts.InstallAboveCeiling != 1 ||
		counts.InstallUnproven == nil || *counts.InstallUnproven != 2 {
		t.Fatalf("catalogue ceiling counts: want 1 above and 2 unproven: %s", body)
	}

	// Repeat the authorised GET with a revision-bearing ceiling. Change only
	// the catalogue report on the previously unmatched endpoint between reads.
	exec(`INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest)
		VALUES($1,2,$2,now(),1,'revision-ceiling',$3)`, uuid.New(), session.UserID, digest)
	exec(`INSERT INTO policy_version_ceilings(baseline_revision,package_kind,package_identity,maximum_version)
		VALUES(2,'formula','homebrew/core/example','8.4_2')`)
	exec(`UPDATE policy_state SET current_baseline_revision=2 WHERE singleton`)
	for _, scenario := range []struct {
		version         string
		above, unproven uint64
	}{
		{"8.4_1", 1, 3}, // A revision-like suffix does not prove an above-ceiling report.
		{"8.4_2", 1, 3},
		{"8.4_3", 1, 3},
		{"8.3_1", 1, 3}, // Nor does it prove the version is within the ceiling.
		{"8.5_1", 1, 3},
		{"8.5_build", 1, 3},
		{"8.4", 1, 3}, // The revision is missing at the same upstream version.
		{"8.5", 2, 2}, // A genuinely higher upstream version is still above.
		{"8.3", 1, 2},
	} {
		exec(`UPDATE device_homebrew_inventory_heads
			SET catalogue_metadata=jsonb_build_array(jsonb_build_object('kind','formula','identity','homebrew/core/example','availableVersion',$2::text))
			WHERE device_id=$1`, other, scenario.version)
		row = read()
		want := versionceiling.DeviceCounts{Covered: 8, Installed: 3, HeldBack: 2, AboveCeiling: 1,
			InstallAboveCeiling: scenario.above, InstallUnproven: scenario.unproven}
		if row.MaximumVersion != "8.4_2" || row.Scope.PolicyRevision != 2 || row.Devices != want || !slices.Equal(row.Installed, wantInstalled) {
			t.Errorf("catalogue version %q under 8.4_2: got %+v; want counts %+v and unchanged installed spread", scenario.version, row, want)
		}
	}
}
