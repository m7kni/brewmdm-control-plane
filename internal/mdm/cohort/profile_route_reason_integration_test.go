package cohort

import (
	"encoding/json"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/micromdm/plist"
)

// The reason on the wire is the closed profiles.SelectRoute vocabulary. The
// test reads the serialised decision, the surface the builder preview consumes,
// and asserts only that vocabulary, never the product floor's value.
func TestPreviewProfileDecisionCarriesPredictedRouteReason(t *testing.T) {
	t.Parallel()
	service, h, owner, request, enrolment := publicationFixture(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	identifier := "com.example.cohort.route-reason"
	raw, err := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier, "PayloadUUID": uuid.NewString(), "PayloadDisplayName": "Route reason", "PayloadContent": []any{map[string]any{"PayloadType": "com.apple.applicationaccess", "PayloadVersion": 1, "PayloadIdentifier": identifier + ".restrictions", "PayloadUUID": uuid.NewString(), "allowCamera": false}}})
	if err != nil {
		t.Fatal(err)
	}
	profile, err := service.profileValidator.ValidateForLayer(raw)
	if err != nil {
		t.Fatal(err)
	}
	profileID := uuid.New()
	if _, err = pool.Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source)VALUES($1,$2,$3,$4,$5,$6,$7,'raw_upload')`, profileID, profile.ProfileIdentifier, profile.ProfileUUID, profile.DisplayName, profile.Raw, profile.RawSHA256[:], profile.PayloadTypes); err != nil {
		t.Fatal(err)
	}
	profileWorkload := uuid.NewString()
	declarationWorkload := request.Workloads[0].ID
	request.Workloads = append(request.Workloads, Proposal{Workload: Workload{ID: profileWorkload, Kind: ProfileWorkload, Roles: []string{"server"}}, SourceID: profileID.String()})
	author := layercompose.NewAuthoring(pool, service.profileValidator, nil)
	routing := profiles.NewPostgresStore(pool, audit.NewPostgresAppender(), profiles.RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: "https://mdm-assets.brewmdm.uk"})
	service.WithMaterializer(Materializer{Profiles: author, ProfileRouting: routing, Declarations: declarative.NewPostgresEngine(pool, false)})

	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	reasonOf := func(workload string) (string, bool) {
		t.Helper()
		preview, err := service.Preview(ctx, owner, request)
		if err != nil {
			t.Fatal(err)
		}
		page, err := service.PreviewPage(ctx, owner, preview.ID, "")
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range page.Items {
			if item.WorkloadID != workload || item.EnrolmentID != enrolment.String() {
				continue
			}
			encoded, err := json.Marshal(item)
			if err != nil {
				t.Fatal(err)
			}
			var wire map[string]any
			if err = json.Unmarshal(encoded, &wire); err != nil {
				t.Fatal(err)
			}
			reason, present := wire["profileRouteReason"]
			text, _ := reason.(string)
			return text, present
		}
		t.Fatalf("no decision for workload %s on the target", workload)
		return "", false
	}

	// No declarative state yet: the declarative route cannot be used.
	if reason, _ := reasonOf(profileWorkload); reason != string(profiles.RouteImperativeCapabilityUnavailable) {
		t.Fatalf("without declarative state reason=%q", reason)
	}
	if reason, present := reasonOf(declarationWorkload); present || reason != "" {
		t.Fatalf("a declaration decision carries a profile route reason=%q", reason)
	}

	// Declarative state below the product floor keeps the imperative route.
	exec(`UPDATE mdm_devices SET os_version='14.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolment)
	exec(`INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test')`, enrolment)
	if reason, _ := reasonOf(profileWorkload); reason != string(profiles.RouteImperativeBelowProductFloor) {
		t.Fatalf("below the product floor reason=%q", reason)
	}

	// A capable macOS 15 target with a ready profile host is eligible.
	exec(`UPDATE mdm_devices SET os_version='15.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolment)
	exec(`UPDATE mdm_enrolments SET ddm_client_capabilities=$2 WHERE id=$1`, enrolment, []byte(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}`))
	exec(`WITH report AS (
 INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation)
 SELECT gen_random_uuid(),e.id,jsonb_build_object('StatusItems',jsonb_build_object('management.client-capabilities',e.ddm_client_capabilities),'Errors','[]'::jsonb),sha256(e.id::text::bytea),d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$1 RETURNING id,enrolment_id
 ) INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,report_id,observed_at) SELECT e.id,'management.client-capabilities','management.client-capabilities',e.ddm_client_capabilities,r.id,clock_timestamp() FROM report r JOIN mdm_enrolments e ON e.id=r.enrolment_id`, enrolment)
	if reason, _ := reasonOf(profileWorkload); reason != string(profiles.RouteDeclarativeEligible) {
		t.Fatalf("eligible target reason=%q", reason)
	}
}
