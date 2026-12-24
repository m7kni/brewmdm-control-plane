package profiles

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

// A third-party preference domain travels the real intent path: stored as the
// exact built bytes with the domain as its payload type, routed imperatively
// by default and as a declarative legacy-profile asset on an eligible Mac, and
// revised by resubmitting the same identifier.
func TestSaveCustomPreferenceRoutesThroughStoredIntent(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		declarative bool
		route       string
	}{{"imperative", false, "imperative"}, {"declarative legacy-profile asset", true, "declarative"}} {
		t.Run(tc.name, func(t *testing.T) {
			harness := systemExtensionsCanonicalHarness(t)
			ctx := context.Background()
			session := seedProfileOwner(ctx, t, harness)
			enrolment := seedProfileDeliveryTarget(ctx, t, harness)
			routing := RoutingConfig{}
			if tc.declarative {
				if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='15.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolment); err != nil {
					t.Fatal(err)
				}
				if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=true,ddm_client_capabilities=$2 WHERE id=$1`, enrolment, []byte(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}`)); err != nil {
					t.Fatal(err)
				}
				seedProfileCapabilityReport(ctx, t, harness, enrolment)
				if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test')`, enrolment); err != nil {
					t.Fatal(err)
				}
				routing = RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: "https://mdm-assets.brewmdm.uk"}
			}
			service, err := NewService(NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender(), routing), fixtureValidator(t))
			if err != nil {
				t.Fatal(err)
			}
			request := customPreferenceRequest(`{"Enabled":true,"Days":7,"Nested":{"List":["a",1]}}`)
			request.EnrolmentID = enrolment.String()
			response, err := service.SaveCustomPreference(ctx, session, request, "custom-preference-create-key")
			if err != nil {
				t.Fatal(err)
			}
			if response.Assignment.SelectedRoute != tc.route || response.Assignment.Generation != 1 || response.Assignment.Source != "raw_upload" {
				t.Fatalf("assignment=%#v", response.Assignment)
			}
			var stored []byte
			var payloadTypes []string
			var source string
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT raw_profile,payload_types,source FROM mdm_profiles WHERE id=$1`, response.Assignment.ProfileID).Scan(&stored, &payloadTypes, &source); err != nil {
				t.Fatal(err)
			}
			if len(payloadTypes) != 1 || payloadTypes[0] != "com.example.vendor1" || source != "raw_upload" {
				t.Fatalf("payload types=%v source=%s", payloadTypes, source)
			}
			if _, err := fixtureValidator(t).Validate(stored, fixtureTarget()); err != nil {
				t.Fatalf("stored bytes do not revalidate: %v", err)
			}
			replay, err := service.SaveCustomPreference(ctx, session, request, "custom-preference-create-key")
			if err != nil {
				t.Fatal(err)
			}
			first, _ := json.Marshal(response)
			again, _ := json.Marshal(replay)
			if !bytes.Equal(first, again) {
				t.Fatalf("replay changed the response\n%s\n%s", first, again)
			}
			request.Values = []byte(`{"Enabled":false,"Days":7,"Nested":{"List":["a",1]}}`)
			revised, err := service.SaveCustomPreference(ctx, session, request, "custom-preference-revise-key")
			if err != nil {
				t.Fatal(err)
			}
			if revised.Assignment.AssignmentID != response.Assignment.AssignmentID || revised.Assignment.Generation != 2 || revised.Assignment.ProfileID == response.Assignment.ProfileID {
				t.Fatalf("revision=%#v first=%#v", revised.Assignment, response.Assignment)
			}
			request.Domain = "com.apple.finder"
			if _, err := service.SaveCustomPreference(ctx, session, request, "custom-preference-apple-key"); err == nil {
				t.Fatal("Apple domain was accepted")
			}
			var assignments int
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_profile_assignments WHERE enrolment_id=$1`, enrolment).Scan(&assignments); err != nil || assignments != 1 {
				t.Fatalf("assignments=%d err=%v", assignments, err)
			}
		})
	}
}
