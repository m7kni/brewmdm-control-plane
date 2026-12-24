package profiles

import (
	"context"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

// An operator may change the asset origin while a declaration stored under the
// earlier origin is still installed. Delivery follows the configured origin and
// the earlier declaration must remain withdrawable.
func TestDeclarativeRouteFollowsConfiguredOriginAndWithdrawsAcrossOriginChange(t *testing.T) {
	t.Parallel()
	const firstOrigin, secondOrigin = "https://assets.example.test", "https://assets.example.invalid"
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolmentID := seedProfileDeliveryTarget(ctx, t, harness)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='15.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=true,ddm_client_capabilities=$2 WHERE id=$1`, enrolmentID, []byte(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test')`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	first, err := NewService(NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender(), RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: firstOrigin}), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	seedProfileCapabilityReport(ctx, t, harness, enrolmentID)
	delivery, err := first.Upload(ctx, session, enrolmentID.String(), []byte(validProfileXML()), "origin-change-first-key")
	if err != nil {
		t.Fatal(err)
	}
	if delivery.SelectedRoute != string(RouteDeclarative) || delivery.TransitionState != "declarative_apply_pending" {
		t.Fatalf("delivery=%#v", delivery)
	}
	var profileURL string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT revision.payload->>'ProfileURL' FROM mdm_profile_assignments assignment JOIN mdm_declarations declaration ON declaration.id=assignment.profile_declaration_id JOIN mdm_declaration_revisions revision ON revision.id=declaration.current_revision_id WHERE assignment.id=$1`, delivery.AssignmentID).Scan(&profileURL); err != nil {
		t.Fatal(err)
	}
	if profileURL != firstOrigin+"/mdm/v1/profiles/"+delivery.ProfileID {
		t.Fatalf("ProfileURL=%q", profileURL)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET ddm_client_capabilities='{}'::jsonb WHERE id=$1`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	second, err := NewService(NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender(), RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: secondOrigin}), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	changed := []byte(strings.Replace(validProfileXML(), "Example profile", "After origin change", 1))
	withdrawal, err := second.Upload(ctx, session, enrolmentID.String(), changed, "origin-change-second-key")
	if err != nil {
		t.Fatalf("withdrawal across origin change: %v", err)
	}
	if withdrawal.Generation != 2 || withdrawal.TransitionState != "declarative_withdrawal_observation_pending" {
		t.Fatalf("withdrawal=%#v", withdrawal)
	}
}
