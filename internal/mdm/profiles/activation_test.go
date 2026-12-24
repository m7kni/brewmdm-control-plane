package profiles

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

func TestProfileActivationFailureRollsBackAssignment(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolment := seedProfileDeliveryTarget(ctx, t, harness)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='15.0'; UPDATE mdm_enrolments SET supervised=true,ddm_client_capabilities='{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}'::jsonb`); err != nil {
		t.Fatal(err)
	}
	seedProfileCapabilityReport(ctx, t, harness, enrolment)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test')`, enrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `CREATE FUNCTION refuse_profile_activation() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.declaration_class='activation' THEN RAISE EXCEPTION 'test activation refusal'; END IF; RETURN NEW; END $$;
CREATE TRIGGER refuse_profile_activation BEFORE INSERT ON mdm_declarations FOR EACH ROW EXECUTE FUNCTION refuse_profile_activation()`); err != nil {
		t.Fatal(err)
	}
	store := NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender(), RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: "https://mdm-assets.brewmdm.uk"})
	service, err := NewService(store, fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), "activation-atomic-refusal"); err == nil || !strings.Contains(err.Error(), "test activation refusal") {
		t.Fatalf("activation failure must abort profile assignment: %v", err)
	}
	var effects int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_profiles)+(SELECT count(*) FROM mdm_profile_assignments)+(SELECT count(*) FROM mdm_declarations)+(SELECT count(*) FROM mdm_enrolment_declaration_manifests)+(SELECT count(*) FROM mdm_profile_route_actions)+(SELECT count(*) FROM mdm_commands)`).Scan(&effects); err != nil || effects != 0 {
		t.Fatalf("activation failure left transaction effects=%d, error=%v", effects, err)
	}
}

func TestProfileDeclarationStatusRejectsMissingDuplicateAndUnreferenced(t *testing.T) {
	for _, test := range []struct {
		name, raw string
		want      bool
	}{
		{"exact", `[{"identifier":"profile","server-token":"token","active":true,"valid":"valid"}]`, true},
		{"missing", `[]`, false},
		{"duplicate", `[{"identifier":"profile","server-token":"token","active":true,"valid":"valid"},{"identifier":"profile","server-token":"token","active":true,"valid":"valid"}]`, false},
		{"packet defect", `[{"identifier":"profile","server-token":"token","active":true,"valid":"valid","reasons":[{"code":"Info.NotReferencedByActivation"}]}]`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			var statuses []profileDeclarationStatus
			if err := json.Unmarshal([]byte(test.raw), &statuses); err != nil {
				t.Fatal(err)
			}
			if got := exactProfileDeclarationStatus(statuses, "profile", "token"); got != test.want {
				t.Fatalf("status accepted=%v, want %v", got, test.want)
			}
		})
	}
}

func TestProfileActivationRepairRespectsDesiredPresence(t *testing.T) {
	t.Parallel()
	for _, present := range []bool{true, false} {
		t.Run(map[bool]string{true: "repair-present", false: "preserve-absent"}[present], func(t *testing.T) {
			harness := startProfileSchema(t)
			ctx := context.Background()
			session := seedProfileOwner(ctx, t, harness)
			enrolment := seedProfileDeliveryTarget(ctx, t, harness)
			if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='15.0'; UPDATE mdm_enrolments SET supervised=true,ddm_client_capabilities='{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}'::jsonb`); err != nil {
				t.Fatal(err)
			}
			seedProfileCapabilityReport(ctx, t, harness, enrolment)
			if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test')`, enrolment); err != nil {
				t.Fatal(err)
			}
			store := NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender(), RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: "https://mdm-assets.brewmdm.uk"})
			service, err := NewService(store, fixtureValidator(t))
			if err != nil {
				t.Fatal(err)
			}
			delivery, err := service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), "activation-repair-present")
			if err != nil {
				t.Fatal(err)
			}
			if !present {
				if _, err := service.Remove(ctx, session, enrolment.String(), delivery.ProfileIdentifier, "activation-preserve-absent"); err != nil {
					t.Fatal(err)
				}
			}
			// Recreate the pre-fix missing-link shape without touching custody.
			if _, err := harness.ApplicationPool().Exec(ctx, `DELETE FROM mdm_declaration_assignments assigned USING mdm_declarations declaration WHERE assigned.declaration_id=declaration.id AND declaration.declaration_class='activation'`); err != nil {
				t.Fatal(err)
			}
			if err := store.Reconcile(ctx); err != nil {
				t.Fatal(err)
			}
			var generation int64
			var activations int
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT generation,(SELECT count(*) FROM mdm_declaration_assignments assigned JOIN mdm_declarations declaration ON declaration.id=assigned.declaration_id WHERE declaration.declaration_class='activation') FROM mdm_profile_assignments WHERE id=$1`, delivery.AssignmentID).Scan(&generation, &activations); err != nil {
				t.Fatal(err)
			}
			wantActivations := 0
			if present {
				wantActivations = 1
			}
			if generation != 2 || activations != wantActivations {
				t.Fatalf("generation=%d activation assignments=%d, want 2/%d", generation, activations, wantActivations)
			}
		})
	}
}
