package appinstall_test

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/micromdm/nanomdm/mdm"
)

func TestAgentPackageExplicitUnsupervisedKeepsCommand(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	f.observeSupervision(t, false)
	got, err := f.service.CreateAgent(f.ctx, f.session, f.input)
	if err != nil || got.Route != "command" || got.CommandUUID == nil || got.DeclarationID != nil || got.State != "pending" {
		t.Fatalf("unsupervised=%+v %v", got, err)
	}
	var bound bool
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT agent.manifest=enterprise.manifest AND agent.package_sha256=enterprise.package_sha256 AND agent.bundle_identifier=enterprise.bundle_identifier AND agent.expected_version=enterprise.expected_version AND enterprise.command_uuid=$2 FROM mdm_agent_package_deliveries agent JOIN mdm_enterprise_application_deliveries enterprise ON enterprise.id=agent.enterprise_delivery_id WHERE agent.id=$1`, got.ID, *got.CommandUUID).Scan(&bound); err != nil || !bound {
		t.Fatalf("imperative material binding=%v %v", bound, err)
	}
}

func agentEffects(t *testing.T, f agentFixture) [5]int {
	t.Helper()
	var counts [5]int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM mdm_agent_package_deliveries),(SELECT count(*) FROM mdm_enterprise_application_deliveries),(SELECT count(*) FROM mdm_declarations),(SELECT count(*) FROM mdm_enrolment_queue),(SELECT count(*) FROM mdm_enrolment_declaration_manifests)`).Scan(&counts[0], &counts[1], &counts[2], &counts[3], &counts[4]); err != nil {
		t.Fatal(err)
	}
	return counts
}

func TestAgentPackageAuthorityAndReadinessFailClosed(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, sql string
		want      error
	}{
		// Package delivery is routine (#1550): the refused session has idled out.
		{"idled-out session", `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day', idle_expires_at=clock_timestamp()-interval '1 second'`, appinstall.ErrForbidden},
		{"disabled identity", `UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp()`, appinstall.ErrForbidden},
		{"non-operator", `UPDATE access_assignments SET role='auditor'`, appinstall.ErrForbidden},
		{"issued rights absent", `DELETE FROM mdm_issued_access_rights`, appinstall.ErrNotFound},
		{"issued rights insufficient", `UPDATE mdm_issued_access_rights SET rights_mask=0`, appinstall.ErrForbidden},
		{"supervision unknown", `UPDATE mdm_enrolments SET supervised=NULL`, appinstall.ErrInvalidDelivery},
		{"not enabled", `DELETE FROM mdm_enrolment_declarative_state`, appinstall.ErrAgentUnavailable},
		{"not advertised", `UPDATE mdm_enrolments SET ddm_client_capabilities='{}'`, appinstall.ErrAgentUnavailable},
		{"unsupported supervised OS", `UPDATE mdm_devices SET os_version='25.0'`, appinstall.ErrInvalidDelivery},
		{"unknown generation", `UPDATE mdm_devices SET authentication_generation=NULL`, appinstall.ErrAgentUnavailable},
		{"checked out", `UPDATE mdm_enrolments SET checked_out=true`, appinstall.ErrNotFound},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newAgentFixture(t)
			if _, err := f.h.MigrationPool().Exec(f.ctx, test.sql); err != nil {
				t.Fatal(err)
			}
			before := agentEffects(t, f)
			got, err := f.service.CreateAgent(f.ctx, f.session, f.input)
			if !errors.Is(err, test.want) || got.ID != "" {
				t.Fatalf("got %+v %v; want %v", got, err, test.want)
			}
			if after := agentEffects(t, f); after != before {
				t.Fatalf("effects after refusal: %v -> %v", before, after)
			}
		})
	}
	t.Run("runtime adapter absent", func(t *testing.T) {
		f := newAgentFixture(t)
		f.service.WithAgentPackageDeclarations(nil)
		before := agentEffects(t, f)
		if _, err := f.service.CreateAgent(f.ctx, f.session, f.input); !errors.Is(err, appinstall.ErrAgentUnavailable) {
			t.Fatalf("missing adapter: %v", err)
		}
		if after := agentEffects(t, f); after != before {
			t.Fatalf("missing runtime fell back: %v -> %v", before, after)
		}
	})
}

func TestAgentPackageTransactionRollbackAndOwnership(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	before := agentEffects(t, f)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `CREATE FUNCTION test_agent_delivery_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected delivery failure'; END $$; CREATE TRIGGER test_agent_delivery_failure BEFORE INSERT ON mdm_agent_package_deliveries FOR EACH ROW EXECUTE FUNCTION test_agent_delivery_failure()`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.CreateAgent(f.ctx, f.session, f.input); err == nil {
		t.Fatal("injected delivery failure accepted")
	}
	if after := agentEffects(t, f); after != before {
		t.Fatalf("orphan desired state/manifest: %v -> %v", before, after)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `DROP TRIGGER test_agent_delivery_failure ON mdm_agent_package_deliveries`); err != nil {
		t.Fatal(err)
	}
	got, err := f.service.CreateAgent(f.ctx, f.session, f.input)
	if err != nil {
		t.Fatal(err)
	}
	engine := declarative.NewPostgresEngine(f.h.ApplicationPool(), false)
	declaration, e := uuid.MustParse(*got.DeclarationID), uuid.MustParse(f.input.EnrolmentID)
	if err := engine.Unassign(f.ctx, declaration, e); !errors.Is(err, declarative.ErrAgentPackageReserved) {
		t.Fatalf("generic withdrawal accepted: %v", err)
	}
	if err := engine.Assign(f.ctx, declaration, e); !errors.Is(err, declarative.ErrAgentPackageReserved) {
		t.Fatalf("generic assignment accepted: %v", err)
	}
	var identifier string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT identifier FROM mdm_declarations WHERE id=$1`, declaration).Scan(&identifier); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Save(f.ctx, declarative.SaveRequest{DeclarationID: declaration, DeclarationType: "com.apple.configuration.package", Identifier: identifier, Payload: []byte(`{"ManifestURL":"https://other.example.test/manifest"}`), EnrolmentIDs: []uuid.UUID{e}}); err == nil {
		t.Fatal("generic revision accepted")
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_agent_package_deliveries SET expected_version='tampered' WHERE id=$1`, got.ID); err == nil {
		t.Fatal("application role changed immutable material")
	}
	before = agentEffects(t, f)
	f.input.ExpectedVersion = "3.0"
	if _, err := f.service.CreateAgent(f.ctx, f.session, f.input); !errors.Is(err, appinstall.ErrAgentConflict) {
		t.Fatalf("competing desired version accepted: %v", err)
	}
	if after := agentEffects(t, f); after != before {
		t.Fatalf("duplicate target left effects: %v -> %v", before, after)
	}
}

func TestAgentPackageAuthenticateDoesNotReuseRetainedSupervision(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	var channel string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, f.input.EnrolmentID).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	// Real Authenticate rotates generation and cascades command-result custody,
	// while the retained normalized supervision fact and inventory remain.
	if err := checkin.NewPostgresService(f.h.ApplicationPool(), nil).Authenticate(f.ctx, &mdm.Authenticate{Enrollment: mdm.Enrollment{UDID: channel}}); err != nil {
		t.Fatal(err)
	}
	var archived int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_issued_access_rights_archive WHERE enrolment_id=$1 AND rights_mask=8191`, f.input.EnrolmentID).Scan(&archived); err != nil || archived != 1 {
		t.Fatalf("issued rights archive=%d %v", archived, err)
	}
	// Isolate the route witness test from the existing enable/issued-right gates.
	// This is fixture re-issuance, not a fabricated command/result identity.
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_enrolments SET enabled=true,token_update_tally=1,topic='topic',push_magic='magic',token_hex='aa' WHERE id=$1`, f.input.EnrolmentID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, f.input.EnrolmentID); err != nil {
		t.Fatal(err)
	}
	before := agentEffects(t, f)
	if _, err := f.service.CreateAgent(f.ctx, f.session, f.input); !errors.Is(err, appinstall.ErrAgentUnavailable) {
		t.Fatalf("retained evidence reused: %v", err)
	}
	if after := agentEffects(t, f); after != before {
		t.Fatalf("stale evidence left effects: %v -> %v", before, after)
	}
	f.observeSupervision(t, true)
	// Fresh supervision cannot revive earlier-generation client capabilities.
	if _, err := f.service.CreateAgent(f.ctx, f.session, f.input); !errors.Is(err, appinstall.ErrAgentUnavailable) {
		t.Fatalf("fresh supervision revived old capabilities: %v", err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `WITH report AS (
 INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation)
 SELECT gen_random_uuid(),e.id,jsonb_build_object('StatusItems',jsonb_build_object('management.client-capabilities',e.ddm_client_capabilities),'Errors','[]'::jsonb),sha256(e.id::text::bytea),d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$1 RETURNING id,enrolment_id
 ) INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,report_id,observed_at) SELECT e.id,'management.client-capabilities','management.client-capabilities',e.ddm_client_capabilities,r.id,clock_timestamp() FROM report r JOIN mdm_enrolments e ON e.id=r.enrolment_id
 ON CONFLICT(enrolment_id,path) DO UPDATE SET value=EXCLUDED.value,report_id=EXCLUDED.report_id,observed_at=EXCLUDED.observed_at`, f.input.EnrolmentID); err != nil {
		t.Fatal(err)
	}
	if got, err := f.service.CreateAgent(f.ctx, f.session, f.input); err != nil || got.Route != "declaration" {
		t.Fatalf("fresh producer did not restore route: %+v %v", got, err)
	}
}
