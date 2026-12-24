package mdmreadsuite

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cohort"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/micromdm/plist"
)

func TestCohortHTTPAuthorityRegressions(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"retained-pending", "pppc-semantic", "declaration-custody", "app-park-reinclude", "override-retains-grant"} {
		t.Run(scenario, func(t *testing.T) {
			f, s, engine, declaration, call := cohortHTTPFixture(t)
			ctx := f.ctx
			pool := f.h.ApplicationPool()
			proposal := cohort.Proposal{Workload: cohort.Workload{ID: uuid.NewString(), Kind: cohort.DeclarationWorkload, Roles: []string{"server"}}, SourceID: declaration.String()}
			preview := func(ps ...cohort.Proposal) cohort.Preview {
				t.Helper()
				response := call(http.MethodPost, "/api/v1/mdm/cohorts/previews", cohort.Request{Workloads: ps}, true)
				var p cohort.Preview
				if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &p) != nil {
					t.Fatalf("preview %d %s", response.Code, response.Body.String())
				}
				return p
			}
			publish := func(p cohort.Preview, override string) cohort.Publication {
				t.Helper()
				response := call(http.MethodPost, "/api/v1/mdm/cohorts/previews/"+p.ID+"/publish", map[string]string{"overrideReason": override}, true)
				var v cohort.Publication
				if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &v) != nil {
					t.Fatalf("publish %d %s", response.Code, response.Body.String())
				}
				return v
			}
			reconcile := func(p cohort.Publication) cohort.Publication {
				t.Helper()
				response := call(http.MethodPost, "/api/v1/mdm/cohorts/publications/"+p.ID+"/reconcile", map[string]string{}, true)
				var v cohort.Publication
				if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &v) != nil {
					t.Fatalf("reconcile %d %s", response.Code, response.Body.String())
				}
				return v
			}

			switch scenario {
			case "retained-pending", "app-park-reinclude":
				apps, err := appinstall.NewService(pool, "https://console.example.test")
				if err != nil {
					t.Fatal(err)
				}
				s.WithMaterializer(cohort.Materializer{Applications: apps})
				d, err := apps.Create(ctx, f.session, appinstall.Input{EnrolmentID: uuid.MustParse(agentRouteEnrolment).String(), Package: appinstall.Package{URL: "https://packages.example.test/regression.pkg", SHA256: sha256.Sum256([]byte("fixture package")), Size: 19}, BundleIdentifier: "com.example.http.regression", ExpectedVersion: "1.0"})
				if err != nil {
					t.Fatal(err)
				}
				proposal.Kind = cohort.AppWorkload
				proposal.SourceID = d.ID
				a := publish(preview(proposal), "")
				if scenario == "retained-pending" {
					b := proposal
					b.ID = uuid.NewString()
					p := preview(b)
					if p.Publishable || p.Counts.Conflicting != 1 {
						t.Fatalf("pending app ignored by HTTP preview: %+v", p)
					}
					return
				}
				if v := reconcile(a); v.Materialised != 1 {
					t.Fatalf("initial app: %+v", v)
				}
				proposal.Roles = []string{"laptop"}
				reconcile(publish(preview(proposal), ""))
				proposal.Roles = []string{"server"}
				c := publish(preview(proposal), "")
				reconcile(c)
				var executable bool
				if err = pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_cohort_outbox o JOIN mdm_cohort_desired_revisions r ON r.id=o.revision_id JOIN mdm_enterprise_application_deliveries d ON d.id=o.native_id JOIN mdm_commands c ON c.command_uuid=d.command_uuid JOIN mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=d.enrolment_id WHERE r.publication_id=$1 AND q.state='queued')`, c.ID).Scan(&executable); err != nil || !executable {
					t.Fatalf("HTTP reinclude lacks executable command: %v %v", executable, err)
				}
			case "pppc-semantic":
				limits, err := adminapi.CohortLimitsV1()
				if err != nil {
					t.Fatal(err)
				}
				// #nosec G115 -- validated sole authority rejects values above the native integer maximum.
				validator, err := profiles.NewValidator(int(limits.RequestBytes))
				if err != nil {
					t.Fatal(err)
				}
				s.WithMaterializer(cohort.Materializer{Profiles: layercompose.NewAuthoring(pool, validator, nil)})
				ps := []cohort.Proposal{}
				for _, authorization := range []string{"Allow", "Deny"} {
					identifier := "com.example.http." + uuid.NewString()
					raw, err := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier, "PayloadUUID": uuid.NewString(), "PayloadDisplayName": "Privacy", "PayloadContent": []any{map[string]any{"PayloadType": "com.apple.TCC.configuration-profile-policy", "PayloadVersion": 1, "PayloadIdentifier": identifier + ".payload", "PayloadUUID": uuid.NewString(), "Services": map[string]any{"AddressBook": []any{map[string]any{"Identifier": "com.example.app", "IdentifierType": "bundleID", "CodeRequirement": "identifier com.example.app", "Authorization": authorization}}}}}})
					if err != nil {
						t.Fatal(err)
					}
					p, err := validator.ValidateForLayer(raw)
					if err != nil {
						t.Fatal(err)
					}
					id := uuid.New()
					if _, err = pool.Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source)VALUES($1,$2,$3,$4,$5,$6,$7,'raw_upload')`, id, p.ProfileIdentifier, p.ProfileUUID, p.DisplayName, p.Raw, p.RawSHA256[:], p.PayloadTypes); err != nil {
						t.Fatal(err)
					}
					ps = append(ps, cohort.Proposal{Workload: cohort.Workload{ID: uuid.NewString(), Kind: cohort.ProfileWorkload, Roles: []string{"server"}}, SourceID: id.String()})
				}
				p := preview(ps...)
				if p.Publishable || p.Counts.Conflicting != 2 {
					t.Fatalf("HTTP PPPC conflict omitted: %+v", p)
				}
			case "declaration-custody":
				reconcile(publish(preview(proposal), ""))
				// A direct unassignment is refused for the cohort-owned row, so the
				// cohort removes it before an operator assigns a replacement.
				if err := engine.Unassign(ctx, declaration, uuid.MustParse(agentRouteEnrolment)); !errors.Is(err, declarative.ErrCohortOwnedAssignment) {
					t.Fatalf("direct unassignment of the cohort-owned row = %v", err)
				}
				removeCohortOwnedAssignment(ctx, t, pool, engine, declaration, uuid.MustParse(agentRouteEnrolment))
				if err := engine.Assign(ctx, declaration, uuid.MustParse(agentRouteEnrolment)); err != nil {
					t.Fatal(err)
				}
				var operator uuid.UUID
				if err := pool.QueryRow(ctx, `SELECT id FROM mdm_declaration_assignments WHERE declaration_id=$1 AND enrolment_id=$2`, declaration, uuid.MustParse(agentRouteEnrolment)).Scan(&operator); err != nil {
					t.Fatal(err)
				}
				proposal.Roles = []string{"laptop"}
				reconcile(publish(preview(proposal), ""))
				var exists bool
				if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_declaration_assignments WHERE id=$1)`, operator).Scan(&exists); err != nil || !exists {
					t.Fatalf("HTTP withdrawal deleted operator assignment: %v %v", exists, err)
				}
			case "override-retains-grant":
				a := publish(preview(proposal), "")
				proposal.IncludeGroups = []string{uuid.NewString()}
				b := publish(preview(proposal), "Retain the unresolved target's exact accepted work.")
				v := reconcile(b)
				if v.Materialised != 1 || v.Superseded != 0 {
					t.Fatalf("HTTP override stranded retained grant: %+v", v)
				}
				response := call(http.MethodGet, "/api/v1/mdm/cohorts/publications/"+a.ID, nil, true)
				var prior cohort.Publication
				if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &prior) != nil || prior.Materialised != 1 || prior.Superseded != 0 {
					t.Fatalf("prior grant readback lost: %d %s", response.Code, response.Body.String())
				}
			}
		})
	}
}
