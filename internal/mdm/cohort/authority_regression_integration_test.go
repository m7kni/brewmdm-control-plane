package cohort

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
	"reflect"
	"strings"
	"testing"
	"time"
)

func acceptRegression(t *testing.T, s *Service, owner auth.Session, r Request, override string) (Publication, string) {
	t.Helper()
	p, e := s.Preview(t.Context(), owner, r)
	if e != nil {
		t.Fatal(e)
	}
	pub, e := s.Publish(t.Context(), owner, p.ID, override)
	if e != nil {
		t.Fatal(e)
	}
	var item string
	e = s.pool.QueryRow(t.Context(), `SELECT o.id::text FROM mdm_cohort_outbox o JOIN mdm_cohort_desired_revisions r ON r.id=o.revision_id WHERE r.publication_id=$1`, pub.ID).Scan(&item)
	if e != nil && override == "" {
		t.Fatal(e)
	}
	return pub, item
}
func regressionApp(t *testing.T, s *Service, h *testdb.Harness, owner auth.Session, enrolment uuid.UUID) Proposal {
	t.Helper()
	return regressionNamedApp(t, s, h, owner, enrolment, "com.example.regression", "1.0")
}
func regressionNamedApp(t *testing.T, s *Service, h *testdb.Harness, owner auth.Session, enrolment uuid.UUID, bundle, version string) Proposal {
	t.Helper()
	apps, e := appinstall.NewService(h.ApplicationPool(), "https://console.example.test")
	if e != nil {
		t.Fatal(e)
	}
	s.WithMaterializer(Materializer{Applications: apps})
	d, e := apps.Create(t.Context(), owner, appinstall.Input{EnrolmentID: enrolment.String(), Package: appinstall.Package{URL: "https://packages.example.test/cohort.pkg", SHA256: sha256.Sum256([]byte("package")), Size: 17}, BundleIdentifier: bundle, ExpectedVersion: version})
	if e != nil {
		t.Fatal(e)
	}
	return Proposal{Workload: Workload{ID: uuid.NewString(), Kind: AppWorkload, Roles: []string{"server"}}, SourceID: d.ID}
}
func regressionPPPC(t *testing.T, s *Service, authorization string) Proposal {
	t.Helper()
	return regressionPPPCForApp(t, s, "com.example.app", authorization)
}

func regressionPPPCForApp(t *testing.T, s *Service, bundleID, authorization string) Proposal {
	t.Helper()
	identifier := "com.example.pppc." + uuid.NewString()
	raw, e := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier, "PayloadUUID": uuid.NewString(), "PayloadDisplayName": "Privacy", "PayloadContent": []any{map[string]any{"PayloadType": "com.apple.TCC.configuration-profile-policy", "PayloadVersion": 1, "PayloadIdentifier": identifier + ".payload", "PayloadUUID": uuid.NewString(), "Services": map[string]any{"AddressBook": []any{map[string]any{"Identifier": bundleID, "IdentifierType": "bundleID", "CodeRequirement": "identifier " + bundleID, "Authorization": authorization}}}}}})
	if e != nil {
		t.Fatal(e)
	}
	p, e := s.profileValidator.ValidateForLayer(raw)
	if e != nil {
		t.Fatal(e)
	}
	id := uuid.New()
	_, e = s.pool.Exec(t.Context(), `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source)VALUES($1,$2,$3,$4,$5,$6,$7,'raw_upload')`, id, p.ProfileIdentifier, p.ProfileUUID, p.DisplayName, p.Raw, p.RawSHA256[:], p.PayloadTypes)
	if e != nil {
		t.Fatal(e)
	}
	return Proposal{Workload: Workload{ID: uuid.NewString(), Kind: ProfileWorkload, Roles: []string{"server"}}, SourceID: id.String()}
}
func TestRegressionPendingRetainedResourceConflicts(t *testing.T) {
	t.Parallel()
	s, h, o, _, e := publicationFixture(t)
	a := regressionApp(t, s, h, o, e)
	acceptRegression(t, s, o, Request{[]Proposal{a}}, "")
	b := a
	b.ID = uuid.NewString()
	p, err := s.Preview(t.Context(), o, Request{[]Proposal{b}})
	if err != nil {
		t.Fatal(err)
	}
	if p.Publishable || p.Counts.Conflicting != 1 {
		t.Fatalf("pending retained app reservation ignored: %+v", p)
	}
	page, err := s.PreviewPage(t.Context(), o, p.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	attributed := false
	for _, reason := range page.Items[0].Reasons {
		if reason.SourceID == a.ID && reason.Code == "conflict-participant-retained-desired" && strings.Contains(reason.Detail, "accepted revision ") {
			attributed = true
		}
	}
	if !attributed {
		t.Fatalf("retained competing participant missing: %+v", page.Items[0].Reasons)
	}
}
func TestRegressionProposedPPPCSemanticConflict(t *testing.T) {
	t.Parallel()
	s, _, o, _, _ := publicationFixture(t)
	a, b := regressionPPPC(t, s, "Allow"), regressionPPPC(t, s, "Deny")
	p, e := s.Preview(t.Context(), o, Request{[]Proposal{a, b}})
	if e != nil {
		t.Fatal(e)
	}
	if p.Publishable || p.Counts.Conflicting != 2 {
		t.Fatalf("PPPC semantic conflict missed: %+v", p)
	}
}
func TestRegressionOperatorDeclarationReplacementSurvives(t *testing.T) {
	t.Parallel()
	s, h, o, r, e := publicationFixture(t)
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false)
	s.WithMaterializer(Materializer{Declarations: engine})
	_, item := acceptRegression(t, s, o, r, "")
	if err := s.MaterialiseOne(t.Context(), item); err != nil {
		t.Fatal(err)
	}
	d := uuid.MustParse(r.Workloads[0].SourceID)
	// A direct unassignment is refused for the cohort-owned row, so the cohort
	// removes it, then an operator assigns a replacement at the same pair.
	if err := engine.Unassign(t.Context(), d, e); !errors.Is(err, declarative.ErrCohortOwnedAssignment) {
		t.Fatalf("direct unassignment of the cohort-owned row = %v", err)
	}
	removeCohortOwnedAssignment(t.Context(), t, h.ApplicationPool(), engine, d, e)
	if err := engine.Assign(t.Context(), d, e); err != nil {
		t.Fatal(err)
	}
	var operator uuid.UUID
	if err := s.pool.QueryRow(t.Context(), `SELECT id FROM mdm_declaration_assignments WHERE declaration_id=$1 AND enrolment_id=$2`, d, e).Scan(&operator); err != nil {
		t.Fatal(err)
	}
	r.Workloads[0].Roles = []string{"laptop"}
	_, withdraw := acceptRegression(t, s, o, r, "")
	if err := s.MaterialiseOne(t.Context(), withdraw); err != nil {
		t.Fatal(err)
	}
	var exists bool
	if err := s.pool.QueryRow(t.Context(), `SELECT EXISTS(SELECT 1 FROM mdm_declaration_assignments WHERE id=$1)`, operator).Scan(&exists); err != nil || !exists {
		t.Fatalf("operator replacement deleted: %v %v", exists, err)
	}
}
func TestCohortReplacementSyncAnnouncesOnlyCommittedManifest(t *testing.T) {
	t.Parallel()
	s, h, owner, request, enrolment := publicationFixture(t)
	ctx := t.Context()
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false)
	s.WithMaterializer(Materializer{Declarations: engine})
	if err := engine.Enable(ctx, enrolment, "cohort-sync-fixture"); err != nil {
		t.Fatal(err)
	}
	const capabilities = `{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"]}}}`
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	report := uuid.New()
	exec(`UPDATE mdm_enrolments SET ddm_client_capabilities=$2::jsonb WHERE id=$1`, enrolment, capabilities)
	exec(`INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation)
SELECT $2,e.id,jsonb_build_object('StatusItems',jsonb_build_object('management.client-capabilities',e.ddm_client_capabilities),'Errors','[]'::jsonb),sha256($2::uuid::text::bytea),d.authentication_generation
FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$1`, enrolment, report)
	exec(`INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,report_id,observed_at)
VALUES($1,'management.client-capabilities','management.client-capabilities',$2::jsonb,$3,clock_timestamp())`, enrolment, capabilities, report)
	_, initial := acceptRegression(t, s, owner, request, "")
	if err := s.MaterialiseOne(ctx, initial); err != nil {
		t.Fatal(err)
	}
	read := func() declarative.Manifest {
		t.Helper()
		var raw []byte
		var manifest declarative.Manifest
		if err := s.pool.QueryRow(ctx, `SELECT manifest FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, enrolment).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &manifest); err != nil {
			t.Fatal(err)
		}
		return manifest
	}
	before := read()
	if len(before.Declarations.Activations) != 1 {
		t.Fatalf("initial workload not listed: %+v", before)
	}
	const identifier = "com.example.cohort-replacement"
	// The normal operator save requires targets. Seed an unassigned source
	// like publicationFixture does; only cohort materialisation assigns it.
	replacement, revision := uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'activation','com.apple.activation.simple',$2)`, replacement, identifier)
	exec(`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,'{"StandardConfigurations":[]}')`, revision, replacement)
	exec(`UPDATE mdm_declarations SET current_revision_id=$2 WHERE id=$1`, replacement, revision)
	request.Workloads[0].SourceID = replacement.String()
	_, item := acceptRegression(t, s, owner, request, "")
	exec(`INSERT INTO mdm_declaration_status_ingest(enrolment_id,last_report_id,last_report_at,manifest_recompute_failed_at,authentication_generation)
SELECT enrolment_id,id,received_at,clock_timestamp(),authentication_generation FROM mdm_declaration_status_reports WHERE id=$1`, report)
	if err := s.MaterialiseOne(ctx, item); err != nil {
		t.Fatal(err)
	}
	after := read()
	if len(after.Declarations.Activations) != 1 || after.Declarations.Activations[0].Identifier != identifier || after.DeclarationsToken == before.DeclarationsToken {
		t.Fatalf("replacement did not commit its own manifest: %+v", after)
	}
	var count int
	var payload []byte
	if err := s.pool.QueryRow(ctx, `SELECT count(*) OVER (), command.raw_payload FROM mdm_enrolment_queue queue JOIN mdm_commands command ON command.id=queue.command_id WHERE queue.enrolment_id=$1 AND queue.state='queued' AND command.request_type='DeclarativeManagement' ORDER BY queue.queue_position LIMIT 1`, enrolment).Scan(&count, &payload); err != nil {
		t.Fatal(err)
	}
	var command struct{ Command struct{ Data []byte } }
	var data struct {
		SyncTokens struct{ DeclarationsToken string }
	}
	if err := plist.Unmarshal(payload, &command); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(command.Command.Data, &data); err != nil || count != 1 || data.SyncTokens.DeclarationsToken != after.DeclarationsToken {
		t.Fatalf("expected one sync with the committed token, count=%d err=%v", count, err)
	}
}

func TestRegressionAppParkThenReincludeCreatesExecutableCommand(t *testing.T) {
	t.Parallel()
	s, h, o, _, e := publicationFixture(t)
	a := regressionApp(t, s, h, o, e)
	r := Request{[]Proposal{a}}
	_, item := acceptRegression(t, s, o, r, "")
	if err := s.MaterialiseOne(t.Context(), item); err != nil {
		t.Fatal(err)
	}
	r.Workloads[0].Roles = []string{"laptop"}
	_, withdraw := acceptRegression(t, s, o, r, "")
	if err := s.MaterialiseOne(t.Context(), withdraw); err != nil {
		t.Fatal(err)
	}
	r.Workloads[0].Roles = []string{"server"}
	_, again := acceptRegression(t, s, o, r, "")
	if err := s.MaterialiseOne(t.Context(), again); err != nil {
		t.Fatal(err)
	}
	var executable bool
	err := s.pool.QueryRow(t.Context(), `SELECT EXISTS(SELECT 1 FROM mdm_cohort_outbox o JOIN mdm_enterprise_application_deliveries d ON d.id=o.native_id JOIN mdm_commands c ON c.command_uuid=d.command_uuid JOIN mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=d.enrolment_id WHERE o.id=$1 AND q.state='queued')`, again).Scan(&executable)
	if err != nil || !executable {
		t.Fatalf("reinclude reused non-executable parked command: %v %v", executable, err)
	}
}
func TestRegressionOverrideRetainsPendingExecutableGrant(t *testing.T) {
	t.Parallel()
	s, h, o, r, _ := publicationFixture(t)
	s.WithMaterializer(Materializer{Declarations: declarative.NewPostgresEngine(h.ApplicationPool(), false)})
	_, item := acceptRegression(t, s, o, r, "")
	r.Workloads[0].IncludeGroups = []string{uuid.NewString()}
	acceptRegression(t, s, o, r, "Hold target pending its missing group proof.")
	if err := s.MaterialiseOne(t.Context(), item); err != nil {
		t.Fatal(err)
	}
	var state string
	if err := s.pool.QueryRow(t.Context(), `SELECT state FROM mdm_cohort_outbox WHERE id=$1`, item).Scan(&state); err != nil || state != "materialised" {
		t.Fatalf("retained grant lost execution: %s %v", state, err)
	}
}

func TestTargetAuthorityHeldAfterMaterialisationAndRevocation(t *testing.T) {
	t.Parallel()
	for _, materialised := range []bool{false, true} {
		t.Run(fmt.Sprint(materialised), func(t *testing.T) {
			s, h, o, r, _ := publicationFixture(t)
			s.WithMaterializer(Materializer{Declarations: declarative.NewPostgresEngine(h.ApplicationPool(), false)})
			a, item := acceptRegression(t, s, o, r, "")
			if materialised {
				if err := s.MaterialiseOne(t.Context(), item); err != nil {
					t.Fatal(err)
				}
			}
			var before []byte
			if err := s.pool.QueryRow(t.Context(), `SELECT to_jsonb(h) FROM mdm_cohort_target_heads h WHERE workload_id=$1`, r.Workloads[0].ID).Scan(&before); err != nil {
				t.Fatal(err)
			}
			r.Workloads[0].IncludeGroups = []string{uuid.NewString()}
			b, _ := acceptRegression(t, s, o, r, "Retain A's exact grant and custody.")
			var after []byte
			if err := s.pool.QueryRow(t.Context(), `SELECT to_jsonb(h) FROM mdm_cohort_target_heads h WHERE workload_id=$1`, r.Workloads[0].ID).Scan(&after); err != nil || !bytes.Equal(before, after) {
				t.Fatalf("held target changed: %s %s %v", before, after, err)
			}
			if !materialised {
				if _, err := s.pool.Exec(t.Context(), `UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp() WHERE user_id=$1`, o.UserID); err != nil {
					t.Fatal(err)
				}
				if err := s.MaterialiseOne(t.Context(), item); err != nil {
					t.Fatal(err)
				}
				var state string
				if err := s.pool.QueryRow(t.Context(), `SELECT state FROM mdm_cohort_outbox WHERE id=$1`, item).Scan(&state); err != nil || state != "blocked" {
					t.Fatalf("override reauthorized revoked actor: %s %v", state, err)
				}
			} else {
				for _, publication := range []Publication{a, b} {
					v, err := s.ReconcilePublication(t.Context(), o, publication.ID)
					if err != nil || v.Materialised != 1 || v.Superseded != 0 {
						t.Fatalf("held receipt attribution %+v %v", v, err)
					}
				}
			}
		})
	}
}
func TestTargetGrantConstraintsAndNewSourceFence(t *testing.T) {
	t.Parallel()
	s, h, o, r, _ := publicationFixture(t)
	_, item := acceptRegression(t, s, o, r, "")
	if _, err := h.MigrationPool().Exec(t.Context(), `UPDATE mdm_cohort_outbox SET desired_present=NOT desired_present WHERE id=$1`, item); err == nil {
		t.Fatal("grant identity mutated")
	}
	if _, err := s.pool.Exec(t.Context(), `UPDATE mdm_cohort_target_heads SET desired_present=NOT desired_present`); err == nil {
		t.Fatal("head accepted mismatched immutable grant tuple")
	}
	p, err := s.Preview(t.Context(), o, r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.pool.Exec(t.Context(), `UPDATE mdm_cohort_target_heads SET desired_present=desired_present`); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Publish(t.Context(), o, p.ID, ""); err == nil {
		t.Fatal("target-head ABA movement accepted")
	}
	p, err = s.Preview(t.Context(), o, r)
	if err != nil {
		t.Fatal(err)
	}
	s.beforeFence = func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE mdm_cohort_outbox SET updated_at=updated_at`)
		return err
	}
	if _, err = s.Publish(t.Context(), o, p.ID, ""); err == nil {
		t.Fatal("unplanned outbox write escaped exact source multiset")
	}
}
func TestCohortIdentityExpiryCapsTokenAndBlocksNativeEffect(t *testing.T) {
	t.Parallel()
	s, h, o, r, _ := publicationFixture(t)
	ctx := t.Context()
	s.WithMaterializer(Materializer{Declarations: declarative.NewPostgresEngine(h.ApplicationPool(), false)})
	var expires time.Time
	if err := h.MigrationPool().QueryRow(ctx, `UPDATE mdm_scep_identities SET expires_at=clock_timestamp()+interval '1 minute' RETURNING expires_at`).Scan(&expires); err != nil {
		t.Fatal(err)
	}
	p, err := s.Preview(ctx, o, r)
	if err != nil || p.ExpiresAt.After(expires) {
		t.Fatalf("expiry boundary omitted: %+v %s %v", p, expires, err)
	}
	pub, err := s.Publish(ctx, o, p.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	var item string
	if err = s.pool.QueryRow(ctx, `SELECT o.id::text FROM mdm_cohort_outbox o JOIN mdm_cohort_desired_revisions r ON r.id=o.revision_id WHERE r.publication_id=$1`, pub.ID).Scan(&item); err != nil {
		t.Fatal(err)
	}
	if _, err = h.MigrationPool().Exec(ctx, `UPDATE mdm_scep_identities SET expires_at=clock_timestamp()`); err != nil {
		t.Fatal(err)
	}
	p, err = s.Preview(ctx, o, r)
	if err != nil || p.Counts.Unknown != 1 {
		t.Fatalf("expired identity included: %+v %v", p, err)
	}
	if err = s.MaterialiseOne(ctx, item); err != nil {
		t.Fatal(err)
	}
	var count int
	var state string
	if err = s.pool.QueryRow(ctx, `SELECT state,(SELECT count(*) FROM mdm_declaration_assignments) FROM mdm_cohort_outbox WHERE id=$1`, item).Scan(&state, &count); err != nil || state != "blocked" || count != 0 {
		t.Fatalf("expired grant mutated native state: %s %d %v", state, count, err)
	}
}

func TestApplicationAsynchronousWithdrawalBothPollOrders(t *testing.T) {
	t.Parallel()
	for _, pollFirst := range []bool{false, true} {
		t.Run(fmt.Sprint(pollFirst), func(t *testing.T) {
			s, h, o, _, e := publicationFixture(t)
			a := regressionApp(t, s, h, o, e)
			r := Request{[]Proposal{a}}
			// The source delivery is an input receipt only; archive its queued fixture
			// command so the actual queue poll observes this cohort's exact install.
			if _, err := s.pool.Exec(t.Context(), `UPDATE mdm_enrolment_queue q SET state='parked',parked_at=clock_timestamp(),park_reason='source_fixture_only' FROM mdm_commands c JOIN mdm_enterprise_application_deliveries d ON d.command_uuid=c.command_uuid WHERE q.command_id=c.id AND d.id=$1`, a.SourceID); err != nil {
				t.Fatal(err)
			}
			_, item := acceptRegression(t, s, o, r, "")
			if err := s.MaterialiseOne(t.Context(), item); err != nil {
				t.Fatal(err)
			}
			var commandUUID string
			if err := s.pool.QueryRow(t.Context(), `SELECT d.command_uuid FROM mdm_cohort_outbox o JOIN mdm_enterprise_application_deliveries d ON d.id=o.native_id WHERE o.id=$1`, item).Scan(&commandUUID); err != nil {
				t.Fatal(err)
			}
			r.Workloads[0].Roles = []string{"laptop"}
			_, withdraw := acceptRegression(t, s, o, r, "")
			q := command.NewPostgresQueue(s.pool)
			if pollFirst {
				reply, err := q.ReportAndNext(t.Context(), e, command.Result{Status: "Idle"})
				if err != nil || (reply.Command == nil || reply.Command.UUID != commandUUID) {
					t.Fatalf("actual queue poll %v %v", reply.Command, err)
				}
			}
			if err := s.MaterialiseOne(t.Context(), withdraw); err != nil {
				t.Fatal(err)
			}
			var workState, queueState string
			if err := s.pool.QueryRow(t.Context(), `SELECT o.state,q.state FROM mdm_cohort_outbox o JOIN mdm_commands c ON c.command_uuid=$2 JOIN mdm_enrolment_queue q ON q.command_id=c.id WHERE o.id=$1`, withdraw, commandUUID).Scan(&workState, &queueState); err != nil {
				t.Fatal(err)
			}
			if pollFirst {
				if workState != "blocked" || queueState != "in_flight" {
					t.Fatalf("unrecallable install falsely cancelled: %s %s", workState, queueState)
				}
			} else {
				if workState != "materialised" || queueState != "parked" {
					t.Fatalf("queued exact install not parked: %s %s", workState, queueState)
				}
				reply, err := q.ReportAndNext(t.Context(), e, command.Result{Status: "Idle"})
				if err != nil || (reply.Command != nil && reply.Command.UUID == commandUUID) {
					t.Fatalf("parked command still polled %v %v", reply.Command, err)
				}
			}
		})
	}
}

func TestTargetWorkerPublisherLockOrders(t *testing.T) {
	t.Parallel()
	for _, workerFirst := range []bool{false, true} {
		t.Run(fmt.Sprint(workerFirst), func(t *testing.T) {
			s, h, o, r, _ := publicationFixture(t)
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			s.WithMaterializer(Materializer{Declarations: declarative.NewPostgresEngine(h.ApplicationPool(), false)})
			_, item := acceptRegression(t, s, o, r, "")
			other := cohortSession(t, h, "owner")
			replacement := r
			replacement.Workloads = append([]Proposal{}, r.Workloads...)
			replacement.Workloads[0].Roles = []string{"laptop"}
			p, err := s.Preview(ctx, other, replacement)
			if err != nil {
				t.Fatal(err)
			}
			acquired, release := make(chan struct{}), make(chan struct{})
			pause := func(ctx context.Context, _ pgx.Tx) error {
				close(acquired)
				select {
				case <-release:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			workerDone, publisherDone := make(chan error, 1), make(chan error, 1)
			if workerFirst {
				s.afterTargetLocked = pause
				go func() { workerDone <- s.MaterialiseOne(ctx, item) }()
				select {
				case <-acquired:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				go func() { _, e := s.Publish(ctx, other, p.ID, ""); publisherDone <- e }()
			} else {
				s.beforeFence = pause
				go func() { _, e := s.Publish(ctx, other, p.ID, ""); publisherDone <- e }()
				select {
				case <-acquired:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				go func() { workerDone <- s.MaterialiseOne(ctx, item) }()
			}
			close(release)
			if err = <-workerDone; err != nil {
				t.Fatal(err)
			}
			publicationErr := <-publisherDone
			var count int
			var state string
			if err = s.pool.QueryRow(ctx, `SELECT state,(SELECT count(*) FROM mdm_declaration_assignments) FROM mdm_cohort_outbox WHERE id=$1`, item).Scan(&state, &count); err != nil {
				t.Fatal(err)
			}
			if workerFirst {
				if publicationErr == nil || state != "materialised" || count != 1 {
					t.Fatalf("worker-first: %s %d %v", state, count, publicationErr)
				}
			} else {
				if publicationErr != nil || state != "superseded" || count != 0 {
					t.Fatalf("publisher-first: %s %d %v", state, count, publicationErr)
				}
			}
		})
	}
}

func TestApplicationReuseQualifiesNativeCommandState(t *testing.T) {
	t.Parallel()
	for _, state := range []string{"queued", "in_flight", "acknowledged", "failed", "not-installed", "contradictory"} {
		t.Run(state, func(t *testing.T) {
			s, h, o, _, e := publicationFixture(t)
			a := regressionApp(t, s, h, o, e)
			r := Request{[]Proposal{a}}
			_, item := acceptRegression(t, s, o, r, "")
			if err := s.MaterialiseOne(t.Context(), item); err != nil {
				t.Fatal(err)
			}
			var delivery, queue, cmd uuid.UUID
			if err := s.pool.QueryRow(t.Context(), `SELECT d.id,q.id,c.id FROM mdm_cohort_outbox o JOIN mdm_enterprise_application_deliveries d ON d.id=o.native_id JOIN mdm_commands c ON c.command_uuid=d.command_uuid JOIN mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=d.enrolment_id WHERE o.id=$1`, item).Scan(&delivery, &queue, &cmd); err != nil {
				t.Fatal(err)
			}
			switch state {
			case "in_flight":
				if _, err := s.pool.Exec(t.Context(), `UPDATE mdm_enrolment_queue SET state='in_flight',sent_at=clock_timestamp() WHERE id=$1`, queue); err != nil {
					t.Fatal(err)
				}
			case "acknowledged", "not-installed":
				if _, err := s.pool.Exec(t.Context(), `UPDATE mdm_enrolment_queue SET state='acknowledged' WHERE id=$1`, queue); err != nil {
					t.Fatal(err)
				}
				if _, err := s.pool.Exec(t.Context(), `INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload)VALUES($1,$2,$3,'Acknowledged','fixture')`, queue, e, cmd); err != nil {
					t.Fatal(err)
				}
				if _, err := s.pool.Exec(t.Context(), `UPDATE mdm_enterprise_application_deliveries SET verification_state='acknowledged',acknowledged_at=clock_timestamp() WHERE id=$1`, delivery); err != nil {
					t.Fatal(err)
				}
				if state == "not-installed" {
					if _, err := s.pool.Exec(t.Context(), `UPDATE mdm_enterprise_application_deliveries SET verification_state='not-installed',verified_at=clock_timestamp() WHERE id=$1`, delivery); err != nil {
						t.Fatal(err)
					}
				}
			case "failed":
				if _, err := s.pool.Exec(t.Context(), `UPDATE mdm_enrolment_queue SET state='failed' WHERE id=$1`, queue); err != nil {
					t.Fatal(err)
				}
			case "contradictory":
				if _, err := s.pool.Exec(t.Context(), `INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload)VALUES($1,$2,$3,'Error','fixture')`, queue, e, cmd); err != nil {
					t.Fatal(err)
				}
			}
			pub, again := acceptRegression(t, s, o, r, "")
			if err := s.MaterialiseOne(t.Context(), again); err != nil {
				t.Fatal(err)
			}
			if err := s.MaterialiseOne(t.Context(), again); err != nil {
				t.Fatal(err)
			}
			var native *uuid.UUID
			var result string
			if err := s.pool.QueryRow(t.Context(), `SELECT state,native_id FROM mdm_cohort_outbox WHERE id=$1`, again).Scan(&result, &native); err != nil {
				t.Fatal(err)
			}
			if state == "contradictory" {
				if result != "blocked" {
					t.Fatalf("contradictory native state reused: %s", result)
				}
				return
			}
			if result != "materialised" || native == nil {
				t.Fatalf("native state %s: %s %v", state, result, native)
			}
			fresh := state == "failed" || state == "not-installed"
			if (*native != delivery) != fresh {
				t.Fatalf("reuse state %s: old=%s next=%s", state, delivery, native)
			}
			var receipts int
			if err := s.pool.QueryRow(t.Context(), `SELECT count(*) FROM mdm_cohort_native_receipts WHERE outbox_id=$1`, again).Scan(&receipts); err != nil || receipts != 1 {
				t.Fatalf("duplicate item minted receipts %d %v", receipts, err)
			}
			v, err := s.ReconcilePublication(t.Context(), o, pub.ID)
			if err != nil || v.Observed != 0 {
				t.Fatalf("native acknowledgement inferred installation: %+v %v", v, err)
			}
		})
	}
}

func TestIdentityExpiryWhilePublisherWaitsRefusesEverything(t *testing.T) {
	t.Parallel()
	s, h, o, r, _ := publicationFixture(t)
	ctx := t.Context()
	var expires time.Time
	if err := h.MigrationPool().QueryRow(ctx, `UPDATE mdm_scep_identities SET expires_at=clock_timestamp()+interval '2 seconds' RETURNING expires_at`).Scan(&expires); err != nil {
		t.Fatal(err)
	}
	p, err := s.Preview(ctx, o, r)
	if err != nil {
		t.Fatal(err)
	}
	s.beforeFence = func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT pg_sleep(GREATEST(extract(epoch FROM $1::timestamptz-clock_timestamp()),0))`, expires)
		return err
	}
	if _, err = s.Publish(ctx, o, p.ID, ""); err == nil {
		t.Fatal("expiry reached while waiting accepted")
	}
	assertNoPublication(ctx, t, s.pool)
}

func TestMergedHoldClosureIsOrderIndependent(t *testing.T) {
	t.Parallel()
	s, h, o, _, e := publicationFixture(t)
	c := regressionNamedApp(t, s, h, o, e, "com.example.resource.x", "1")
	d := regressionNamedApp(t, s, h, o, e, "com.example.resource.y", "1")
	acceptRegression(t, s, o, Request{[]Proposal{c, d}}, "")
	c.IncludeGroups = []string{uuid.NewString()} // initial unknown retains resource X
	d.SourceID = c.SourceID                      // proposed D wants X, but fallback D retains resource Y
	f := regressionNamedApp(t, s, h, o, e, "com.example.resource.y", "2")
	var prior map[string]Class
	for _, proposals := range [][]Proposal{{c, d, f}, {f, d, c}} {
		p, err := s.Preview(t.Context(), o, Request{proposals})
		if err != nil {
			t.Fatal(err)
		}
		page, err := s.PreviewPage(t.Context(), o, p.ID, "")
		if err != nil {
			t.Fatal(err)
		}
		classes := map[string]Class{}
		for _, decision := range page.Items {
			classes[decision.WorkloadID] = decision.Class
		}
		if classes[c.ID] != Unknown || classes[d.ID] != Conflicting || classes[f.ID] != Conflicting {
			t.Fatalf("fallback resource did not hold dependent proposal: %+v", classes)
		}
		if prior != nil && !reflect.DeepEqual(prior, classes) {
			t.Fatalf("request order changed closure: %v %v", prior, classes)
		}
		prior = classes
	}
}

func TestRetainedPendingPPPCAndMaterialisedNativeDeduplicate(t *testing.T) {
	t.Parallel()
	s, h, o, _, _ := publicationFixture(t)
	a := regressionPPPC(t, s, "Allow")
	b := regressionPPPC(t, s, "Deny")
	s.WithMaterializer(Materializer{Profiles: layercompose.NewAuthoring(h.ApplicationPool(), s.profileValidator, nil)})
	_, item := acceptRegression(t, s, o, Request{[]Proposal{a}}, "")
	p, err := s.Preview(t.Context(), o, Request{[]Proposal{b}})
	if err != nil || p.Counts.Conflicting != 1 {
		t.Fatalf("pending PPPC reservation omitted: %+v %v", p, err)
	}
	if err = s.MaterialiseOne(t.Context(), item); err != nil {
		t.Fatal(err)
	}
	p, err = s.Preview(t.Context(), o, Request{[]Proposal{a}})
	if err != nil || !p.Publishable {
		t.Fatalf("exact materialisation counted twice: %+v %v", p, err)
	}
}

func TestHistoricalPPPCReceiptCannotAdoptNewerAssignmentRevision(t *testing.T) {
	t.Parallel()
	s, h, o, _, _ := publicationFixture(t)
	ctx := t.Context()
	a := regressionPPPC(t, s, "Allow")
	s.WithMaterializer(Materializer{Profiles: layercompose.NewAuthoring(h.ApplicationPool(), s.profileValidator, nil)})
	_, included := acceptRegression(t, s, o, Request{[]Proposal{a}}, "")
	if err := s.MaterialiseOne(ctx, included); err != nil {
		t.Fatal(err)
	}
	withdrawn := a
	withdrawn.Roles = []string{"laptop"}
	_, withdraw := acceptRegression(t, s, o, Request{[]Proposal{withdrawn}}, "")
	if err := s.MaterialiseOne(ctx, withdraw); err != nil {
		t.Fatal(err)
	}
	_, again := acceptRegression(t, s, o, Request{[]Proposal{a}}, "")

	// Model a historical snapshot that still references the include receipt.
	// Both receipts and the same assignment's retracted revision came from
	// the owning publication. Change only the fixture's receipt pointer, not
	// the assignment, either receipt, or the accepted grant for the retry.
	tag, err := s.pool.Exec(ctx, `UPDATE mdm_cohort_target_heads head SET native_receipt_id=prior.id
FROM mdm_cohort_native_receipts prior
JOIN mdm_cohort_native_receipts latest ON latest.assignment_id=prior.assignment_id
    AND latest.workload_id=prior.workload_id AND latest.enrolment_id=prior.enrolment_id
    AND latest.authentication_generation=prior.authentication_generation
JOIN mdm_layer_assignments assignment ON assignment.id=latest.assignment_id
JOIN mdm_layer_assignment_revisions revision ON revision.assignment_id=assignment.id AND revision.revision=assignment.current_revision
WHERE prior.outbox_id=$1 AND prior.operation='include' AND latest.outbox_id=$2 AND latest.operation='withdraw'
    AND head.authority_outbox_id=$3 AND head.native_receipt_id=latest.id
    AND assignment.cohort_workload_id=prior.workload_id AND assignment.enrolment_id=prior.enrolment_id
    AND prior.assignment_revision<assignment.current_revision AND latest.assignment_revision=assignment.current_revision
    AND revision.state='retracted'`, included, withdraw, again)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("seed historical receipt for the same retracted assignment: rows=%d err=%v", tag.RowsAffected(), err)
	}

	var adapterErr error
	s.materialiseError = func(err error) { adapterErr = err }
	if err = s.MaterialiseOne(ctx, again); err != nil {
		t.Fatal(err)
	}
	var state string
	if err = s.pool.QueryRow(ctx, `SELECT state FROM mdm_cohort_outbox WHERE id=$1`, again).Scan(&state); err != nil || state != "blocked" {
		t.Fatalf("stale native assignment revision adopted: %s %v", state, err)
	}
	if !errors.Is(adapterErr, ErrConflict) {
		t.Fatalf("stale receipt did not reach the native conflict check: %v", adapterErr)
	}
}

func TestReverseWorkersBlockStillLiveApplicationConflict(t *testing.T) {
	t.Parallel()
	s, h, o, _, e := publicationFixture(t)
	a := regressionNamedApp(t, s, h, o, e, "com.example.exclusive", "1")
	// The source receipt is archived fixture input, not competing live work.
	if _, err := s.pool.Exec(t.Context(), `UPDATE mdm_enrolment_queue q SET state='parked',parked_at=clock_timestamp(),park_reason='source_fixture_only' FROM mdm_commands c JOIN mdm_enterprise_application_deliveries d ON d.command_uuid=c.command_uuid WHERE q.command_id=c.id AND d.id=$1`, a.SourceID); err != nil {
		t.Fatal(err)
	}
	_, old := acceptRegression(t, s, o, Request{[]Proposal{a}}, "")
	if err := s.MaterialiseOne(t.Context(), old); err != nil {
		t.Fatal(err)
	}
	b := regressionNamedApp(t, s, h, o, e, "com.example.exclusive", "2")
	if _, err := s.pool.Exec(t.Context(), `UPDATE mdm_enrolment_queue q SET state='parked',parked_at=clock_timestamp(),park_reason='source_fixture_only' FROM mdm_commands c JOIN mdm_enterprise_application_deliveries d ON d.command_uuid=c.command_uuid WHERE q.command_id=c.id AND d.id=$1`, b.SourceID); err != nil {
		t.Fatal(err)
	}
	a.Roles = []string{"laptop"}
	pub, _ := acceptRegression(t, s, o, Request{[]Proposal{a, b}}, "")
	var include, withdraw string
	if err := s.pool.QueryRow(t.Context(), `SELECT o.id::text FROM mdm_cohort_outbox o JOIN mdm_cohort_desired_revisions r ON r.id=o.revision_id WHERE r.publication_id=$1 AND r.workload_id=$2`, pub.ID, b.ID).Scan(&include); err != nil {
		t.Fatal(err)
	}
	if err := s.pool.QueryRow(t.Context(), `SELECT o.id::text FROM mdm_cohort_outbox o JOIN mdm_cohort_desired_revisions r ON r.id=o.revision_id WHERE r.publication_id=$1 AND r.workload_id=$2`, pub.ID, a.ID).Scan(&withdraw); err != nil {
		t.Fatal(err)
	}
	if err := s.MaterialiseOne(t.Context(), include); err != nil {
		t.Fatal(err)
	}
	var state string
	if err := s.pool.QueryRow(t.Context(), `SELECT state FROM mdm_cohort_outbox WHERE id=$1`, include).Scan(&state); err != nil || state != "blocked" {
		t.Fatalf("reverse workers enqueued opposing app: %s %v", state, err)
	}
	if err := s.MaterialiseOne(t.Context(), withdraw); err != nil {
		t.Fatal(err)
	}
	// B's blocked grant is not automatically reset after A withdraws. Fresh
	// explicit publication is the authority for a new attempt.
	if err := s.MaterialiseOne(t.Context(), include); err != nil {
		t.Fatal(err)
	}
	if err := s.pool.QueryRow(t.Context(), `SELECT state FROM mdm_cohort_outbox WHERE id=$1`, include).Scan(&state); err != nil || state != "blocked" {
		t.Fatalf("blocked work silently retried: %s %v", state, err)
	}
	_, fresh := acceptRegression(t, s, o, Request{[]Proposal{b}}, "")
	if err := s.MaterialiseOne(t.Context(), fresh); err != nil {
		t.Fatal(err)
	}
	if err := s.pool.QueryRow(t.Context(), `SELECT state FROM mdm_cohort_outbox WHERE id=$1`, fresh).Scan(&state); err != nil || state != "materialised" {
		t.Fatalf("fresh retry failed: %s %v", state, err)
	}
}

func additionalRegressionTarget(t *testing.T, h *testdb.Harness, o auth.Session) uuid.UUID {
	t.Helper()
	return additionalRoleTarget(t, h, o, "server")
}
func additionalRoleTarget(t *testing.T, h *testdb.Harness, o auth.Session, role string) uuid.UUID {
	t.Helper()
	ctx := t.Context()
	pool := h.ApplicationPool()
	e, endpoint, generation := uuid.New(), uuid.New(), uuid.New()
	channel := "second-cohort-" + uuid.NewString()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation)VALUES($1,'macos','Mac','macOS','27.0',$2)`, channel, generation)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised)VALUES($1,$2,$2,'device','com.apple.mgmt.synthetic','magic','aa',true,1,true)`, e, channel)
	exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask)VALUES($1,8191)`, e)
	issuance, cert := seedIssuance(t, h, o, channel)
	if err := AnnotateProfileRole(ctx, pool, o, issuance, role); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256)VALUES($1,$2)`, channel, cert)
	exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,platform,homebrew_prefix,enrollment_approving_owner_user_id,created_at)VALUES($1,$2,'test','active','macos','/opt/homebrew',$3,clock_timestamp())`, endpoint, "Second target "+endpoint.String(), o.UserID)
	digest := sha256.Sum256([]byte(endpoint.String()))
	exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), channel, endpoint, digest[:])
	observation := uuid.New()
	collected := time.Now().UTC().Add(-time.Minute)
	exec(`INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts)VALUES($1,$2,$3,$3,$4,'{"operatingSystem":{"version":"27.0"}}')`, observation, endpoint, collected, digest[:])
	exec(`INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at)VALUES($1,$2,$3,$3)`, endpoint, observation, collected)
	return e
}
func TestReplacementOnlySupersedesOneOfTwoTargets(t *testing.T) {
	t.Parallel()
	s, h, o, r, first := publicationFixture(t)
	second := additionalRegressionTarget(t, h, o)
	s.WithMaterializer(Materializer{Declarations: declarative.NewPostgresEngine(s.pool, false)})
	a, _ := acceptRegression(t, s, o, r, "")
	var firstItem, secondItem string
	if err := s.pool.QueryRow(t.Context(), `SELECT o.id::text FROM mdm_cohort_outbox o JOIN mdm_cohort_desired_revisions r ON r.id=o.revision_id WHERE r.publication_id=$1 AND o.enrolment_id=$2`, a.ID, first).Scan(&firstItem); err != nil {
		t.Fatal(err)
	}
	if err := s.pool.QueryRow(t.Context(), `SELECT o.id::text FROM mdm_cohort_outbox o JOIN mdm_cohort_desired_revisions r ON r.id=o.revision_id WHERE r.publication_id=$1 AND o.enrolment_id=$2`, a.ID, second).Scan(&secondItem); err != nil {
		t.Fatal(err)
	}
	r.Workloads[0].IncludeGroups = []string{uuid.NewString()}
	r.Workloads[0].Exceptions = map[string]bool{first.String(): false}
	b, _ := acceptRegression(t, s, o, r, "Retain the unresolved second target's exact grant.")
	for _, item := range []string{firstItem, secondItem} {
		if err := s.MaterialiseOne(t.Context(), item); err != nil {
			t.Fatal(err)
		}
	}
	var state1, state2 string
	if err := s.pool.QueryRow(t.Context(), `SELECT state FROM mdm_cohort_outbox WHERE id=$1`, firstItem).Scan(&state1); err != nil {
		t.Fatal(err)
	}
	if err := s.pool.QueryRow(t.Context(), `SELECT state FROM mdm_cohort_outbox WHERE id=$1`, secondItem).Scan(&state2); err != nil {
		t.Fatal(err)
	}
	if state1 != "superseded" || state2 != "materialised" {
		t.Fatalf("global definition superseded retained target: %s %s", state1, state2)
	}
	page, err := s.PublicationPage(t.Context(), o, b.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range page.Items {
		if d.EnrolmentID == second.String() && (d.AuthorityID != secondItem || !d.AuthorityCurrent || d.MaterialisationState != "materialised") {
			t.Fatalf("held exact attribution lost: %+v", d)
		}
	}
}

func TestNativeDeclarationConflictNamesItsExactRevision(t *testing.T) {
	t.Parallel()
	s, h, o, r, e := publicationFixture(t)
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false)
	if err := engine.Assign(t.Context(), uuid.MustParse(r.Workloads[0].SourceID), e); err != nil {
		t.Fatal(err)
	}
	var assignment, revision string
	if err := s.pool.QueryRow(t.Context(), `SELECT a.id::text,d.current_revision_id::text FROM mdm_declaration_assignments a JOIN mdm_declarations d ON d.id=a.declaration_id WHERE a.enrolment_id=$1`, e).Scan(&assignment, &revision); err != nil {
		t.Fatal(err)
	}
	p, err := s.Preview(t.Context(), o, r)
	if err != nil {
		t.Fatal(err)
	}
	page, err := s.PreviewPage(t.Context(), o, p.ID, "")
	if err != nil || p.Counts.Conflicting != 1 {
		t.Fatalf("native conflict missing: %+v %v", p, err)
	}
	found := false
	for _, reason := range page.Items[0].Reasons {
		if reason.SourceID == assignment && reason.Code == "conflict-participant-native-assignment" && reason.Revision == revision {
			found = true
		}
	}
	if !found {
		t.Fatalf("native declaration actual revision omitted: %s %+v", revision, page.Items[0].Reasons)
	}
}
