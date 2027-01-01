package cohort

import (
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
	"github.com/micromdm/plist"
)

func TestConfigurationRolloutReconcilesOnlyApprovedStages(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, progression, report, want       string
		changesScope, losesAuthority, profile bool
	}{
		{name: "manual approval", progression: "approval", report: "valid", want: "approval-needed"},
		{name: "authorised schedule", progression: "scheduled", report: "valid", want: "expanded"},
		{name: "profile install and readback", progression: "scheduled", report: "valid", want: "expanded", profile: true},
		{name: "exact invalid token", progression: "scheduled", report: "invalid", want: "halted"},
		{name: "unknown result", progression: "scheduled", report: "unknown", want: "monitoring"},
		{name: "new expansion device", progression: "scheduled", report: "valid", want: "halted", changesScope: true},
		{name: "lost authority", progression: "scheduled", report: "valid", want: "halted", losesAuthority: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, h, owner, request, canary := publicationFixture(t)
			ctx := t.Context()
			app := h.ApplicationPool()
			s.WithMaterializer(Materializer{Declarations: declarative.NewPostgresEngine(app, false)})
			if tc.profile {
				request.Workloads[0] = regressionPPPC(t, s, "Allow")
				s.WithMaterializer(Materializer{Profiles: layercompose.NewAuthoring(app, s.profileValidator, nil)})
			}
			expansion := additionalRoleTarget(t, h, owner, "server")
			var endpoint string
			if err := app.QueryRow(ctx, `SELECT c.agent_device_id::text FROM mdm_agent_device_correlations c
				JOIN mdm_enrolments e USING(device_channel_id) WHERE e.id=$1`, canary).Scan(&endpoint); err != nil {
				t.Fatal(err)
			}
			groupService := groups.NewService(app, groups.Limits{PageItems: 10, CursorUTF8Bytes: 1024, ResponseBytes: 65536, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 10})
			digest := sha256.Sum256([]byte("configuration rollout canary group"))
			group, err := groupService.Create(ctx, groups.CreateInput{UserID: owner.UserID, SessionID: owner.ID,
				Name: "Canary", EndpointIDs: []string{endpoint}, IdempotencyDigest: digest[:], RequestFingerprint: digest[:]})
			if err != nil {
				t.Fatal(err)
			}
			request.Workloads[0].Roles = nil
			request.Workloads[0].IncludeGroups = []string{group.Group.ID}
			pilot, err := s.Preview(ctx, owner, request)
			if err != nil || !pilot.Publishable || pilot.Counts.Included != 1 {
				t.Fatalf("pilot preview %+v: %v", pilot.Counts, err)
			}
			request.Workloads[0].ID = uuid.NewString()
			request.Workloads[0].IncludeGroups = []string{groups.AllMacOSDevices}
			request.Workloads[0].ExcludeGroups = []string{group.Group.ID}
			final, err := s.Preview(ctx, owner, request)
			if err != nil || !final.Publishable || final.Counts.Included != 1 {
				t.Fatalf("expansion preview %+v: %v", final.Counts, err)
			}
			start := RolloutStart{PilotPreviewID: pilot.ID, FinalPreviewID: final.ID, WaitMinutes: 10, Progression: tc.progression}
			for _, bounds := range [][2]int{
				{int(s.limits.RolloutWaitMinutesMinimum) - 1, 0},
				{int(s.limits.RolloutWaitMinutesMaximum) + 1, 0},
				{start.WaitMinutes, int(s.limits.RolloutFailurePercentMinimum) - 1},
				{start.WaitMinutes, int(s.limits.RolloutFailurePercentMaximum) + 1},
			} {
				invalid := start
				invalid.WaitMinutes, invalid.MaximumFailurePercent = bounds[0], bounds[1]
				if _, err := s.StartRollout(ctx, owner, invalid); !errors.Is(err, ErrInvalid) {
					t.Fatalf("invalid rollout bounds %v: %v", bounds, err)
				}
			}
			operator := cohortSession(t, h, "operator")
			if _, err := s.StartRollout(ctx, operator, start); !errors.Is(err, ErrForbidden) {
				t.Fatalf("operator called start: %v", err)
			}
			rollout, err := s.StartRollout(ctx, owner, start)
			if err != nil || rollout.Status != "monitoring" || rollout.FinalPublicationID != "" {
				t.Fatalf("start status=%s: %v", rollout.Status, err)
			}
			if err := s.Reconcile(ctx); err != nil {
				t.Fatal(err)
			}
			countAssignments := func(wantCanary, wantExpansion int) {
				t.Helper()
				var gotCanary, gotExpansion int
				query := `SELECT count(*) FILTER (WHERE enrolment_id=$2), count(*) FILTER (WHERE enrolment_id=$3)
					FROM mdm_declaration_assignments WHERE declaration_id=$1`
				if tc.profile {
					query = `SELECT count(*) FILTER (WHERE enrolment_id=$2), count(*) FILTER (WHERE enrolment_id=$3)
						FROM mdm_layer_assignments a JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision
						JOIN mdm_profiles delivered ON delivered.id=r.profile_id JOIN mdm_profiles source ON source.profile_identifier=delivered.profile_identifier
						WHERE source.id=$1 AND r.state='claim'`
				}
				err := app.QueryRow(ctx, query, request.Workloads[0].SourceID, canary, expansion).Scan(&gotCanary, &gotExpansion)
				if err != nil || gotCanary != wantCanary || gotExpansion != wantExpansion {
					t.Fatalf("assignment canary=%d expansion=%d, want %d,%d: %v", gotCanary, gotExpansion, wantCanary, wantExpansion, err)
				}
			}
			expect := func(status string, wantCanary string) Rollout {
				t.Helper()
				view, err := s.Rollout(ctx, owner, rollout.ID)
				if err != nil || view.Status != status || len(view.Targets) != 2 {
					t.Fatalf("read status=%s targets=%d: %v", view.Status, len(view.Targets), err)
				}
				if view.Targets[0].EnrolmentID != canary.String() || view.Targets[0].Stage != "canary" ||
					view.Targets[0].Status != wantCanary || view.Targets[1].EnrolmentID != expansion.String() ||
					view.Targets[1].Stage != "expansion" || view.Targets[1].Status != "waiting" {
					t.Fatalf("unexpected stage or result: %v", view.Targets)
				}
				return view.Rollout
			}
			countAssignments(1, 0)
			expect("monitoring", "waiting")
			if _, err := s.ApproveRollout(ctx, owner, rollout.ID); !errors.Is(err, ErrConflict) {
				t.Fatalf("approved before evidence: %v", err)
			}
			if tc.report != "invalid" {
				if tc.profile {
					reportRolloutProfileInstalled(t, s, canary, func() { expect("monitoring", "waiting") })
				} else {
					seedRolloutReport(t, s, request.Workloads[0].SourceID, canary, tc.report, true)
				}
				if err := s.Reconcile(ctx); err != nil {
					t.Fatal(err)
				}
				want := "waiting"
				if tc.report == "valid" {
					want = "applied"
				}
				expect("monitoring", want)
			}
			if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_configuration_rollouts
				SET approved_at=clock_timestamp()-interval '2 hours', advance_after=clock_timestamp()-interval '1 hour' WHERE id=$1`, rollout.ID); err != nil {
				t.Fatal(err)
			}
			if tc.report == "invalid" {
				seedRolloutReport(t, s, request.Workloads[0].SourceID, canary, "invalid", false)
				if err := s.Reconcile(ctx); err != nil {
					t.Fatal(err)
				}
				expect("monitoring", "waiting")
				seedRolloutReport(t, s, request.Workloads[0].SourceID, canary, "invalid", true)
			}
			if tc.changesScope {
				additionalRoleTarget(t, h, owner, "server")
			}
			if tc.losesAuthority {
				// A separate fleet administrator can still read the halted rollout.
				approver := owner
				owner = cohortSession(t, h, "owner")
				if _, err := h.MigrationPool().Exec(ctx, `UPDATE users SET state='disabled' WHERE id=$1`, approver.UserID); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.Reconcile(ctx); err != nil {
				t.Fatal(err)
			}
			wantCanary := map[string]string{"valid": "applied", "invalid": "failed", "unknown": "waiting"}[tc.report]
			got := expect(tc.want, wantCanary)
			if tc.want == "approval-needed" {
				countAssignments(1, 0)
				if _, err := s.ApproveRollout(ctx, operator, rollout.ID); !errors.Is(err, ErrForbidden) {
					t.Fatalf("operator called approve: %v", err)
				}
				if _, err := s.ApproveRollout(ctx, owner, rollout.ID); err != nil {
					t.Fatal(err)
				}
				got = expect("expanded", "applied")
			}
			if got.Status == "expanded" {
				if err := s.Reconcile(ctx); err != nil {
					t.Fatal(err)
				}
				countAssignments(1, 1)
				if tc.progression == "scheduled" {
					var accepted bool
					err := app.QueryRow(ctx, `SELECT staged_rollout_id=$2 AND session_id IS NULL AND agent_use_id IS NULL
						FROM mdm_cohort_publications WHERE id=$1`, got.FinalPublicationID, rollout.ID).Scan(&accepted)
					if err != nil || !accepted {
						t.Fatalf("scheduled provenance=%t: %v", accepted, err)
					}
				}
			} else {
				countAssignments(1, 0)
			}
			if tc.want == "halted" {
				page, err := s.ListRollouts(ctx, owner, "halted")
				if err != nil || page.HaltedCount != 1 || len(page.Items) != 1 || page.Items[0].ID != rollout.ID {
					t.Fatalf("halted count=%d rows=%d: %v", page.HaltedCount, len(page.Items), err)
				}
				wantReason := "failure-rate"
				if tc.changesScope {
					wantReason = "scope-changed"
				}
				if tc.losesAuthority {
					wantReason = "authority-lost"
				}
				if got.HaltReason != wantReason {
					t.Fatalf("halt reason %s, want %s", got.HaltReason, wantReason)
				}
			}
			reader := cohortSession(t, h, "auditor")
			if _, err := s.ListRollouts(ctx, reader, ""); err != nil {
				t.Fatalf("fleet-wide auditor read: %v", err)
			}
			if err := rolefixture.SetScope(ctx, app, rolefixture.ScopeSpec{
				UserID: uuid.MustParse(reader.UserID), Limited: true, SetByUserID: uuid.NullUUID{UUID: uuid.MustParse(owner.UserID), Valid: true},
				GroupIDs: []uuid.UUID{uuid.MustParse(group.Group.ID)},
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := s.ListRollouts(ctx, reader, ""); !errors.Is(err, ErrForbidden) {
				t.Fatalf("limited auditor read: %v", err)
			}
		})
	}
}

func seedRolloutReport(t *testing.T, s *Service, declaration string, enrolment uuid.UUID, valid string, exact bool) {
	t.Helper()
	ctx := t.Context()
	var identifier, token string
	if err := s.pool.QueryRow(ctx, `SELECT d.identifier,r.server_token FROM mdm_declarations d
		JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id WHERE d.id=$1`, declaration).Scan(&identifier, &token); err != nil {
		t.Fatal(err)
	}
	if !exact {
		token = "unrelated-token"
	}
	value := mustJSON(map[string]any{"activations": []any{map[string]any{
		"identifier": identifier, "server-token": token, "active": true, "valid": valid,
	}}})
	report := uuid.New()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := s.pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation)
		SELECT $1,$2,'{"StatusItems":{},"Errors":[]}',sha256($1::uuid::text::bytea),d.authentication_generation
		FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$2`, report, enrolment)
	exec(`DELETE FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='management.declarations'`, enrolment)
	exec(`INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,report_id,observed_at)
		VALUES($1,'management.declarations','management.declarations',$2,$3,clock_timestamp())`, enrolment, value, report)
	exec(`INSERT INTO mdm_enrolment_device_facts(enrolment_id,projection_version,device_facts,last_applied_report_id,authentication_generation,updated_at)
		SELECT $1,$2,$3,$4,authentication_generation,clock_timestamp() FROM mdm_declaration_status_reports WHERE id=$4
		ON CONFLICT(enrolment_id) DO UPDATE SET last_applied_report_id=EXCLUDED.last_applied_report_id,updated_at=EXCLUDED.updated_at`,
		enrolment, statusfacts.CurrentSchemaVersion, mustJSON(statusfacts.Unreported()), report)
}

func reportRolloutProfileInstalled(t *testing.T, s *Service, canary uuid.UUID, assertPending func()) {
	t.Helper()
	ctx := t.Context()
	store := profiles.NewPostgresStore(s.pool, audit.NewPostgresAppender())
	worker := layercompose.NewWorker(s.pool, store, nil)
	defer func() { _ = worker.Close() }()
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	queue := command.NewPostgresQueue(s.pool, store.ObserveCommandResult)
	install, err := queue.ReportAndNext(ctx, canary, command.Result{Status: "Idle"})
	if err != nil || install.Command == nil || install.Command.RequestType != "InstallProfile" {
		t.Fatalf("waiting for the exact canary install: %v", err)
	}
	probe, err := queue.ReportAndNext(ctx, canary, command.Result{Status: "Acknowledged", CommandUUID: install.Command.UUID,
		Raw: []byte(`<plist version="1.0"><dict><key>Status</key><string>Acknowledged</string></dict></plist>`)})
	if err != nil || probe.Command == nil || probe.Command.RequestType != "ProfileList" {
		t.Fatalf("waiting for a fresh profile-list challenge: %v", err)
	}
	assertPending()
	var identifier, profileUUID string
	err = s.pool.QueryRow(ctx, `SELECT p.profile_identifier,p.profile_uuid::text FROM mdm_profile_assignments a
		JOIN mdm_profiles p ON p.id=a.desired_profile_id WHERE a.enrolment_id=$1 AND a.owner='layer'`, canary).Scan(&identifier, &profileUUID)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := plist.Marshal(map[string]any{"ProfileList": []any{
		map[string]any{"PayloadIdentifier": identifier, "PayloadUUID": profileUUID},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := queue.ReportAndNext(ctx, canary, command.Result{Status: "Acknowledged", CommandUUID: probe.Command.UUID, Raw: raw}); err != nil {
		t.Fatal(err)
	}
}
