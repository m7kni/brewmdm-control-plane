package checkin

import (
	"context"
	"crypto/sha256"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	mdm "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/micromdm/plist"
)

// A device that has just enrolled can only be in rule-based groups, and the
// rules run on a schedule. The composer can therefore settle an empty set
// before any rule has seen the device. Neither hold may read that as "nothing
// is assigned": the device stays at Setup Assistant until the rules have been
// evaluated over it, the composer has seen the result and the group's profile
// is installed.
//
// A device whose agent is already active takes its groups from the agent's
// endpoint, and the same order holds for it. In the "agent" scenarios the agent
// was installed after the last scheduled evaluation. In the "late agent" ones the
// rules have also run over the enrolment before it is matched to the agent, which
// says nothing about the endpoint's groups. Every identifier here is synthetic.
func TestSignedADEHoldWaitsForRuleGroupEvaluation(t *testing.T) {
	t.Parallel()
	for _, scenario := range []struct {
		name                        string
		migrating                   bool
		agent, lateAgent, suggested bool
	}{
		{name: "managed-migration", migrating: true},
		{name: "ordinary-enrolment"},
		{name: "ordinary-enrolment-suggested", suggested: true},
		{name: "managed-migration-suggested", migrating: true, suggested: true},
		{name: "managed-migration-agent", migrating: true, agent: true},
		{name: "ordinary-enrolment-agent", agent: true},
		{name: "managed-migration-late-agent", migrating: true, agent: true, lateAgent: true},
		{name: "ordinary-enrolment-late-agent", agent: true, lateAgent: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			graph, profileStore := newMigrationConnectGraph(t)
			f := graph.f
			worker := layercompose.NewWorker(f.pool, profileStore, nil)
			if worker == nil {
				t.Fatal("profile composition fixture unavailable")
			}
			t.Cleanup(func() { _ = worker.Close() })
			pool := f.h.ApplicationPool()
			// The sweep asks for an early rule evaluation instead of leaving the
			// device to wait for the schedule.
			prompts := 0
			sweeper := NewHeldReleaseSweeper(pool, true, true).WithGroupEvaluationPrompt(func() { prompts++ })
			replay := migrationPhoneReplay
			if !scenario.migrating {
				replay = strings.ReplaceAll(replay, `,"mdm_migration_deadline":"2026-12-01T00:00:00Z"`, "")
			}
			assignment := seedOwnedADEAssignmentWithReplay(t, graph, time.Now().Add(time.Hour), []string{"SERIAL"}, replay)
			seedOwnedIssuedBridge(t, graph, assignment, f.cert)
			engine := declarative.NewPostgresEngine(f.pool, false).WithStatusSubscriptionsEnabled(true)
			graph.service.WithDeclarativeEngine(engine)

			// The group, its rule and its profile exist before the device arrives,
			// through the ordinary producers, and the schedule has already run.
			owner := reenrolmentOwner(t, &policyFixture{h: f.h, ctx: ctx})
			groupService := groups.NewService(pool, groups.Limits{PageItems: 10, CursorUTF8Bytes: 1024, ResponseBytes: 65536, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 10})
			createKey := sha256.Sum256([]byte("rule group create"))
			fingerprint := sha256.Sum256([]byte("rule group request"))
			created, err := groupService.Create(ctx, groups.CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "automated enrolments", IdempotencyDigest: createKey[:], RequestFingerprint: fingerprint[:]})
			if err != nil {
				t.Fatalf("create rule group: %v", err)
			}
			group := uuid.MustParse(created.Group.ID)
			rule := groups.Rule{Predicate: &groups.Predicate{Fact: "ade_enrolled", Op: "equals", Value: "true"}}
			if scenario.agent {
				// Only the endpoint matches this one, never the enrolment itself.
				rule = groups.Rule{Predicate: &groups.Predicate{Fact: "platform", Op: "equals", Value: "macos"}}
			}
			if err := groupService.SetRule(ctx, groups.SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Rule: rule}); err != nil {
				t.Fatalf("save group rule: %v", err)
			}
			const identifier = "com.example.rule-group-profile"
			raw, err := plist.Marshal(map[string]any{
				"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier, "PayloadUUID": uuid.NewString(),
				"PayloadContent": []any{map[string]any{
					"PayloadType": "com.apple.applicationaccess", "PayloadVersion": 1, "PayloadIdentifier": identifier + ".restrictions",
					"PayloadUUID": uuid.NewString(), "allowCamera": true,
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
			validator, err := profiles.NewValidator(1 << 20)
			if err != nil {
				t.Fatal(err)
			}
			authoring := layercompose.NewAuthoring(pool, validator, nil)
			if _, err := authoring.SetGroupPriority(ctx, owner, group, 10, "rule-group-priority"); err != nil {
				t.Fatalf("set rule group priority: %v", err)
			}
			if _, err := authoring.Create(ctx, owner, layercompose.AssignmentInput{SelectorKind: "group", GroupID: group, DisplayName: "Fixture profile", ProfileRaw: raw}, "rule-group-profile"); err != nil {
				t.Fatalf("assign the profile to the rule group: %v", err)
			}
			if _, err := groupService.EvaluateScheduled(ctx); err != nil {
				t.Fatalf("scheduled evaluation before arrival: %v", err)
			}
			if err := worker.Tick(ctx); err != nil {
				t.Fatal(err)
			}

			requireSignedStatus(ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": f.channel, "SerialNumber": "SERIAL", "ProductName": "iPhone17,1", "OSVersion": "27.0"}, http.StatusOK)
			sendAwaiting(ctx, t, graph, "arrival")
			id, ade := readADEBit(ctx, t, graph)
			if !ade {
				t.Fatal("signed activation did not record the automated enrolment")
			}
			var migrations int
			if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM mdm_ade_managed_migrations WHERE enrolment_id=$1`, id).Scan(&migrations); err != nil {
				t.Fatal(err)
			}
			if (migrations == 1) != scenario.migrating {
				t.Fatalf("migration markers = %d, migrating = %t", migrations, scenario.migrating)
			}
			requireHeld := func(stage string) {
				t.Helper()
				if err := sweeper.Sweep(ctx); err != nil {
					t.Fatal(err)
				}
				if got := deviceConfiguredCommands(ctx, t, graph, id); got != 0 {
					t.Fatalf("DeviceConfigured queued %s: %d", stage, got)
				}
			}

			var endpoint uuid.UUID
			if scenario.suggested {
				suggested := correlateActiveEndpoint(ctx, t, graph, owner.UserID)
				if _, err := pool.Exec(ctx, `UPDATE mdm_agent_device_correlations SET status='high',confidence='high' WHERE agent_device_id=$1`, suggested); err != nil {
					t.Fatal(err)
				}
			}
			if scenario.agent {
				if scenario.lateAgent {
					if err := worker.Tick(ctx); err != nil {
						t.Fatal(err)
					}
					requireHeld("before any rule evaluation")
					if _, err := groupService.EvaluateScheduled(ctx); err != nil {
						t.Fatalf("scheduled evaluation before the agent was matched: %v", err)
					}
				}
				endpoint = correlateActiveEndpoint(ctx, t, graph, owner.UserID)
				if scenario.lateAgent {
					requireHeld("before the composer saw the agent")
				}
				prompts = 0
			}

			// The composer settles first. No rule has seen the device, so it is
			// in no group and its accepted set is empty.
			if err := worker.Tick(ctx); err != nil {
				t.Fatal(err)
			}
			requireHeld("before the group rules were evaluated")
			if prompts != 1 {
				t.Fatalf("early rule evaluations asked for by one sweep = %d, want 1", prompts)
			}
			migrationDrainToIdle(ctx, t, graph)
			requireHeld("by a poll before the group rules were evaluated")

			evaluations, err := groupService.EvaluateScheduled(ctx)
			if err != nil {
				t.Fatalf("scheduled evaluation after arrival: %v", err)
			}
			selected := false
			for _, evaluation := range evaluations {
				if evaluation.GroupID == created.Group.ID {
					members, member := evaluation.Revision.AgentlessEnrolmentIDs, id.String()
					if scenario.agent {
						members, member = evaluation.Revision.EndpointIDs, endpoint.String()
					}
					selected = evaluation.Changed && slices.Contains(members, member)
				}
			}
			if !selected {
				t.Fatalf("the scheduled evaluation did not select the new device: %+v", evaluations)
			}
			// The rules have run, but the composer has not seen the new revision.
			// Nothing more is owed by the rules, so no sweep asks again.
			asked := prompts
			requireHeld("before the composer expanded the group revision")
			if err := worker.Tick(ctx); err != nil {
				t.Fatal(err)
			}
			// The group's profile is assigned now, and not yet installed.
			requireHeld("before the group's profile was installed")

			next := migrationConnect(ctx, t, graph, "Idle", "")
			for range 12 {
				if next.Command.RequestType == "InstallProfile" || next.Command.RequestType == mdm.DeviceConfiguredRequestType || next.CommandUUID == "" {
					break
				}
				next = migrationConnect(ctx, t, graph, "Acknowledged", next.CommandUUID)
			}
			if next.Command.RequestType != "InstallProfile" {
				t.Fatalf("expected the group's InstallProfile offer, got %q", next.Command.RequestType)
			}
			if got := deviceConfiguredCommands(ctx, t, graph, id); got != 0 {
				t.Fatalf("DeviceConfigured queued while the group's profile was in flight: %d", got)
			}
			migrationConnect(ctx, t, graph, "Acknowledged", next.CommandUUID)
			if err := sweeper.Sweep(ctx); err != nil {
				t.Fatal(err)
			}
			if got := deviceConfiguredCommands(ctx, t, graph, id); got != 1 {
				t.Fatalf("DeviceConfigured commands after the group's profile installed = %d, want 1", got)
			}
			offer := migrationDrainToRelease(ctx, t, graph)
			if scenario.migrating {
				assertMigrationRelease(ctx, t, graph, id, uuid.Nil, "ready", offer)
			}
			migrationConnect(ctx, t, graph, "Acknowledged", offer)
			if err := sweeper.Sweep(ctx); err != nil {
				t.Fatal(err)
			}
			if got := deviceConfiguredCommands(ctx, t, graph, id); got != 1 {
				t.Fatalf("DeviceConfigured commands after the release = %d, want 1", got)
			}
			if prompts != asked {
				t.Fatalf("sweeps asked for %d rule evaluations after the rules had run", prompts-asked)
			}
		})
	}
}

// correlateActiveEndpoint seeds an active agent endpoint and matches the
// enrolled device to it, as reconciliation does once both have reported.
func correlateActiveEndpoint(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, owner string) uuid.UUID {
	t.Helper()
	pool := graph.f.h.ApplicationPool()
	endpoint := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix)
		VALUES($1,'arriving member','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, endpoint, owner); err != nil {
		t.Fatal(err)
	}
	proof := sha256.Sum256([]byte("arriving member correlation"))
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
		VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), graph.f.channel, endpoint, proof[:]); err != nil {
		t.Fatal(err)
	}
	return endpoint
}

func deviceConfiguredCommands(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, enrolment uuid.UUID) int {
	t.Helper()
	var count int
	if err := graph.f.pool.QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
		WHERE q.enrolment_id=$1 AND c.request_type=$2`, enrolment, mdm.DeviceConfiguredRequestType).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}
