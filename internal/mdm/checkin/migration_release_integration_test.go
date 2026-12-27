package checkin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	mdm "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/micromdm/plist"
)

// Hand-authored recordings of Apple's device assignment response shape. All
// identifiers, dates and credentials are synthetic; the transport cannot
// contact Apple. The existing fixture supplies only the issuance precondition.
const migrationPhoneReplay = `{"cursor":"fixture-page","more_to_follow":false,"fetched_until":"2026-11-29T00:00:00Z","devices":[{"serial_number":"SERIAL","device_family":"iPhone","profile_uuid":"owned-profile","profile_status":"assigned","mdm_migration_deadline":"2026-12-01T00:00:00Z"}]}`

func TestSignedADEMigrationQueuesOnceOnDestination(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"fresh-destination", "group-composition", "qualified-local-lineage", "timeout", "ordinary-ade", "imperative-acknowledged", "imperative-pending", "imperative-failed"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			graph, profileStore := newMigrationConnectGraph(t)
			f := graph.f
			worker := layercompose.NewWorker(f.pool, profileStore, nil)
			if worker == nil {
				t.Fatal("profile composition fixture unavailable")
			}
			t.Cleanup(func() { _ = worker.Close() })
			// Use a separate application pool so the sweep can compete with Connect
			// even though the signed check-in fixture's own pool has one connection.
			sweeper := NewHeldReleaseSweeper(f.h.ApplicationPool(), true, true)
			replay := migrationPhoneReplay
			if scenario == "ordinary-ade" {
				replay = strings.ReplaceAll(replay, `,"mdm_migration_deadline":"2026-12-01T00:00:00Z"`, "")
			}
			assignment := seedOwnedADEAssignmentWithReplay(t, graph, time.Now().Add(time.Hour), []string{"SERIAL"}, replay)
			seedOwnedIssuedBridge(t, graph, assignment, f.cert)
			engine := declarative.NewPostgresEngine(f.pool, false).WithStatusSubscriptionsEnabled(true)
			graph.service.WithDeclarativeEngine(engine)
			authenticate := map[string]any{"MessageType": "Authenticate", "UDID": f.channel, "SerialNumber": "SERIAL", "ProductName": "iPhone17,1", "OSVersion": "27.0"}
			requireSignedStatus(ctx, t, graph.transport, authenticate, http.StatusOK)
			var predecessor uuid.UUID
			var declarationID uuid.UUID
			if scenario == "qualified-local-lineage" || scenario == "timeout" {
				requireSignedStatus(ctx, t, graph.transport, awaitingToken(t, raceToken(t, f.channel, "prior"), false), http.StatusOK)
				predecessor, _ = readADEBit(ctx, t, graph)
				if err := engine.Enable(ctx, predecessor, "migration app fixture"); err != nil {
					t.Fatal(err)
				}
				migrationAppCapabilities(ctx, t, graph)
				var err error
				declarationID, err = engine.Save(ctx, declarative.SaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.app.managed", Identifier: "com.example.migration-app", Payload: []byte(`{"BundleID":"com.example.migration-app","InstallBehavior":{"Install":"Required","License":{"Assignment":"Device"}}}`), EnrolmentIDs: []uuid.UUID{predecessor}})
				if err != nil {
					t.Fatal(err)
				}
				if _, err = engine.Save(ctx, declarative.SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.migration-activation", Payload: []byte(`{"StandardConfigurations":["com.example.migration-app"]}`), EnrolmentIDs: []uuid.UUID{predecessor}}); err != nil {
					t.Fatal(err)
				}
				// The earlier generation's positive report is ordinary evidence
				// for that enrolment only; it cannot settle its successor.
				migrationAppReport(ctx, t, graph, migrationManifest(ctx, t, graph), "managed")
				if scenario == "timeout" {
					requireSignedStatus(ctx, t, graph.transport, map[string]any{"MessageType": "CheckOut", "UDID": f.channel}, http.StatusOK)
				}
				// A new signed bridge replaces the real prior signed enrolment.
				graph.transport, f.cert = issuedSignerTransport(t, f.h, graph.server)
				seedOwnedIssuedBridge(t, graph, assignment, f.cert)
				requireSignedStatus(ctx, t, graph.transport, authenticate, http.StatusOK)
			}
			sendAwaiting(ctx, t, graph, "migration")
			id, ade := readADEBit(ctx, t, graph)
			if !ade || predecessor != uuid.Nil && id != predecessor {
				t.Fatal("signed activation did not retain its qualified local enrolment")
			}
			if state, imperative := strings.CutPrefix(scenario, "imperative-"); imperative {
				proveMigrationImperativeRelease(ctx, t, graph, worker, sweeper, id, state)
				return
			}
			if scenario == "fresh-destination" {
				// No accepted evaluation exists yet. A signed Idle cannot treat that
				// as an empty set, even if an unavailable attempt marks the head clean.
				migrationDrainToIdle(ctx, t, graph)
				if err := worker.Expand(ctx); err != nil {
					t.Fatal(err)
				}
				recordUnsuccessfulMigrationEvaluation(ctx, t, graph, id, "target-unavailable")
				migrationDrainToIdle(ctx, t, graph)
				assertMigrationRelease(ctx, t, graph, id, predecessor, "", "")
				markMigrationEvaluationDirty(ctx, t, graph, id)
			}
			if err := worker.Tick(ctx); err != nil {
				t.Fatal(err)
			}
			if scenario == "ordinary-ade" {
				var count int
				if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM mdm_ade_managed_migrations WHERE enrolment_id=$1`, id).Scan(&count); err != nil || count != 0 {
					t.Fatalf("ordinary ADE gained a migration marker: %d, %v", count, err)
				}
				migrationDrainToRelease(ctx, t, graph)
				return
			}
			if scenario == "group-composition" {
				proveMigrationGroupFence(ctx, t, graph, worker, sweeper, id)
				return
			}
			if predecessor != uuid.Nil {
				assertMigrationRelease(ctx, t, graph, id, predecessor, "", "")
				migrationAppCapabilities(ctx, t, graph)
				manifest := migrationManifest(ctx, t, graph)
				migrationAppReport(ctx, t, graph, manifest, "installing")
				migrationDrainToIdle(ctx, t, graph)
				assertMigrationRelease(ctx, t, graph, id, predecessor, "", "")
				if scenario == "timeout" {
					backdateHold(ctx, t, graph, id, 16*time.Minute)
					started := migrationHoldStarted(ctx, t, graph, id, true)
					candidates, err := sweeper.candidates(ctx, nil, heldReleaseSweepLimit)
					if err != nil || len(candidates) != 1 || candidates[0].enrolment != id {
						t.Fatalf("expected the overdue migration in the sweep page: %v, %v", candidates, err)
					}
					requireSignedStatus(ctx, t, graph.transport, awaitingToken(t, raceToken(t, f.channel, "not-waiting"), false), http.StatusOK)
					if !migrationHoldStarted(ctx, t, graph, id, false).Equal(started) {
						t.Fatal("leaving Setup Assistant moved the original timer")
					}
					// The sweep page is stale. Its release transaction, like Connect,
					// must read current waiting after taking the enrolment lock.
					if err := sweeper.releaseOne(ctx, candidates[0]); err != nil {
						t.Fatal(err)
					}
					migrationDrainToIdle(ctx, t, graph)
					assertMigrationRelease(ctx, t, graph, id, predecessor, "", "")
					sendAwaiting(ctx, t, graph, "waiting-again")
					if !migrationHoldStarted(ctx, t, graph, id, true).Equal(started) {
						t.Fatal("returning to Setup Assistant restarted the timer")
					}
				} else {
					const app = "com.example.migration-app"
					reported := func(declaration, state string) []map[string]string {
						return []map[string]string{{"identifier": app, "declaration-identifier": declaration, "state": state}}
					}
					// An app that failed, or that the device reports under another
					// declaration, still holds the release until the timeout.
					for _, held := range [][]map[string]string{reported(app, "failed"), reported("com.example.other-declaration", "managed"), nil} {
						migrationStatus(ctx, t, graph, migrationDeclarationReport(t, manifest, true, held))
						migrationDrainToIdle(ctx, t, graph)
						assertMigrationRelease(ctx, t, graph, id, predecessor, "", "")
					}
					if _, err := engine.Save(ctx, declarative.SaveRequest{DeclarationID: declarationID, DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.app.managed", Identifier: app, Payload: []byte(`{"BundleID":"com.example.migration-app","InstallBehavior":{"License":{"Assignment":"Device"}}}`)}); err != nil {
						t.Fatal(err)
					}
					current := migrationManifest(ctx, t, graph)
					if migrationAppToken(t, current) == migrationAppToken(t, manifest) {
						t.Fatal("assigned app revision did not change")
					}
					// Apple reports the declaration identifier, not its revision, so
					// a managed app releases Setup Assistant before the timeout.
					// The poll and sweep below race for that one decision.
					migrationStatus(ctx, t, graph, migrationDeclarationReport(t, current, true, reported(app, "managed")))
				}
			} else {
				// The composer accepted an empty set, but the latest evaluation now
				// rejects the candidate. A prior acceptance is not enough.
				recordUnsuccessfulMigrationEvaluation(ctx, t, graph, id, "rejected-compile-invalid")
				if err := sweeper.Sweep(ctx); err != nil {
					t.Fatal(err)
				}
				assertMigrationRelease(ctx, t, graph, id, predecessor, "", "")
				markMigrationEvaluationDirty(ctx, t, graph, id)
				if err := worker.Tick(ctx); err != nil {
					t.Fatal(err)
				}
				if !t.Run("target-trigger-pending-before-and-after-expansion", func(t *testing.T) {
					markMigrationEvaluationDirty(ctx, t, graph, id)
					if err := sweeper.Sweep(ctx); err != nil {
						t.Fatal(err)
					}
					assertMigrationRelease(ctx, t, graph, id, predecessor, "", "")
					if err := worker.Expand(ctx); err != nil {
						t.Fatal(err)
					}
					if err := sweeper.Sweep(ctx); err != nil {
						t.Fatal(err)
					}
					assertMigrationRelease(ctx, t, graph, id, predecessor, "", "")
					if err := worker.EvaluateEnrolment(ctx, id); err != nil {
						t.Fatal(err)
					}
				}) {
					return
				}
				// An unrelated trigger must not stop the ready decision when
				// the bounded lookup can account for all pending work.
				if _, err := f.pool.Exec(ctx, `INSERT INTO mdm_layer_triggers(kind,enrolment_id) VALUES('enrolment',$1)`, uuid.New()); err != nil {
					t.Fatal(err)
				}
				assertMigrationReleaseRollback(ctx, t, graph, sweeper, id)
			}

			outcome := "ready"
			var commandUUID string
			if scenario == "fresh-destination" || scenario == "qualified-local-lineage" {
				swept := make(chan error, 1)
				go func() { swept <- sweeper.Sweep(ctx) }()
				// Poll and sweep contend for the first decision. Whichever takes
				// the lock first, the offer and receipt must name one command.
				offer := migrationDrainToRelease(ctx, t, graph)
				if err := <-swept; err != nil {
					t.Fatal(err)
				}
				commandUUID = assertMigrationRelease(ctx, t, graph, id, predecessor, outcome, offer)
			} else {
				outcome = "incomplete"
				if err := sweeper.Sweep(ctx); err != nil {
					t.Fatal(err)
				}
				commandUUID = assertMigrationRelease(ctx, t, graph, id, predecessor, outcome, "")
			}

			if scenario == "qualified-local-lineage" {
				// Require a different app after the release decision and before
				// first offer; the same command and outcome must survive the edit.
				prior := migrationAppToken(t, migrationManifest(ctx, t, graph))
				if _, err := engine.Save(ctx, declarative.SaveRequest{DeclarationID: declarationID, DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.app.managed", Identifier: "com.example.migration-app", Payload: []byte(`{"BundleID":"com.example.next-app","InstallBehavior":{"Install":"Required","License":{"Assignment":"Device"}}}`)}); err != nil {
					t.Fatal(err)
				}
				if current := migrationAppToken(t, migrationManifest(ctx, t, graph)); current == prior {
					t.Fatal("policy edit did not change the assigned app revision")
				}
			}
			if got := migrationDrainToRelease(ctx, t, graph); got != commandUUID {
				t.Fatalf("offered UUID = %s, queued = %s", got, commandUUID)
			}
			if got := migrationConnect(ctx, t, graph, "Idle", ""); got.CommandUUID != commandUUID {
				t.Fatalf("ordinary retransmit changed the command to %s", got.CommandUUID)
			}
			if got := migrationConnect(ctx, t, graph, "NotNow", commandUUID); got.CommandUUID != "" || got.Command.RequestType != "" {
				t.Fatalf("NotNow did not end the Connect session: %+v", got)
			}
			assertMigrationQueueState(ctx, t, graph, id, commandUUID, "queued", 1)
			// Check even after the bound and a later signed state change. The
			// ordinary queue, not the migration decision, owns the reoffer.
			backdateHold(ctx, t, graph, id, 20*time.Minute)
			requireSignedStatus(ctx, t, graph.transport, awaitingToken(t, raceToken(t, f.channel, "after-queue"), false), http.StatusOK)
			if got := migrationDrainToRelease(ctx, t, graph); got != commandUUID {
				t.Fatalf("NotNow reoffer UUID = %s, want %s", got, commandUUID)
			}
			assertMigrationQueueState(ctx, t, graph, id, commandUUID, "in_flight", 2)
			migrationConnect(ctx, t, graph, "Acknowledged", commandUUID)
			sendAwaiting(ctx, t, graph, "repeat-token")
			migrationDrainToIdle(ctx, t, graph)
			if err := sweeper.Sweep(ctx); err != nil {
				t.Fatal(err)
			}
			assertMigrationRelease(ctx, t, graph, id, predecessor, outcome, commandUUID)
			assertMigrationQueueState(ctx, t, graph, id, commandUUID, "acknowledged", 2)
		})
	}
}

func proveMigrationImperativeRelease(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, worker *layercompose.Worker, sweeper *HeldReleaseSweeper, enrolment uuid.UUID, state string) {
	t.Helper()
	// An inert, unsigned fixture profile, delivered only to the signed local
	// Connect harness. Do not advertise the DDM legacy profile capability.
	const identifier = "com.example.migration-profile"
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
	owner := reenrolmentOwner(t, &policyFixture{h: graph.f.h, ctx: ctx})
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	author := layercompose.NewAuthoring(graph.f.pool, validator, nil)
	claim, err := author.Create(ctx, owner, layercompose.AssignmentInput{
		SelectorKind: "device", EnrolmentID: enrolment, DisplayName: "Fixture profile", ProfileRaw: raw,
	}, "migration-imperative-profile")
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	// Ensure the negative arms have a clean accepted set and no DDM condition
	// that could hide an incorrect ready decision.
	var commandUUID string
	var material []byte
	err = graph.f.pool.QueryRow(ctx, `SELECT c.command_uuid,p.raw_profile
		FROM mdm_layer_device_state h JOIN mdm_layer_evaluations ev ON ev.id=h.latest_evaluation_id
		JOIN mdm_layer_generation_entries entry ON entry.enrolment_id=h.enrolment_id AND entry.generation=h.accepted_generation
		JOIN mdm_layer_units unit ON unit.enrolment_id=entry.enrolment_id AND unit.compile_unit=entry.compile_unit
		JOIN mdm_profile_assignments a ON a.id=unit.profile_assignment_id AND a.desired_profile_id=unit.profile_id
		JOIN mdm_profiles p ON p.id=a.desired_profile_id
		JOIN mdm_profile_command_ownership own ON own.assignment_id=a.id AND own.generation=a.generation AND own.profile_id=a.desired_profile_id
		JOIN mdm_enrolment_queue q ON q.id=own.queue_id AND q.enrolment_id=a.enrolment_id
		JOIN mdm_commands c ON c.id=q.command_id AND c.command_uuid=own.command_uuid
		JOIN mdm_ade_managed_migrations m ON m.enrolment_id=h.enrolment_id
		WHERE h.enrolment_id=$1 AND entry.source_assignment_id=$2 AND entry.desired='present'
		  AND h.dirty_seq=h.evaluated_seq AND h.retry_after IS NULL AND ev.id=h.accepted_evaluation_id
		  AND ev.evaluated_at>=m.activated_at AND ev.status='selected' AND jsonb_array_length(ev.unit_rejections)=0
		  AND a.desired_present AND a.desired_route='imperative' AND a.profile_identifier=$3
		  AND c.request_type='InstallProfile' AND q.state='queued'`, enrolment, claim.AssignmentID, identifier).Scan(&commandUUID, &material)
	if err != nil {
		t.Fatalf("fixture did not compose the required imperative install: %v", err)
	}
	assertMigrationDeclarativeReadiness(ctx, t, graph, enrolment, true)
	if err := sweeper.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	assertMigrationRelease(ctx, t, graph, enrolment, uuid.Nil, "", "")

	next := migrationConnect(ctx, t, graph, "Idle", "")
	for range 12 {
		if next.Command.RequestType == "InstallProfile" || next.Command.RequestType == mdm.DeviceConfiguredRequestType || next.CommandUUID == "" {
			break
		}
		next = migrationConnect(ctx, t, graph, "Acknowledged", next.CommandUUID)
	}
	if next.Command.RequestType != "InstallProfile" || next.CommandUUID != commandUUID {
		t.Fatalf("expected the composed InstallProfile offer, got %s (%s)", next.Command.RequestType, next.CommandUUID)
	}
	if !bytes.Equal(next.Command.Payload, material) {
		t.Fatal("InstallProfile offer did not carry the current composed profile")
	}
	assertMigrationQueueState(ctx, t, graph, enrolment, commandUUID, "in_flight", 1)
	assertMigrationRelease(ctx, t, graph, enrolment, uuid.Nil, "", "")

	outcome := "ready"
	if state == "acknowledged" {
		migrationConnect(ctx, t, graph, "Acknowledged", commandUUID)
		assertMigrationQueueState(ctx, t, graph, enrolment, commandUUID, "acknowledged", 1)
	} else {
		if state == "failed" {
			migrationConnect(ctx, t, graph, "Error", commandUUID)
			assertMigrationQueueState(ctx, t, graph, enrolment, commandUUID, "failed", 1)
		}
		if err := sweeper.Sweep(ctx); err != nil {
			t.Fatal(err)
		}
		assertMigrationRelease(ctx, t, graph, enrolment, uuid.Nil, "", "")
		// Past the longest allowed setting, with no fabricated queue result.
		backdateHold(ctx, t, graph, enrolment, 3*time.Hour)
		if err := sweeper.Sweep(ctx); err != nil {
			t.Fatal(err)
		}
		outcome = "incomplete"
	}
	queued := assertMigrationRelease(ctx, t, graph, enrolment, uuid.Nil, outcome, "")
	if state == "pending" {
		// The ordinary queue still owns its in-flight install. A later ACK
		// can unblock delivery, but must not upgrade the timeout decision.
		migrationConnect(ctx, t, graph, "Acknowledged", commandUUID)
	}
	if offer := migrationDrainToRelease(ctx, t, graph); offer != queued {
		t.Fatalf("signed offer UUID = %s, queued release UUID = %s", offer, queued)
	}
	migrationConnect(ctx, t, graph, "Acknowledged", queued)
	if err := sweeper.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	assertMigrationRelease(ctx, t, graph, enrolment, uuid.Nil, outcome, queued)
}

func proveMigrationGroupFence(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, worker *layercompose.Worker, sweeper *HeldReleaseSweeper, enrolment uuid.UUID) {
	t.Helper()
	pool := graph.f.h.ApplicationPool()
	owner := reenrolmentOwner(t, &policyFixture{h: graph.f.h, ctx: ctx})
	endpoint := uuid.New()
	// Only the endpoint and its correlation are seeded. Use the ordinary group
	// and priority producers for the revisions, memberships and committed work.
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix)
		VALUES($1,'migration member','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, endpoint, owner.UserID); err != nil {
		t.Fatal(err)
	}
	proof := sha256.Sum256([]byte("migration member correlation"))
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
		VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), graph.f.channel, endpoint, proof[:]); err != nil {
		t.Fatal(err)
	}
	groupService := groups.NewService(pool, groups.Limits{PageItems: 10, CursorUTF8Bytes: 1024, ResponseBytes: 65536, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 10})
	createKey := sha256.Sum256([]byte("migration group create"))
	fingerprint := sha256.Sum256([]byte("migration group:" + endpoint.String()))
	result, err := groupService.Create(ctx, groups.CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "migration group", EndpointIDs: []string{endpoint.String()}, IdempotencyDigest: createKey[:], RequestFingerprint: fingerprint[:]})
	if err != nil {
		t.Fatalf("create migration group: %v", err)
	}
	group := uuid.MustParse(result.Group.ID)
	authoring := layercompose.NewAuthoring(pool, nil, nil)
	if _, err := authoring.SetGroupPriority(ctx, owner, group, 10, "migration-priority-initial"); err != nil {
		t.Fatalf("set initial migration group priority: %v", err)
	}
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	baseline := requireMigrationAcceptedEmpty(ctx, t, graph, enrolment, endpoint)

	// Emulate the in-flight author's group row lock without publishing work.
	// With a settled empty set, that lock alone must defer the release.
	author, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = author.Rollback(ctx) }()
	var locked uuid.UUID
	if err := author.QueryRow(ctx, `SELECT id FROM device_groups WHERE id=$1 FOR UPDATE`, group).Scan(&locked); err != nil {
		t.Fatal(err)
	}
	if err := sweeper.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	assertMigrationRelease(ctx, t, graph, enrolment, uuid.Nil, "", "")
	if err := author.Rollback(ctx); err != nil {
		t.Fatal(err)
	}

	// The real author commits a priority revision and its trigger. The old
	// accepted set cannot release while the group work is still unexpanded.
	if _, err := authoring.SetGroupPriority(ctx, owner, group, 20, "migration-priority-change"); err != nil {
		t.Fatalf("change migration group priority: %v", err)
	}
	if err := sweeper.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	assertMigrationRelease(ctx, t, graph, enrolment, uuid.Nil, "", "")
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := sweeper.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	assertMigrationRelease(ctx, t, graph, enrolment, uuid.Nil, "", "")
	if err := worker.EvaluateEnrolment(ctx, enrolment); err != nil {
		t.Fatal(err)
	}
	if current := requireMigrationAcceptedEmpty(ctx, t, graph, enrolment, endpoint); current <= baseline {
		t.Fatalf("group change did not produce a fresh evaluation: %d after %d", current, baseline)
	}
	// When the prefix overflows, a page of unrelated work cannot prove the
	// rest is unrelated. After expansion leaves only one, it need not be empty.
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_layer_triggers(kind,enrolment_id)
		SELECT 'enrolment',$1 FROM generate_series(1,257)`, uuid.New()); err != nil {
		t.Fatal(err)
	}
	if err := sweeper.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	assertMigrationRelease(ctx, t, graph, enrolment, uuid.Nil, "", "")
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := sweeper.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	queued := assertMigrationRelease(ctx, t, graph, enrolment, uuid.Nil, "ready", "")
	offer := migrationDrainToRelease(ctx, t, graph)
	if offer != queued {
		t.Fatalf("signed offer UUID = %s, swept release UUID = %s", offer, queued)
	}
	migrationConnect(ctx, t, graph, "Acknowledged", offer)
	migrationDrainToIdle(ctx, t, graph)
	if err := sweeper.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	assertMigrationRelease(ctx, t, graph, enrolment, uuid.Nil, "ready", offer)
}

func requireMigrationAcceptedEmpty(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, enrolment, endpoint uuid.UUID) int64 {
	t.Helper()
	var sequence int64
	var acceptedEmpty bool
	err := graph.f.pool.QueryRow(ctx, `SELECT evaluation.sequence,
		COALESCE(head.dirty_seq=head.evaluated_seq AND head.accepted_generation>0 AND head.accepted_evaluation_id IS NOT NULL
			AND head.correlation_agent_device_id=$2 AND head.correlation_status='verified'
			AND evaluation.evaluated_at>=migration.activated_at
			AND evaluation.status IN ('selected','unchanged') AND jsonb_array_length(evaluation.unit_rejections)=0
			AND NOT EXISTS (SELECT 1 FROM mdm_layer_generation_entries entry
				WHERE entry.enrolment_id=head.enrolment_id AND entry.generation=head.accepted_generation), false)
		FROM mdm_layer_device_state head
		JOIN mdm_layer_evaluations evaluation ON evaluation.id=head.latest_evaluation_id
		JOIN mdm_ade_managed_migrations migration ON migration.enrolment_id=head.enrolment_id
		WHERE head.enrolment_id=$1`, enrolment, endpoint).Scan(&sequence, &acceptedEmpty)
	if err != nil || !acceptedEmpty {
		t.Fatalf("expected a current accepted empty composition: sequence=%d, accepted-empty=%t, err=%v", sequence, acceptedEmpty, err)
	}
	return sequence
}

func migrationHoldStarted(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, enrolment uuid.UUID, wantWaiting bool) time.Time {
	t.Helper()
	var started time.Time
	var waiting bool
	err := graph.f.pool.QueryRow(ctx, `SELECT hold_started_at,awaiting_configuration FROM mdm_setup_assistant_states WHERE enrolment_id=$1`, enrolment).Scan(&started, &waiting)
	if err != nil || waiting != wantWaiting {
		t.Fatalf("signed waiting = %t, want %t: %v", waiting, wantWaiting, err)
	}
	return started
}

// Supply the composer's durable failure state, without replacing successful
// composition or the release path. A failure still advances the sequence.
func recordUnsuccessfulMigrationEvaluation(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, enrolment uuid.UUID, status string) {
	t.Helper()
	tag, err := graph.f.h.MigrationPool().Exec(ctx, `WITH evaluation AS (
		INSERT INTO mdm_layer_evaluations(id,enrolment_id,sequence,status,targeting,adapter_version,retained_generation,claim_inputs,causing_revisions,trigger_kinds,evaluated_at)
		SELECT $2,enrolment_id,latest_sequence+1,$3,'none','fixture',accepted_generation,'[]','[]','{}',clock_timestamp()
		FROM mdm_layer_device_state WHERE enrolment_id=$1 RETURNING id,sequence,status)
		UPDATE mdm_layer_device_state head
		SET evaluated_seq=head.dirty_seq,latest_sequence=evaluation.sequence,latest_evaluation_id=evaluation.id,status=evaluation.status
		FROM evaluation WHERE head.enrolment_id=$1`, enrolment, uuid.New(), status)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("record latest evaluation %s: %v", status, err)
	}
}

func markMigrationEvaluationDirty(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, enrolment uuid.UUID) {
	t.Helper()
	if _, err := graph.f.h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_layer_triggers(kind,enrolment_id) VALUES('enrolment',$1)`, enrolment); err != nil {
		t.Fatal(err)
	}
}

func assertMigrationReleaseRollback(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, sweeper *HeldReleaseSweeper, enrolment uuid.UUID) {
	t.Helper()
	// Fail the receipt write after the trigger sees the exact tentative command
	// in the same transaction. The failed queue and decision must both vanish.
	pool := graph.f.h.MigrationPool()
	if _, err := pool.Exec(ctx, `CREATE FUNCTION fail_migration_decision() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF EXISTS(SELECT 1 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
				WHERE q.enrolment_id=NEW.enrolment_id AND c.command_uuid=NEW.release_command_uuid::text AND c.request_type='DeviceConfigured') THEN
				RAISE EXCEPTION 'synthetic migration receipt fault';
			END IF;
			RAISE EXCEPTION 'release command was not present when writing receipt';
		END $$;
		CREATE TRIGGER fail_migration_decision BEFORE UPDATE OF release_outcome ON mdm_ade_managed_migrations
		FOR EACH ROW EXECUTE FUNCTION fail_migration_decision()`); err != nil {
		t.Fatal(err)
	}
	if err := sweeper.Sweep(ctx); err == nil || !strings.Contains(err.Error(), "synthetic migration receipt fault") {
		t.Fatalf("sweep did not fail after tentative enqueue: %v", err)
	}
	assertMigrationRelease(ctx, t, graph, enrolment, uuid.Nil, "", "")
	var commands int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_commands WHERE request_type='DeviceConfigured'`).Scan(&commands); err != nil || commands != 0 {
		t.Fatalf("rollback left %d DeviceConfigured commands: %v", commands, err)
	}
	if _, err := pool.Exec(ctx, `DROP TRIGGER fail_migration_decision ON mdm_ade_managed_migrations`); err != nil {
		t.Fatal(err)
	}
}

func assertMigrationQueueState(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, enrolment uuid.UUID, commandUUID, wantState string, wantAttempts int) {
	t.Helper()
	var state string
	var attempts int
	err := graph.f.pool.QueryRow(ctx, `SELECT q.state,q.attempts FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
		WHERE q.enrolment_id=$1 AND c.command_uuid=$2`, enrolment, commandUUID).Scan(&state, &attempts)
	if err != nil || state != wantState || attempts != wantAttempts {
		t.Fatalf("ordinary queue state = %s after %d attempts, want %s after %d: %v", state, attempts, wantState, wantAttempts, err)
	}
}

func newMigrationConnectGraph(t *testing.T) (*ownedCheckinGraph, *profiles.PostgresStore) {
	t.Helper()
	graph := newOwnedCheckinGraph(t)
	graph.service.WithProfileHold(true)
	verifier, err := mdm.NewSignatureVerifier(0)
	if err != nil {
		t.Fatal(err)
	}
	profiles := profiles.NewPostgresStore(graph.f.pool, audit.NewPostgresAppender(), profiles.RoutingConfig{DeclarativeEnabled: true, DDMStatusSubscriptionsEnabled: true})
	guard := func(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment uuid.UUID, idle bool) error {
		if err := profiles.GuardQueuedCommands(ctx, tx, scope, enrolment, idle); err != nil {
			return err
		}
		return graph.service.ReleaseHeldDeviceConfigured(ctx, tx, scope, enrolment, idle)
	}
	queue := command.NewPostgresQueue(graph.f.pool, profiles.ObserveCommandResult).WithRequireIssuedIdentity(true).WithProfilePollGuard(guard)
	mux := http.NewServeMux()
	mux.Handle(mdm.CheckInPath, graph.server.Config.Handler)
	mux.Handle(mdm.ConnectPath, command.NewHandler(command.HandlerConfig{Verifier: verifier, Service: queue}))
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	graph.server = server
	graph.transport, graph.f.cert = issuedSignerTransport(t, graph.f.h, server)
	return graph, profiles
}

func assertMigrationRelease(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, enrolment, predecessor uuid.UUID, outcome, commandUUID string) string {
	t.Helper()
	var prior uuid.UUID
	var gotOutcome, gotUUID string
	var commands int
	err := graph.f.pool.QueryRow(ctx, `SELECT COALESCE(m.predecessor_enrolment_id,'00000000-0000-0000-0000-000000000000'),COALESCE(m.release_outcome,''),COALESCE(m.release_command_uuid::text,''),
		(SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=e.id AND c.request_type='DeviceConfigured')
		FROM mdm_ade_managed_migrations m JOIN mdm_enrolments e ON e.id=m.enrolment_id
		JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=m.authentication_generation
		WHERE e.id=$1 AND m.apple_deadline='2026-12-01T00:00:00Z'::timestamptz AND m.activated_at IS NOT NULL`, enrolment).Scan(&prior, &gotOutcome, &gotUUID, &commands)
	wantCount := 1
	if outcome == "" {
		wantCount = 0
	}
	if err != nil || prior != predecessor || gotOutcome != outcome || commands != wantCount || (gotUUID == "") != (outcome == "") || commandUUID != "" && gotUUID != commandUUID {
		t.Fatalf("migration decision = (%s, %q, %q, %d): %v; want prior %s, %q and %d commands", prior, gotOutcome, gotUUID, commands, err, predecessor, outcome, wantCount)
	}
	return gotUUID
}

func migrationAppCapabilities(ctx context.Context, t *testing.T, graph *ownedCheckinGraph) {
	t.Helper()
	migrationStatus(ctx, t, graph, []byte(`{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.app.managed","com.apple.configuration.management.status-subscriptions"]},"status-items":["management.declarations","app.managed.list"]}}},"Errors":[]}`))
}

func migrationManifest(ctx context.Context, t *testing.T, graph *ownedCheckinGraph) declarative.Manifest {
	t.Helper()
	var manifest declarative.Manifest
	reply := runSignedCheckin(ctx, graph.transport, map[string]any{"MessageType": "DeclarativeManagement", "UDID": graph.f.channel, "Endpoint": "declaration-items"})
	if reply.err != nil || reply.status != http.StatusOK || json.Unmarshal(reply.body, &manifest) != nil {
		t.Fatalf("migration manifest: status=%d, %v", reply.status, reply.err)
	}
	return manifest
}

func migrationAppToken(t *testing.T, manifest declarative.Manifest) string {
	t.Helper()
	for _, item := range manifest.Declarations.Configurations {
		if item.Identifier == "com.example.migration-app" && item.ServerToken != "" {
			return item.ServerToken
		}
	}
	t.Fatal("current manifest omitted the assigned app revision")
	return ""
}

func migrationAppReport(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, manifest declarative.Manifest, state string) {
	t.Helper()
	_ = migrationAppToken(t, manifest)
	entries := map[string][]map[string]any{}
	for class, items := range map[string][]declarative.Item{"activations": manifest.Declarations.Activations, "assets": manifest.Declarations.Assets, "configurations": manifest.Declarations.Configurations, "management": manifest.Declarations.Management} {
		entries[class] = []map[string]any{}
		for _, item := range items {
			entries[class] = append(entries[class], map[string]any{"identifier": item.Identifier, "server-token": item.ServerToken, "active": true, "valid": "valid"})
		}
	}
	raw, err := json.Marshal(map[string]any{"StatusItems": map[string]any{"management.declarations": entries,
		"app.managed.list": []map[string]string{{"identifier": "com.example.migration-app", "declaration-identifier": "com.example.migration-app", "state": state}}}, "Errors": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	migrationStatus(ctx, t, graph, raw)
}

func migrationStatus(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, raw []byte) {
	t.Helper()
	message := map[string]any{"MessageType": "DeclarativeManagement", "UDID": graph.f.channel, "Endpoint": "status", "Data": raw}
	reply := runSignedCheckin(ctx, graph.transport, message)
	if reply.err != nil || reply.status != http.StatusOK {
		t.Fatalf("migration status: HTTP %d: %v", reply.status, reply.err)
	}
}

type migrationCommand struct {
	CommandUUID string `plist:"CommandUUID"`
	Command     struct {
		RequestType string `plist:"RequestType"`
		Payload     []byte `plist:"Payload"`
	} `plist:"Command"`
}

func migrationConnect(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, status, commandUUID string) migrationCommand {
	t.Helper()
	var next migrationCommand
	result := map[string]any{"UDID": graph.f.channel, "Status": status}
	if commandUUID != "" {
		result["CommandUUID"] = commandUUID
		if status == "Error" {
			result["ErrorChain"] = []map[string]any{{"ErrorCode": 12021, "ErrorDomain": "MCMDMErrorDomain"}}
		} else {
			result["QueryResponses"] = map[string]any{}
		}
	}
	raw, err := plist.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	response, err := graph.transport.DoReportResultsAndFetchNext(ctx, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	if err == nil && len(body) > 0 {
		err = plist.Unmarshal(body, &next)
	}
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("migration Connect: HTTP %d: %v", response.StatusCode, err)
	}
	return next
}

func migrationDrainToRelease(ctx context.Context, t *testing.T, graph *ownedCheckinGraph) string {
	t.Helper()
	return migrationDrain(ctx, t, graph, true)
}

func migrationDrainToIdle(ctx context.Context, t *testing.T, graph *ownedCheckinGraph) {
	t.Helper()
	migrationDrain(ctx, t, graph, false)
}

func migrationDrain(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, wantRelease bool) string {
	t.Helper()
	next := migrationConnect(ctx, t, graph, "Idle", "")
	for range 12 {
		switch next.Command.RequestType {
		case mdm.DeviceConfiguredRequestType:
			if !wantRelease {
				t.Fatal("DeviceConfigured offered before readiness or timeout")
			}
			return next.CommandUUID
		case "":
			if wantRelease {
				t.Fatal("idle before DeviceConfigured offer")
			}
			return ""
		default:
			if next.CommandUUID == "" {
				t.Fatal("command missing UUID")
			}
			next = migrationConnect(ctx, t, graph, "Acknowledged", next.CommandUUID)
		}
	}
	t.Fatalf("too many unrelated commands while awaiting DeviceConfigured (release wanted: %t)", wantRelease)
	return ""
}
