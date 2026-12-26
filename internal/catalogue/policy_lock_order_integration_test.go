package catalogue

import (
	"context"
	"crypto/sha256"
	"io/fs"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	catalogueprotocol "github.com/m7kni/brewmdm-protocol/go/catalogue"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// Regression for #1417: the agent catalogue read, self-install preflight and
// request resolved (and locked) the endpoint, key and session before
// policy_state, while the agent's policy fetch takes policy_state first. Each
// path is paused with its device rows locked; the fetch then waits on it, and
// on release the old order makes the path wait for the fetch: PostgreSQL 40P01.
func TestAgentCataloguePathsTakePolicyStateBeforeDeviceRowsAgainstPolicyFetch(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startCatalogueLockOrderSchema(t)
	token, keys := seedCatalogueLockOrderDevice(ctx, t, harness)
	user := AgentLocalUser{UID: 501, AuditSessionID: 7}
	for _, path := range []struct {
		name string
		run  func(context.Context, *PostgresAgentStore) error
	}{
		{"catalogue read", func(ctx context.Context, store *PostgresAgentStore) error {
			_, err := store.Catalogue(ctx, token, user)
			return err
		}},
		{"self-install preflight", func(ctx context.Context, store *PostgresAgentStore) error {
			return store.PreflightSelfInstall(ctx, token, AgentPackage{Kind: "formula", Identity: "homebrew/core/git"})
		}},
		{"request", func(ctx context.Context, store *PostgresAgentStore) error {
			_, err := store.CreateRequest(ctx, token, AgentRequestInput{
				Package: AgentPackage{Kind: "formula", Identity: "homebrew/core/tree"}, LocalUser: user, Justification: "needed for work",
				IdempotencyDigest: endpoint.IdempotencyDigest(sha256Bytes("catalogue-lock-order-request")), RequestFingerprint: endpoint.RequestFingerprint(sha256Bytes("catalogue-lock-order-request-fingerprint")),
			})
			return err
		}},
	} {
		t.Run(path.name, func(t *testing.T) {
			// Pause once the path has locked the device session.
			barrier := newPolicyLockOrderBarrier(func(query string) bool {
				return strings.HasPrefix(query, "SELECT last_seen_at, reader_capabilities FROM device_sessions WHERE id = $1")
			})
			ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			pool := policyLockOrderPool(ctx, t, harness, barrier)
			store, err := NewPostgresAgentStore(pool, agentCatalogueAdmissionStub{})
			if err != nil {
				t.Fatal(err)
			}
			fetcher := policy.NewService(pool, keys, audit.NewPostgresAppender())
			outcome := racePolicyLockOrder(ctx, t, harness, barrier,
				func(ctx context.Context) error { return path.run(ctx, store) },
				func(ctx context.Context) error { _, err := fetcher.Effective(ctx, token); return err })
			if deadlocks := barrier.deadlocks.Load(); deadlocks != 0 {
				t.Fatalf("%s and policy fetch deadlocked (40P01 x%d): path=%v fetch=%v", path.name, deadlocks, outcome.held, outcome.waiter)
			}
			if outcome.held != nil || outcome.waiter != nil {
				t.Fatalf("%s=%v fetch=%v, want both to succeed", path.name, outcome.held, outcome.waiter)
			}
		})
	}
}

// Regression for the #1417 repair: console approval locked the catalogue
// request row and then policy_state (through lockCurrentPolicyBaseline), while
// the agent's CreateRequest replay takes policy_state (in resolveAgentSession)
// and then the same request row. Either side is paused with its first lock
// held; on release the old order makes each wait for the other: 40P01.
func TestCatalogueApprovalTakesPolicyStateBeforeRequestRowAgainstAgentReplay(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startCatalogueLockOrderSchema(t)
	token, _ := seedCatalogueLockOrderDevice(ctx, t, harness)
	owner := seedCatalogueSession(ctx, t, harness, "owner")
	user := AgentLocalUser{UID: 501, AuditSessionID: 7}
	for _, direction := range []struct {
		name string
		// approvalHeld pauses the approval once it has locked the request row;
		// otherwise the agent replay is paused once it has locked its session.
		approvalHeld bool
		match        func(string) bool
	}{
		{"approval holds the request row", true, func(query string) bool {
			return strings.HasPrefix(query, "-- name: LockCatalogueRequest :one")
		}},
		{"agent replay holds policy_state", false, func(query string) bool {
			return strings.HasPrefix(query, "SELECT last_seen_at, reader_capabilities FROM device_sessions WHERE id = $1")
		}},
	} {
		t.Run(direction.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			setup, err := NewPostgresAgentStore(harness.ApplicationPool(), agentCatalogueAdmissionStub{})
			if err != nil {
				t.Fatal(err)
			}
			input := AgentRequestInput{
				Package: AgentPackage{Kind: "formula", Identity: "homebrew/core/" + strings.ReplaceAll(direction.name, " ", "-")}, LocalUser: user, Justification: "needed for work",
				IdempotencyDigest:  endpoint.IdempotencyDigest(sha256Bytes("catalogue-approval-lock-order-" + direction.name)),
				RequestFingerprint: endpoint.RequestFingerprint(sha256Bytes("catalogue-approval-lock-order-fingerprint-" + direction.name)),
			}
			created, err := setup.CreateRequest(ctx, token, input)
			if err != nil {
				t.Fatalf("seed agent request: %v", err)
			}
			barrier := newPolicyLockOrderBarrier(direction.match)
			pool := policyLockOrderPool(ctx, t, harness, barrier)
			agent, err := NewPostgresAgentStore(pool, agentCatalogueAdmissionStub{})
			if err != nil {
				t.Fatal(err)
			}
			browser, err := newPostgresBrowserService(pool, BrowserServiceLimits{PageItems: catalogueprotocol.CatalogueV1PageSizeMaximum}, nil)
			if err != nil {
				t.Fatal(err)
			}
			approve := func(ctx context.Context) error {
				_, err := browser.ApproveRequest(ctx, owner, catalogueMutationForTest("approve", created.ID, "", "", "", "approval-lock-order-"+direction.name))
				return err
			}
			var replayed Request
			replay := func(ctx context.Context) error {
				var err error
				replayed, err = agent.CreateRequest(ctx, token, input)
				return err
			}
			held, waiter := approve, replay
			if !direction.approvalHeld {
				held, waiter = replay, approve
			}
			outcome := racePolicyLockOrder(ctx, t, harness, barrier, held, waiter)
			if deadlocks := barrier.deadlocks.Load(); deadlocks != 0 {
				t.Fatalf("approval and agent replay deadlocked (40P01 x%d): held=%v waiter=%v", deadlocks, outcome.held, outcome.waiter)
			}
			if outcome.held != nil || outcome.waiter != nil {
				t.Fatalf("held=%v waiter=%v, want approval and replay both to succeed", outcome.held, outcome.waiter)
			}
			if replayed.ID != created.ID {
				t.Fatalf("replay returned request %q, want %q", replayed.ID, created.ID)
			}
			var state string
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state FROM catalogue_requests WHERE id = $1`, created.ID).Scan(&state); err != nil || state != string(RequestApproved) {
				t.Fatalf("request state = %q, %v; want approved", state, err)
			}
		})
	}
}

func startCatalogueLockOrderSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	entries, err := os.ReadDir("../../db/schema")
	if err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		content, err := os.ReadFile("../../db/schema/" + entry.Name()) // #nosec G304 -- committed schema fragment names.
		if err != nil {
			t.Fatal(err)
		}
		files[entry.Name()] = &fstest.MapFile{Data: content, Mode: fs.FileMode(0o600)}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	if _, err := harness.MigrationPool().Exec(context.Background(), `UPDATE brewmdm_instance_identity SET public_origin='https://control.example.test' WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	return harness
}

// seedCatalogueLockOrderDevice enrols one device with a current inventory and
// activates a real signed baseline over it, so the fetch and every catalogue
// path succeed on their own.
func seedCatalogueLockOrderDevice(ctx context.Context, t *testing.T, harness *testdb.Harness) (endpoint.SessionTokenDigest, policy.WrappingKeyProvider) {
	t.Helper()
	ownerID, ownerSessionID := uuid.NewString(), uuid.NewString()
	deviceID, keyID, challengeID, sessionID, observationID := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	token := sha256Bytes("catalogue-lock-order-session")
	metadata := `[{"kind":"formula","identity":"homebrew/core/git","displayName":"git","description":"git","homepage":"https://example.test/git","availableVersion":"2.47.0"}]`
	if _, err := harness.MigrationPool().Exec(ctx, `
WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id) INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person;
INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at)
VALUES($2,$1,'general',$3,$4,clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour');
INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($5,'catalogue lock order endpoint','test','active',clock_timestamp(),$1,'macos','/opt/homebrew');
INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES($6,$5,1,'key','active',clock_timestamp());
INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at,consumed_at)
VALUES($7,$5,$6,'challenge','body','device-session','consumed',clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp());
INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
VALUES($8,$5,$6,$7,$9,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours');
INSERT INTO homebrew_inventory_evidence_descriptors(device_id,evidence_digest,codec,raw_byte_length,created_at) VALUES($5,$10,'gzip',1,clock_timestamp());
INSERT INTO homebrew_inventory_observations(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
VALUES($5,$11,clock_timestamp(),clock_timestamp(),clock_timestamp(),clock_timestamp(),'test','test','hash',$10,true,'baseline');
INSERT INTO device_homebrew_inventory_heads(device_id,observation_id,history_observation_id,collected_at,content_hash,catalogue_metadata,accepted_at)
VALUES($5,$11,$11,clock_timestamp(),'hash',$12::jsonb,clock_timestamp())`,
		pgx.QueryExecModeSimpleProtocol, ownerID, ownerSessionID, sha256Bytes("catalogue-lock-order-owner-token"), sha256Bytes("catalogue-lock-order-owner-csrf"),
		deviceID, keyID, challengeID, sessionID, token, sha256Bytes("catalogue-lock-order-evidence"), observationID, metadata); err != nil {
		t.Fatalf("seed catalogue lock order device: %v", err)
	}
	testdb.SignIn(ctx, t, harness.MigrationPool(), ownerSessionID)
	material := sha256.Sum256([]byte("catalogue lock order policy wrapping material"))
	keys, err := policy.NewStaticWrappingKeyProvider(1, material[:])
	if err != nil {
		t.Fatal(err)
	}
	input, err := policy.NewAuthoringInput(
		protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Allowlist, Allowed: []string{"homebrew/core/git"}},
		protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open},
	)
	if err != nil {
		t.Fatal(err)
	}
	request, err := policy.NewActivationRequest(ownerID, ownerSessionID, 0, endpoint.IdempotencyDigest(sha256Bytes("catalogue-lock-order-activation")), endpoint.RequestFingerprint(sha256Bytes("catalogue-lock-order-activation-fingerprint")), input)
	if err != nil {
		t.Fatal(err)
	}
	if receipt, err := policy.NewService(harness.ApplicationPool(), keys, audit.NewPostgresAppender()).Activate(ctx, request); err != nil || receipt.Revision != 1 {
		t.Fatalf("activate policy = %#v, %v", receipt, err)
	}
	return endpoint.SessionTokenDigest(token), keys
}
