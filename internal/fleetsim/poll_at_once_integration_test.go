package fleetsim_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/campaign"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetsim"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// policyLockOverlapTracker counts statements and tracks the peak number of
// distinct connections that hold a policy_state row lock simultaneously.
// Because a connection's hold starts after the lock query returns and ends
// before COMMIT/ROLLBACK is sent, peak can exceed 1 only when policy_state is
// locked in shared mode.
type policyLockOverlapTracker struct {
	count         atomic.Int64
	active        atomic.Int64
	peak          atomic.Int64
	held          sync.Map
	firstSQLState atomic.Pointer[string]
}

type policyLockQueryKey struct{}

func (tracker *policyLockOverlapTracker) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	tracker.count.Add(1)
	sql := strings.TrimSpace(data.SQL)
	if strings.EqualFold(sql, "commit") || strings.EqualFold(sql, "rollback") {
		if _, wasHeld := tracker.held.LoadAndDelete(conn); wasHeld {
			tracker.active.Add(-1)
		}
		return ctx
	}
	if strings.Contains(sql, "FROM policy_state") && (strings.Contains(sql, "FOR SHARE") || strings.Contains(sql, "FOR UPDATE")) {
		return context.WithValue(ctx, policyLockQueryKey{}, true)
	}
	return ctx
}

func (tracker *policyLockOverlapTracker) TraceQueryEnd(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryEndData) {
	if data.Err != nil {
		tracker.recordSQLState(data.Err)
		return
	}
	if ctx.Value(policyLockQueryKey{}) != true {
		return
	}
	if _, already := tracker.held.LoadOrStore(conn, true); !already {
		current := tracker.active.Add(1)
		for {
			peak := tracker.peak.Load()
			if current <= peak || tracker.peak.CompareAndSwap(peak, current) {
				break
			}
		}
	}
}

func (*policyLockOverlapTracker) TraceBatchStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceBatchStartData) context.Context {
	return ctx
}

func (*policyLockOverlapTracker) TraceBatchQuery(context.Context, *pgx.Conn, pgx.TraceBatchQueryData) {
}

func (tracker *policyLockOverlapTracker) TraceBatchEnd(_ context.Context, _ *pgx.Conn, data pgx.TraceBatchEndData) {
	tracker.recordSQLState(data.Err)
}

// The store can hide the database error behind a public sentinel. Record only
// the SQLSTATE, not the query, its parameters or the server's error text.
func (tracker *policyLockOverlapTracker) recordSQLState(err error) {
	if err == nil || tracker.firstSQLState.Load() != nil {
		return
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		code := pgErr.SQLState()
		tracker.firstSQLState.CompareAndSwap(nil, &code)
	}
}

// Every device with work gets it at its next poll, however many devices are at
// work already, and one poll costs the same whatever that number is.
func TestDevicesThatPollAtOnceAllGetTheirWork(t *testing.T) {
	// Keep unrelated fixtures off the shared PostgreSQL server for this
	// scenario. The devices still poll concurrently within Drive.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	const devices = 1000
	harness, commands, fleet := startFleet(ctx, t, devices)
	created, err := campaign.NewStore(harness.ApplicationPool(), commands).Create(ctx, campaign.CreateInput{
		OwnerUserID: fleet.OwnerUserID, SessionID: fleet.SessionID,
		IdempotencyDigest:          digestBytes("fleetsim-poll-at-once-idempotency"),
		RequestFingerprint:         digestBytes("fleetsim-poll-at-once-request"),
		Operation:                  protocol.HomebrewPolicyOperationV1Install,
		Target:                     protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
		TargetEndpointIDs:          fleet.EndpointIDs(),
		CumulativeStageBasisPoints: []uint64{protocol.OperationCampaignV1StagedRatioBasisPointsDenominator},
	})
	if err != nil {
		t.Fatal(err)
	}
	tracker := &policyLockOverlapTracker{}
	config := harness.ApplicationPool().Config().Copy()
	config.ConnConfig.Tracer = tracker
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	counted := command.NewStore(pool)
	poll := func(device int) int64 {
		t.Helper()
		before := tracker.count.Load()
		if _, err := counted.NextOffer(ctx, fleet.Bindings[device]); err != nil {
			t.Fatalf("poll of device %d: %v", device, err)
		}
		return tracker.count.Load() - before
	}

	alone := poll(0)
	tracker.peak.Store(0)
	tracker.firstSQLState.Store(nil)
	start := time.Now()
	offers := fleet.Drive(ctx, counted, func(index int) fleetsim.Behaviour {
		if index == 0 || index == devices-1 {
			return fleetsim.BehaviourOffline
		}
		return fleetsim.BehaviourSilent
	})
	peak := tracker.peak.Load()
	t.Logf("%d polls at once: %s (peak overlapping policy_state holders: %d)", devices-2, time.Since(start), peak)
	refused, first := 0, -1
	for index := 1; index < devices-1; index++ {
		if !offers[index].Offered || offers[index].Err != nil {
			refused++
			if first == -1 {
				first = index
			}
		}
	}
	if refused != 0 {
		sqlState := "none"
		if code := tracker.firstSQLState.Load(); code != nil {
			sqlState = *code
		}
		t.Fatalf("%d of %d devices that polled at once got no work: first device index %d at %q: %v (wave context: %v; first observed SQLSTATE: %s)",
			refused, devices-2, first, offers[first].Stage, offers[first].Err, ctx.Err(), sqlState)
	}
	if peak < 2 {
		t.Fatalf("peak overlapping policy_state lock holders during %d concurrent polls = %d, want >= 2", devices-2, peak)
	}
	if last := poll(devices - 1); last != alone {
		t.Errorf("a poll took %d statements with %d devices at work, %d with none", last, devices-1, alone)
	}
	t.Logf("one poll: %d statements", alone)
	assertGlobalActiveTargets(ctx, t, harness, devices)
	assertExactlyOnceCampaignTargets(ctx, t, harness, created, fleet.EndpointIDs())
}

// Every device fetching policy at once gets its signed bundle, fetches overlap
// on policy_state instead of queueing behind one lock, and one fetch costs the
// same regardless of fleet size (#126 AC5).
func TestDevicesThatFetchPolicyAtOnceAllGetTheirPolicy(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	const devices = 1000
	harness := startSchema(t)
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE brewmdm_instance_identity SET public_origin='https://control.fleetsim.invalid' WHERE singleton`); err != nil {
		t.Fatal(err)
	}

	ownerID, ownerSessionID := uuid.NewString(), uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, ownerID); err != nil {
		t.Fatalf("seed policy owner: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, created_at, last_seen_at, idle_expires_at, absolute_expires_at)
		VALUES ($1, $2, 'general', $3, $4, clock_timestamp(), clock_timestamp(), clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '1 hour')`,
		ownerSessionID, ownerID, digestBytes("fleetsim-fetch-owner-token-"+ownerSessionID), digestBytes("fleetsim-fetch-owner-csrf-"+ownerSessionID)); err != nil {
		t.Fatalf("seed policy owner session: %v", err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), ownerSessionID)

	deviceIDs := make([]uuid.UUID, devices)
	keyIDs := make([]uuid.UUID, devices)
	challengeIDs := make([]uuid.UUID, devices)
	sessionIDs := make([]uuid.UUID, devices)
	names := make([]string, devices)
	publicKeys := make([][]byte, devices)
	challengeDigests := make([][]byte, devices)
	bodyDigests := make([][]byte, devices)
	tokenDigests := make([][]byte, devices)
	tokens := make([]endpoint.SessionTokenDigest, devices)
	for i := range devices {
		deviceIDs[i] = uuid.New()
		keyIDs[i] = uuid.New()
		challengeIDs[i] = uuid.New()
		sessionIDs[i] = uuid.New()
		names[i] = fmt.Sprintf("fleetsim policy endpoint %04d", i)
		publicKeys[i] = []byte("fleetsim-policy-key-" + keyIDs[i].String())
		challengeDigests[i] = digestBytes("fleetsim-policy-challenge-" + sessionIDs[i].String())
		bodyDigests[i] = digestBytes("fleetsim-policy-body-" + sessionIDs[i].String())
		token := digestBytes("fleetsim-policy-session-" + sessionIDs[i].String())
		tokenDigests[i] = token
		tokens[i] = endpoint.SessionTokenDigest(token)
	}
	if err := pgx.BeginFunc(ctx, harness.ApplicationPool(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
			SELECT d.id,d.name,'test','active',$3::uuid,clock_timestamp(),'macos','/opt/homebrew'
			FROM unnest($1::uuid[],$2::text[]) AS d(id,name)`, deviceIDs, names, ownerID); err != nil {
			return fmt.Errorf("seed managed_endpoints: %w", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at)
			SELECT k.id,k.device_id,1,k.public_key,'active',clock_timestamp()
			FROM unnest($1::uuid[],$2::uuid[],$3::bytea[]) AS k(id,device_id,public_key)`, keyIDs, deviceIDs, publicKeys); err != nil {
			return fmt.Errorf("seed device_keys: %w", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at)
			SELECT c.id,c.device_id,c.key_id,c.challenge_digest,c.body_digest,'device-session','consumed',clock_timestamp(),clock_timestamp()+interval '1 hour'
			FROM unnest($1::uuid[],$2::uuid[],$3::uuid[],$4::bytea[],$5::bytea[]) AS c(id,device_id,key_id,challenge_digest,body_digest)`,
			challengeIDs, deviceIDs, keyIDs, challengeDigests, bodyDigests); err != nil {
			return fmt.Errorf("seed device_authentication_challenges: %w", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
			SELECT s.id,s.device_id,s.key_id,s.challenge_id,s.token_digest,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour'
			FROM unnest($1::uuid[],$2::uuid[],$3::uuid[],$4::uuid[],$5::bytea[]) AS s(id,device_id,key_id,challenge_id,token_digest)`,
			sessionIDs, deviceIDs, keyIDs, challengeIDs, tokenDigests); err != nil {
			return fmt.Errorf("seed device_sessions: %w", err)
		}
		return nil
	}); err != nil {
		t.Fatalf("seed policy fetch fleet: %v", err)
	}

	material := sha256.Sum256([]byte("fleetsim-policy-fetch-wrapping-key"))
	keys, err := policy.NewStaticWrappingKeyProvider(1, material[:])
	if err != nil {
		t.Fatal(err)
	}
	input, err := policy.NewAuthoringInput(
		protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Allowlist, Allowed: []string{"homebrew/core/sl"}},
		protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open},
	)
	if err != nil {
		t.Fatal(err)
	}
	activation, err := policy.NewActivationRequest(ownerID, ownerSessionID, 0,
		endpoint.IdempotencyDigest(digestBytes("fleetsim-fetch-at-once-idempotency")),
		endpoint.RequestFingerprint(digestBytes("fleetsim-fetch-at-once-request")),
		input)
	if err != nil {
		t.Fatal(err)
	}
	if receipt, err := policy.NewService(harness.ApplicationPool(), keys, audit.NewPostgresAppender()).Activate(ctx, activation); err != nil || receipt.Revision != 1 {
		t.Fatalf("Activate() = %+v, err=%v", receipt, err)
	}

	tracker := &policyLockOverlapTracker{}
	config := harness.ApplicationPool().Config().Copy()
	config.ConnConfig.Tracer = tracker
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	counted := policy.NewService(pool, keys, audit.NewPostgresAppender())

	fetchOne := func(index int) ([]byte, error) {
		transport, err := counted.Effective(ctx, tokens[index])
		if err != nil {
			return nil, err
		}
		decoded, err := protocol.DecodeEffectivePolicyTransportV2(transport)
		if err != nil {
			return nil, fmt.Errorf("decode bundle: %w", err)
		}
		if decoded.DeviceID != deviceIDs[index].String() || decoded.BaselineRevision != 1 {
			return nil, fmt.Errorf("decoded bundle device=%q revision=%d, want %q rev 1", decoded.DeviceID, decoded.BaselineRevision, deviceIDs[index])
		}
		return transport, nil
	}
	fetchMeasured := func(index int) int64 {
		t.Helper()
		before := tracker.count.Load()
		if _, err := fetchOne(index); err != nil {
			t.Fatalf("policy fetch of device %d: %v", index, err)
		}
		return tracker.count.Load() - before
	}

	alone := fetchMeasured(0)
	tracker.peak.Store(0)
	errs := make([]error, devices)
	start := time.Now()
	var group sync.WaitGroup
	for i := 1; i < devices-1; i++ {
		group.Add(1)
		go func(index int) {
			defer group.Done()
			_, errs[index] = fetchOne(index)
		}(i)
	}
	group.Wait()
	peak := tracker.peak.Load()
	t.Logf("%d policy fetches at once: %s (peak overlapping policy_state holders: %d)", devices-2, time.Since(start), peak)

	failed := 0
	var firstErr error
	for i := 1; i < devices-1; i++ {
		if errs[i] != nil {
			failed++
			if firstErr == nil {
				firstErr = fmt.Errorf("device %d: %w", i, errs[i])
			}
		}
	}
	if failed != 0 {
		t.Fatalf("%d of %d devices that fetched policy at once failed, the first with: %v", failed, devices-2, firstErr)
	}
	if peak < 2 {
		t.Fatalf("peak overlapping policy_state lock holders during %d concurrent policy fetches = %d, want >= 2", devices-2, peak)
	}
	if last := fetchMeasured(devices - 1); last != alone {
		t.Errorf("a policy fetch took %d statements with %d devices delivered, %d with none", last, devices-1, alone)
	}
	t.Logf("one policy fetch: %d statements", alone)

	var delivered int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(DISTINCT endpoint_id) FROM policy_delivery_records WHERE baseline_revision=1`).Scan(&delivered); err != nil {
		t.Fatal(err)
	}
	if delivered != devices {
		t.Fatalf("delivered policy records = %d, want %d", delivered, devices)
	}
}
