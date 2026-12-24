package softwareupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// A re-resolution under an Idempotency-Key is stored and replayed: a repeat of
// the same request returns the first response unchanged, without resolving
// again, and the key can be used for nothing else.
var replayMacRoles = [...]string{"laptop", "server"}

func TestLatestResolveReplaysByIdempotencyKey(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 240*time.Second)
	defer cancel()
	h := updateHarness(ctx, t)
	owner, other := latestOwnerSession(t, h, "owner"), latestOwnerSession(t, h, "owner")
	devices := &fakeLatestDevices{complete: true, devices: map[string][]LatestDevice{
		"laptop": {{ID: "44444444-4444-4444-8444-444444444444", Hardware: "J700AP", OSVersion: "27.0"}},
		"server": {{ID: "55555555-5555-4555-8555-555555555555", Hardware: "J700AP", OSVersion: "27.0"}},
	}}
	service, err := NewLatestOwner(h.ApplicationPool(), devices)
	if err != nil {
		t.Fatal(err)
	}
	seedLatestCatalogue(t, h, true)
	intent := LatestIntent{DelayDays: 1, DeadlineTime: "17:00:00", MajorUpgrades: MajorUpgradesInclude}
	for _, role := range replayMacRoles {
		if _, err := service.Set(ctx, owner, LatestSetRequest{Role: role, Intent: intent}); err != nil {
			t.Fatal(err)
		}
	}
	encode := func(result LatestResolveResult) string {
		t.Helper()
		raw, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	const key = "synthetic-resolve-key-0001"
	first, err := service.Resolve(ctx, owner, LatestResolveRequest{Key: key})
	if err != nil || len(first.Roles) != len(replayMacRoles) || first.Roles[0].Outcome != LatestOutcomeCommitted || first.Roles[0].Resolution.State != LatestResolved {
		t.Fatalf("first call = %+v (%v)", first, err)
	}
	var receipts int
	if err := h.AdminPool().QueryRow(ctx, `SELECT count(*) FROM mdm_update_latest_resolve_receipts`).Scan(&receipts); err != nil || receipts != 1 {
		t.Fatalf("receipts after the first call = %d (%v)", receipts, err)
	}
	revisions := func() (total int) {
		t.Helper()
		if err := h.AdminPool().QueryRow(ctx, `SELECT sum(resolution_revision) FROM mdm_update_latest_intents`).Scan(&total); err != nil {
			t.Fatal(err)
		}
		return total
	}
	stored, calls, audits := revisions(), devices.calls, len(latestAuditRows(t, h))

	// The world moves: a new call would now be refused for a stale catalogue.
	// The replay returns the first response regardless, and does nothing.
	seedLatestCatalogue(t, h, false)
	replay, err := service.Resolve(ctx, owner, LatestResolveRequest{Key: key})
	if err != nil || encode(replay) != encode(first) {
		t.Fatalf("replay differs from the original:\n%s\n%s\n(%v)", encode(replay), encode(first), err)
	}
	if revisions() != stored || devices.calls != calls || len(latestAuditRows(t, h)) != audits {
		t.Fatal("a replay resolved again")
	}
	if err := h.AdminPool().QueryRow(ctx, `SELECT count(*) FROM mdm_update_latest_resolve_receipts`).Scan(&receipts); err != nil || receipts != 1 {
		t.Fatalf("a replay stored another receipt: %d (%v)", receipts, err)
	}

	// The same key with another request is the repo's conflict, never a replay,
	// and nothing is resolved for it.
	ack := LatestAcknowledgement{LatestHold: LatestHold{Version: "27.0.1", BeforeDeadline: "2099-01-01T17:00:00", AfterDeadline: "2099-01-02T17:00:00"}, Reason: "approved"}
	if _, err := service.Resolve(ctx, owner, LatestResolveRequest{Key: key, Acknowledgements: map[string]LatestAcknowledgement{"laptop": ack}}); !errors.Is(err, ErrLatestConflict) || !strings.Contains(err.Error(), "different request") {
		t.Fatalf("key reused for a different request = %v", err)
	}
	if revisions() != stored || devices.calls != calls {
		t.Fatal("a refused key reuse resolved")
	}

	// A different key, or a different user, is not a replay: both see the stale catalogue.
	if _, err := service.Resolve(ctx, owner, LatestResolveRequest{Key: "synthetic-resolve-key-0002"}); !errors.Is(err, ErrLatestConflict) {
		t.Fatalf("a new key was answered from another key's receipt: %v", err)
	}
	if _, err := service.Resolve(ctx, other, LatestResolveRequest{Key: key}); !errors.Is(err, ErrLatestConflict) {
		t.Fatalf("another user replayed this user's receipt: %v", err)
	}
	// Refusals are not stored: nothing was returned to replay.
	if err := h.AdminPool().QueryRow(ctx, `SELECT count(*) FROM mdm_update_latest_resolve_receipts`).Scan(&receipts); err != nil || receipts != 1 {
		t.Fatalf("a refused call stored a receipt: %d (%v)", receipts, err)
	}

	// A replay is not a way round authority: a revoked session gets nothing, and a
	// key outside the Idempotency-Key bounds is refused before anything is read.
	revoked := latestOwnerSession(t, h, "owner")
	if _, err := h.AdminPool().Exec(ctx, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, revoked.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Resolve(ctx, revoked, LatestResolveRequest{Key: key}); !errors.Is(err, ErrLatestForbidden) {
		t.Fatalf("revoked session replay = %v", err)
	}
	for _, bad := range []string{"short-key-15chr", strings.Repeat("k", 129)} {
		if _, err := service.Resolve(ctx, owner, LatestResolveRequest{Key: bad}); !errors.Is(err, ErrLatestRequestInvalid) {
			t.Fatalf("key %q = %v", bad, err)
		}
	}

	// Receipts are immutable to the application role.
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_update_latest_resolve_receipts SET created_at=clock_timestamp()`); err == nil {
		t.Fatal("the application role changed a receipt")
	}
	if _, err := h.ApplicationPool().Exec(ctx, `DELETE FROM mdm_update_latest_resolve_receipts`); err == nil {
		t.Fatal("the application role deleted a receipt")
	}

	// Two calls racing under one new key run once and return one body: the second
	// waits for the first, then replays it (a precheck and one read per cohort).
	seedLatestCatalogue(t, h, true)
	callsBefore := devices.calls
	const raceKey = "synthetic-resolve-key-race"
	var wait sync.WaitGroup
	bodies := make([]string, 2)
	errs := make([]error, 2)
	for i := range bodies {
		wait.Add(1)
		go func() {
			defer wait.Done()
			result, err := service.Resolve(ctx, owner, LatestResolveRequest{Key: raceKey})
			bodies[i], errs[i] = encode(result), err
		}()
	}
	wait.Wait()
	if errs[0] != nil || errs[1] != nil || bodies[0] != bodies[1] {
		t.Fatalf("racing calls under one key disagree:\n%s\n%s\n%v %v", bodies[0], bodies[1], errs[0], errs[1])
	}
	if got := devices.calls - callsBefore; got != 1+len(replayMacRoles) {
		t.Fatalf("racing calls under one key resolved %d times over (device reads %d)", got/(1+len(replayMacRoles)), got)
	}
}

// The receipt body bound in the schema is the response bound of the cohort
// limits file.
func TestResolveReceiptBodyBoundIsTheCohortResponseBound(t *testing.T) {
	limits, err := adminapi.CohortLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if latestReceiptBodyBytes != limits.ResponseBytes {
		t.Fatalf("receipt bound %d, cohort responseBytes %d", latestReceiptBodyBytes, limits.ResponseBytes)
	}
	fragment, err := os.ReadFile("../../../db/schema/000000001075_mdm_update_latest_resolve_receipts.sql")
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("BETWEEN 1 AND %d)", limits.ResponseBytes); !strings.Contains(string(fragment), want) {
		t.Fatalf("the receipt table does not bound response_json by %q", want)
	}
}

func replayFixture(ctx context.Context, t *testing.T) (*testdb.Harness, *fakeLatestDevices, auth.Session) {
	t.Helper()
	h := updateHarness(ctx, t)
	owner := latestOwnerSession(t, h, "owner")
	devices := &fakeLatestDevices{complete: true, devices: map[string][]LatestDevice{
		"laptop": {{ID: "44444444-4444-4444-8444-444444444444", Hardware: "J700AP", OSVersion: "27.0"}},
		"server": {{ID: "55555555-5555-4555-8555-555555555555", Hardware: "J700AP", OSVersion: "27.0"}},
	}}
	setup, err := NewLatestOwner(h.ApplicationPool(), devices)
	if err != nil {
		t.Fatal(err)
	}
	seedLatestCatalogue(t, h, true)
	intent := LatestIntent{DelayDays: 1, DeadlineTime: "17:00:00", MajorUpgrades: MajorUpgradesInclude}
	for _, role := range replayMacRoles {
		if _, err := setup.Set(ctx, owner, LatestSetRequest{Role: role, Intent: intent}); err != nil {
			t.Fatal(err)
		}
	}
	return h, devices, owner
}

// A client that disconnects while a keyed call is running must not stop it. The
// request context is cancelled while the second cohort is being resolved, after
// the first has committed: the call still finishes, still stores its receipt,
// and a retry under the same key replays the original response instead of
// resolving again.
func TestLatestResolveKeyedCallSurvivesADisconnectAfterTheFirstCohort(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 240*time.Second)
	defer cancel()
	h, devices, owner := replayFixture(ctx, t)
	service, err := NewLatestOwner(h.ApplicationPool(), devices)
	if err != nil {
		t.Fatal(err)
	}
	request, disconnect := context.WithCancel(ctx)
	defer disconnect()
	// Reads: the check, then one per cohort. The disconnect lands in the second cohort's.
	secondCohort := devices.calls + 1 + 2
	devices.onCall = func(call int) {
		if call == secondCohort {
			disconnect()
		}
	}
	const key = "synthetic-resolve-key-disconnect"
	first, err := service.Resolve(request, owner, LatestResolveRequest{Key: key})
	devices.onCall = nil
	if err != nil || len(first.Roles) != len(replayMacRoles) || first.Roles[0].Outcome != LatestOutcomeCommitted || first.Roles[1].Outcome != LatestOutcomeCommitted || first.Roles[1].Error != "" {
		t.Fatalf("a disconnect stopped the call: %+v (%v)", first, err)
	}
	var receipts int
	if err := h.AdminPool().QueryRow(ctx, `SELECT count(*) FROM mdm_update_latest_resolve_receipts`).Scan(&receipts); err != nil || receipts != 1 {
		t.Fatalf("receipts after a disconnect = %d (%v)", receipts, err)
	}
	reads := devices.calls
	retry, err := service.Resolve(ctx, owner, LatestResolveRequest{Key: key})
	if err != nil || devices.calls != reads {
		t.Fatalf("the retry resolved again: reads %d -> %d (%v)", reads, devices.calls, err)
	}
	a, _ := json.Marshal(first)
	b, _ := json.Marshal(retry)
	if string(a) != string(b) {
		t.Fatalf("the retry is not the original response:\n%s\n%s", a, b)
	}
	// A client already gone before the call starts costs nothing.
	gone, goneCancel := context.WithCancel(ctx)
	goneCancel()
	if _, err := service.Resolve(gone, owner, LatestResolveRequest{Key: "synthetic-resolve-key-gone-0"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("a call that was already cancelled = %v", err)
	}
}

// The advisory lock alone serialises repeats of one key. Two services have two
// in-process gates, so the gate cannot be what makes the second wait: the first
// call is held inside its first cohort until the second is seen waiting on the
// lock, and the second must then replay the first's response without resolving.
func TestLatestResolveAdvisoryLockAloneSerialisesRepeatsOfAKey(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 240*time.Second)
	defer cancel()
	h, devices, owner := replayFixture(ctx, t)
	first, err := NewLatestOwner(h.ApplicationPool(), devices)
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewLatestOwner(h.ApplicationPool(), devices)
	if err != nil {
		t.Fatal(err)
	}
	if first.keyed == second.keyed {
		t.Fatal("the two services share a gate")
	}
	const key = "synthetic-resolve-key-lock-only"
	reads := devices.calls
	holding := reads + 2
	inFirstCohort := make(chan struct{})
	var once sync.Once
	var sawWaiter bool
	devices.onCall = func(call int) {
		if call != holding {
			return
		}
		once.Do(func() { close(inFirstCohort) })
		// Hold the first call here until a backend is waiting on the advisory lock,
		// or give up after a while (the lock is missing: both would run).
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			var waiting int
			if err := h.AdminPool().QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND wait_event_type='Lock' AND wait_event='advisory'`).Scan(&waiting); err != nil {
				t.Error(err)
				return
			}
			if waiting > 0 {
				sawWaiter = true
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	var wait sync.WaitGroup
	bodies := make([]string, 2)
	errs := make([]error, 2)
	run := func(i int, service *LatestOwner) {
		defer wait.Done()
		result, err := service.Resolve(ctx, owner, LatestResolveRequest{Key: key})
		raw, _ := json.Marshal(result)
		bodies[i], errs[i] = string(raw), err
	}
	wait.Add(1)
	go run(0, first)
	<-inFirstCohort
	wait.Add(1)
	go run(1, second)
	wait.Wait()
	devices.onCall = nil
	if errs[0] != nil || errs[1] != nil || bodies[0] != bodies[1] {
		t.Fatalf("the two calls disagree:\n%s\n%s\n%v %v", bodies[0], bodies[1], errs[0], errs[1])
	}
	if !sawWaiter {
		t.Fatal("the second call never waited on the advisory lock")
	}
	if got := devices.calls - reads; got != 1+len(replayMacRoles) {
		t.Fatalf("the key resolved more than once: %d device reads", got)
	}
}

// A call in which no cohort committed (here the device list moved under both)
// stores no receipt: its key can be retried once the cause has passed, and the
// retry resolves instead of replaying refusals.
func TestLatestResolveStoresNoReceiptWhenNoCohortCommitted(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 240*time.Second)
	defer cancel()
	h, devices, owner := replayFixture(ctx, t)
	service, err := NewLatestOwner(h.ApplicationPool(), devices)
	if err != nil {
		t.Fatal(err)
	}
	const key = "synthetic-resolve-key-no-commit"
	// The first read (the check) is complete; every cohort read after it is not.
	devices.partialAfter = devices.calls + 2
	refused, err := service.Resolve(ctx, owner, LatestResolveRequest{Key: key})
	if err != nil || len(refused.Roles) != len(replayMacRoles) || refused.Roles[0].Outcome != LatestOutcomeRefused || refused.Roles[1].Outcome != LatestOutcomeRefused {
		t.Fatalf("no cohort should have committed: %+v (%v)", refused, err)
	}
	var receipts int
	if err := h.AdminPool().QueryRow(ctx, `SELECT count(*) FROM mdm_update_latest_resolve_receipts`).Scan(&receipts); err != nil || receipts != 0 {
		t.Fatalf("a call that committed nothing stored a receipt: %d (%v)", receipts, err)
	}
	devices.partialAfter = 0
	retry, err := service.Resolve(ctx, owner, LatestResolveRequest{Key: key})
	if err != nil || len(retry.Roles) != len(replayMacRoles) || retry.Roles[0].Outcome != LatestOutcomeCommitted || retry.Roles[1].Outcome != LatestOutcomeCommitted {
		t.Fatalf("the retry did not resolve: %+v (%v)", retry, err)
	}
	if err := h.AdminPool().QueryRow(ctx, `SELECT count(*) FROM mdm_update_latest_resolve_receipts`).Scan(&receipts); err != nil || receipts != 1 {
		t.Fatalf("the committed retry stored %d receipts (%v)", receipts, err)
	}
}
