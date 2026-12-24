package endpoint_test

import (
	"bytes"
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
)

// Both completions are in flight before either can change the group. Each
// receipt must point at the revision that first contained that Mac.
func TestConcurrentEnrolmentsKeepBothGroupMemberships(t *testing.T) {
	t.Parallel()
	fixture, _, prepare, tokens := newPreparedLifecycleEnvironment(t, 2)
	pool := fixture.harness.ApplicationPool()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	policy := testEnrollmentPolicyRecorder()
	challenges := endpoint.NewClaimConsumptionChallengeService(pool, policy, nil)
	service := endpoint.NewClaimCompletionService(pool, audit.NewPostgresAppender(), policy)
	type completion struct {
		request  endpoint.ClaimCompletionRequest
		verifier floorBoundEnrollmentCommitmentVerifier
		result   endpoint.ClaimCompletionResult
		err      error
	}
	var claims [2]completion
	for i, name := range []string{"first-mac", "second-mac"} {
		mac := newReusableDevice(t, name, tokens[i].Capability)
		var err error
		mac.created, err = prepare.InitiatePreauthorized(ctx, mac.input)
		if err != nil || !mac.created.Created || mac.prove(ctx, t, fixture) {
			t.Fatalf("could not prepare %s: %v", name, err)
		}
		digest := mac.secretDigest(t)
		challenge, err := challenges.Issue(ctx, endpoint.ClaimConsumptionChallengeRequest{
			ClaimID: mac.claimID(), SecretDigest: digest, UnsignedBody: platformPrefixProposalBody(),
		})
		if err != nil {
			t.Fatal(err)
		}
		claims[i].request = completionRequest(mac.claimID(), digest, fixedDigest(byte(i+1)))
		claims[i].verifier = floorBoundEnrollmentCommitmentVerifier{authorityVersion: challenge.DeviceAuthorityVersion, policyEpoch: challenge.ExpectedPolicyKeyEpoch}
	}

	blocker, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(t.Context()) }()
	var holder int32
	if err := blocker.QueryRow(ctx, `SELECT pg_backend_pid() FROM device_groups WHERE id=$1 FOR UPDATE`, fixture.groupID).Scan(&holder); err != nil {
		t.Fatal(err)
	}
	var pending sync.WaitGroup
	defer func() { cancel(); pending.Wait() }()
	for i := range claims {
		pending.Go(func() {
			c := &claims[i]
			c.result, c.err = service.Complete(ctx, c.request, c.verifier)
		})
	}
	// One transaction can wait behind the other on the group writer lease.
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting int
		if err := fixture.harness.AdminPool().QueryRow(ctx, `WITH RECURSIVE blocked(pid) AS (
			SELECT pid FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid))
			UNION
			SELECT a.pid FROM pg_stat_activity a JOIN blocked b ON b.pid=ANY(pg_blocking_pids(a.pid))
		) SELECT count(*) FROM blocked`, holder).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting == len(claims) {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("both completions did not reach the group lock")
		case <-ticker.C:
		}
	}
	if err := blocker.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	pending.Wait()
	var joined [2]uuid.UUID
	for _, c := range claims {
		if c.err != nil || c.result.CredentialState != endpoint.CredentialIssued {
			t.Fatalf("completion state=%s: %v", c.result.CredentialState, c.err)
		}
		var revision int
		if err := pool.QueryRow(ctx, `SELECT target_group_revision FROM preauthorized_enrollment_authorization_uses WHERE claim_id=$1 AND endpoint_id=$2 AND target_group_id=$3`, c.request.ClaimID, c.result.Receipt.DeviceID, fixture.groupID).Scan(&revision); err != nil {
			t.Fatal(err)
		}
		if revision < 2 || revision > 3 || joined[revision-2] != uuid.Nil {
			t.Fatalf("unexpected or repeated revision %d", revision)
		}
		joined[revision-2] = uuid.MustParse(c.result.Receipt.DeviceID)
	}
	for i := range joined {
		var got []uuid.UUID
		var digest []byte
		if err := pool.QueryRow(ctx, `SELECT r.membership_digest, ARRAY(SELECT endpoint_id FROM device_group_memberships WHERE group_id=r.group_id AND revision=r.revision ORDER BY endpoint_id)
			FROM device_group_revisions r JOIN device_groups g ON g.id=r.group_id
			WHERE r.group_id=$1 AND r.revision=$2 AND g.current_revision=3`, fixture.groupID, i+2).Scan(&digest, &got); err != nil {
			t.Fatal(err)
		}
		want := sortedUUIDs(joined[:i+1])
		if !slices.Equal(got, want) || !bytes.Equal(digest, independentMembershipDigest(want, nil)) {
			t.Fatalf("revision %d has wrong members or digest: got %v, want %v", i+2, got, want)
		}
	}
}
