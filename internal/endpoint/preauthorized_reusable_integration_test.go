package endpoint_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// reusableDevice is one device redeeming a reusable enrolment token with its
// own key, as an agent given the token in a managed profile does.
type reusableDevice struct {
	input   endpoint.PreauthorizedClaimInitiationInput
	created endpoint.PreauthorizedClaimInitiationResult
}

func newReusableDevice(t *testing.T, name, capability string) reusableDevice {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return reusableDevice{input: endpoint.PreauthorizedClaimInitiationInput{
		EndpointUpdateVariant: "test", ProposedName: name,
		PublicKey: base64.RawURLEncoding.EncodeToString(publicKey), PreAuthorization: capability,
	}}
}

func (device *reusableDevice) secretDigest(t *testing.T) []byte {
	t.Helper()
	secret, err := base64.RawURLEncoding.DecodeString(device.created.Message["claimSecret"].(string))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(secret)
	return digest[:]
}

func (device *reusableDevice) claimID() string {
	return device.created.Message["claimId"].(string)
}

// prove submits the preapproval proof and reports whether the server
// recorded a terminal refusal instead of approving the claim.
func (device *reusableDevice) prove(ctx context.Context, t *testing.T, fixture *preauthorizedEnrollmentFixture) bool {
	t.Helper()
	refused, err := device.tryProve(ctx, fixture, device.secretDigest(t))
	if err != nil {
		t.Fatalf("proof for %s: %v", device.input.ProposedName, err)
	}
	return refused
}

// tryProve is prove for a goroutine, which may not fail the test itself.
func (device *reusableDevice) tryProve(ctx context.Context, fixture *preauthorizedEnrollmentFixture, secretDigest []byte) (refused bool, err error) {
	err = store.WithTx(ctx, fixture.harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		var verifyErr error
		refused, verifyErr = endpoint.VerifyPendingClaimProofTransition(ctx, tx, endpoint.ClaimProofRequest{
			ClaimID: device.claimID(), SecretDigest: secretDigest, UnsignedBody: []byte(`{"proof":"` + device.input.ProposedName + `"}`),
		}, acceptingVerifier{got: make(chan endpoint.ProofExpectation, 1)})
		return verifyErr
	})
	return refused, err
}

func newReusablePrepareService(t *testing.T, fixture *preauthorizedEnrollmentFixture) *endpoint.PreauthorizedEnrollmentPrepareService {
	t.Helper()
	service, err := endpoint.NewPreauthorizedEnrollmentPrepareService(fixture.harness.ApplicationPool(), 7, fixture.lookupKey)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func mintReusable(ctx context.Context, t *testing.T, fixture *preauthorizedEnrollmentFixture, count, uses int, lifetime time.Duration) []endpoint.PreauthorizedEnrollmentAuthorization {
	t.Helper()
	owner, err := endpoint.NewPreauthorizedEnrollmentService(fixture.harness.ApplicationPool(), audit.NewPostgresAppender(), 7, fixture.lookupKey)
	if err != nil {
		t.Fatal(err)
	}
	request := preauthorizedMintRequest(fixture.groupID, count)
	request.MaximumUses = uses
	request.ExpiresAt = time.Now().UTC().Add(lifetime)
	minted, err := owner.Mint(ctx, fixture.session, request)
	if err != nil || len(minted.Authorizations) != count {
		t.Fatalf("mint reusable = %#v, %v", minted, err)
	}
	for _, authorization := range minted.Authorizations {
		if int(authorization.MaximumUses) != uses || authorization.UseCount != 0 || authorization.State != "active" {
			t.Fatalf("minted reusable token = %#v", authorization)
		}
	}
	return minted.Authorizations
}

func reusableRefusalAudits(ctx context.Context, t *testing.T, fixture *preauthorizedEnrollmentFixture, authorizationID string) map[string]int {
	t.Helper()
	rows, err := fixture.harness.ApplicationPool().Query(ctx, `SELECT event_type,count(*) FROM preauthorized_enrollment_prepare_audit_events
		WHERE authorization_id=$1 AND authorization_use_id IS NULL GROUP BY event_type`, authorizationID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	counts := map[string]int{}
	for rows.Next() {
		var eventType string
		var count int
		if err := rows.Scan(&eventType, &count); err != nil {
			t.Fatal(err)
		}
		counts[eventType] = count
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return counts
}

func TestReusableEnrollmentTokenEnrolsEachKeyOnceUpToItsUses(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	ctx := context.Background()
	// Longer than a one-use authorisation may live: the reusable limit applies.
	token := mintReusable(ctx, t, fixture, 1, 2, 48*time.Hour)[0]
	service := newReusablePrepareService(t, fixture)
	policyRecorder := testEnrollmentPolicyRecorder()
	challengeService := endpoint.NewClaimConsumptionChallengeService(fixture.harness.ApplicationPool(), policyRecorder, nil)
	completionService := endpoint.NewClaimCompletionService(fixture.harness.ApplicationPool(), audit.NewPostgresAppender(), policyRecorder)

	devices := []reusableDevice{newReusableDevice(t, "reusable-mac-1", token.Capability), newReusableDevice(t, "reusable-mac-2", token.Capability)}
	enrolled := make([]string, 0, len(devices))
	for index := range devices {
		candidate := &devices[index]
		created, err := service.InitiatePreauthorized(ctx, candidate.input)
		if err != nil || !created.Created {
			t.Fatalf("initiate %s = %#v, %v", candidate.input.ProposedName, created, err)
		}
		candidate.created = created
		// The same key replays its reservation rather than taking another.
		replay, err := service.InitiatePreauthorized(ctx, candidate.input)
		if err != nil || replay.Created {
			t.Fatalf("replay %s = %#v, %v", candidate.input.ProposedName, replay, err)
		}
		first, _ := json.Marshal(created.Message)
		again, _ := json.Marshal(replay.Message)
		if string(first) != string(again) {
			t.Fatalf("replay for %s differs\nfirst=%s\nreplay=%s", candidate.input.ProposedName, first, again)
		}
		if candidate.prove(ctx, t, fixture) {
			t.Fatalf("valid proof for %s was refused", candidate.input.ProposedName)
		}
		challenge, err := challengeService.Issue(ctx, endpoint.ClaimConsumptionChallengeRequest{ClaimID: candidate.claimID(), SecretDigest: candidate.secretDigest(t), UnsignedBody: platformPrefixProposalBody()})
		if err != nil {
			t.Fatalf("completion challenge for %s: %v", candidate.input.ProposedName, err)
		}
		input := completionRequest(candidate.claimID(), candidate.secretDigest(t), fixedDigest(byte(60+index)))
		completed, err := completionService.Complete(ctx, input, floorBoundEnrollmentCommitmentVerifier{authorityVersion: challenge.DeviceAuthorityVersion, policyEpoch: challenge.ExpectedPolicyKeyEpoch})
		if err != nil || completed.CredentialState != endpoint.CredentialIssued {
			t.Fatalf("complete %s: state=%s, err=%v", candidate.input.ProposedName, completed.CredentialState, err)
		}
		enrolled = append(enrolled, completed.Receipt.DeviceID)
		assertReceipt := func() {
			t.Helper()
			replayed, err := completionService.Complete(ctx, input, unexpectedVerifier{t: t})
			if err != nil || replayed.CredentialState != endpoint.CredentialNotReissued || replayed.SessionToken != "" || !reflect.DeepEqual(replayed.Receipt, completed.Receipt) {
				t.Fatalf("exact reusable completion replay %d: matching receipt=%t, state=%s, err=%v", index+1, reflect.DeepEqual(replayed.Receipt, completed.Receipt), replayed.CredentialState, err)
			}
		}
		// A lost response has the same recovery path whether the token still
		// has spare uses or this completion spent its last use.
		assertReceipt()
		if index == 0 {
			revoker := device.NewOwnerRevocationService(fixture.harness.ApplicationPool(), audit.NewPostgresAppender(), command.NewStore(fixture.harness.ApplicationPool()))
			if _, err := revoker.Revoke(ctx, device.OwnerRevocationRequest{
				OwnerUserID: fixture.session.UserID, SessionID: fixture.session.ID, DeviceID: completed.Receipt.DeviceID,
				IdempotencyDigest: fixedDigest(0x70), RequestFingerprint: fixedDigest(0x71),
			}); err != nil {
				t.Fatalf("revoke completed endpoint: %v", err)
			}
			before := preauthorizedBoundaryVersions(t, fixture)
			assertReceipt()
			if after := preauthorizedBoundaryVersions(t, fixture); !reflect.DeepEqual(before, after) {
				t.Fatal("replaying a revoked endpoint's receipt changed persisted state")
			}
		}
		for _, attempt := range []struct {
			name string
			edit func(*endpoint.ClaimCompletionRequest)
			want error
		}{
			{"different body", func(r *endpoint.ClaimCompletionRequest) { r.UnsignedBody = []byte(`{"operation":"changed"}`) }, endpoint.ErrClaimCompletionConflict},
			{"different claim secret", func(r *endpoint.ClaimCompletionRequest) { r.SecretDigest = fixedDigest(0x72) }, endpoint.ErrClaimUnavailable},
			{"different idempotency digest", func(r *endpoint.ClaimCompletionRequest) { r.IdempotencyDigest = fixedDigest(0x73) }, endpoint.ErrClaimUnavailable},
		} {
			changed := input
			attempt.edit(&changed)
			result, err := completionService.Complete(ctx, changed, unexpectedVerifier{t: t})
			if !errors.Is(err, attempt.want) || !reflect.DeepEqual(result, endpoint.ClaimCompletionResult{}) {
				t.Errorf("reusable completion with %s: err=%v, want %v and no result", attempt.name, err, attempt.want)
			}
		}
		// An enrolled key cannot spend the token again.
		if _, err := service.InitiatePreauthorized(ctx, candidate.input); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
			t.Fatalf("enrolled key %s re-initiated: %v", candidate.input.ProposedName, err)
		}
	}

	var state string
	var useCount, consumedUses, members int
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT authorization_record.state,authorization_record.use_count,
		(SELECT count(*) FROM preauthorized_enrollment_authorization_uses WHERE authorization_id=authorization_record.id AND state='consumed' AND endpoint_id IS NOT NULL),
		(SELECT count(*) FROM device_group_memberships AS membership JOIN device_groups AS device_group ON device_group.id=membership.group_id AND membership.revision=device_group.current_revision
		  WHERE device_group.id=authorization_record.target_group_id AND membership.endpoint_id::text = ANY($2))
		FROM preauthorized_enrollment_authorizations AS authorization_record WHERE authorization_record.id=$1`, token.ID, enrolled).Scan(&state, &useCount, &consumedUses, &members); err != nil {
		t.Fatal(err)
	}
	// Both devices land in the token's group, the second without displacing
	// the first, and the token is spent.
	if state != "consumed" || useCount != 2 || consumedUses != 2 || members != 2 {
		t.Fatalf("after two enrolments state=%s uses=%d consumed=%d members=%d", state, useCount, consumedUses, members)
	}

	third := newReusableDevice(t, "reusable-mac-3", token.Capability)
	if _, err := service.InitiatePreauthorized(ctx, third.input); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
		t.Fatalf("third device on a spent token: %v", err)
	}
	// The second device's own retry and the third device both met a spent
	// token; the first device's retry met only its own spent use.
	if audits := reusableRefusalAudits(ctx, t, fixture, token.ID); audits["exhausted"] != 2 || len(audits) != 1 {
		t.Fatalf("spent token refusal audits = %v", audits)
	}
}

// A device whose proof response was lost sends the same bytes again. The server
// accepts them without checking or spending anything a second time, both while
// the token has uses left and once this proof spent the last one.
func TestPreauthorizedProofReplayAfterCommit(t *testing.T) {
	for name, uses := range map[string]int{"last use": 1, "uses left": 2} {
		t.Run(name, func(t *testing.T) {
			fixture := newPreauthorizedEnrollmentFixture(t)
			ctx := context.Background()
			token := mintReusable(ctx, t, fixture, 1, uses, time.Hour)[0]
			candidate := newReusableDevice(t, "proof-replay-mac", token.Capability)
			created, err := newReusablePrepareService(t, fixture).InitiatePreauthorized(ctx, candidate.input)
			if err != nil || !created.Created {
				t.Fatalf("initiate = %#v, %v", created, err)
			}
			candidate.created = created
			proof, secret := []byte(`{"proof":"first"}`), candidate.secretDigest(t)
			submit := func(body, secretDigest []byte, verifier endpoint.ProofVerifier) error {
				t.Helper()
				return store.WithTx(ctx, fixture.harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
					return endpoint.VerifyPendingClaimProof(ctx, tx, endpoint.ClaimProofRequest{
						ClaimID: candidate.claimID(), SecretDigest: secretDigest, UnsignedBody: body,
					}, verifier)
				})
			}
			if err := submit(proof, secret, acceptingVerifier{got: make(chan endpoint.ProofExpectation, 1)}); err != nil {
				t.Fatalf("first proof: %v", err)
			}
			var useCount int
			if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT use_count FROM preauthorized_enrollment_authorizations WHERE id=$1`, token.ID).Scan(&useCount); err != nil {
				t.Fatal(err)
			}
			if useCount != 1 {
				t.Fatalf("first proof spent %d uses, want 1", useCount)
			}

			committed := preauthorizedBoundaryVersions(t, fixture)
			for _, attempt := range []struct {
				name         string
				body, secret []byte
				want         error
			}{
				{"same proof", proof, secret, nil},
				{"different proof", []byte(`{"proof":"second"}`), secret, endpoint.ErrClaimUnavailable},
				{"different claim secret", proof, fixedDigest(0x74), endpoint.ErrClaimUnavailable},
				{"same proof after the refusals", proof, secret, nil},
			} {
				if err := submit(attempt.body, attempt.secret, unexpectedVerifier{t: t}); !errors.Is(err, attempt.want) {
					t.Errorf("%s: err=%v, want %v", attempt.name, err, attempt.want)
				}
				if after := preauthorizedBoundaryVersions(t, fixture); !reflect.DeepEqual(committed, after) {
					t.Fatalf("%s changed persisted state\nbefore=%#v\nafter=%#v", attempt.name, committed, after)
				}
			}
		})
	}
}

func TestReusableEnrollmentPlacementAndRevocationWithoutOneUseOutcomes(t *testing.T) {
	t.Parallel()
	fixture, owner, service, authorizations := newPreparedLifecycleEnvironment(t, 1)
	ctx := t.Context()
	pool := fixture.harness.ApplicationPool()
	coordinate := lifecycleCoordinate(t, authorizations[0])
	oneUse := initiateLifecycleClaim(t, service, coordinate)
	oneUseDigest := consumeLifecycleClaimProof(t, fixture, oneUse)
	// The retired signed recovery store is unavailable in this isolated
	// database. No enrolment token, one-use or reusable, needs it.
	if _, err := fixture.harness.MigrationPool().Exec(ctx, `ALTER TABLE IF EXISTS preauthorized_enrollment_prepare_outcomes RENAME TO synthetic_unavailable_outcomes;
		ALTER TABLE IF EXISTS preauthorized_enrollment_repair_links RENAME TO synthetic_unavailable_repairs;
		ALTER TABLE IF EXISTS preauthorized_enrollment_response_signing_keys RENAME TO synthetic_unavailable_signers`); err != nil {
		t.Fatal(err)
	}
	policy := testEnrollmentPolicyRecorder()
	challenges := endpoint.NewClaimConsumptionChallengeService(pool, policy, nil)
	if _, err := challenges.Issue(ctx, endpoint.ClaimConsumptionChallengeRequest{
		ClaimID: oneUse.Message["claimId"].(string), SecretDigest: oneUseDigest, UnsignedBody: platformPrefixProposalBody(),
	}); err != nil {
		t.Fatalf("one-use challenge without a signed outcome: %v", err)
	}
	placement := "North workshop"
	request := preauthorizedMintRequest(fixture.groupID, 1)
	request.MaximumUses = 2
	request.Placement = &placement
	minted, err := owner.Mint(ctx, fixture.session, request)
	if err != nil || len(minted.Authorizations) != 1 {
		t.Fatalf("mint reusable token: %v", err)
	}
	token := minted.Authorizations[0]
	candidate := newReusableDevice(t, "workshop-mac", token.Capability)
	candidate.created, err = service.InitiatePreauthorized(ctx, candidate.input)
	if err != nil || !candidate.created.Created {
		t.Fatalf("initiate reusable claim: %v", err)
	}
	if candidate.prove(ctx, t, fixture) {
		t.Fatal("reusable proof refused")
	}
	challenge, err := challenges.Issue(ctx, endpoint.ClaimConsumptionChallengeRequest{
		ClaimID: candidate.claimID(), SecretDigest: candidate.secretDigest(t), UnsignedBody: platformPrefixProposalBody(),
	})
	if err != nil {
		t.Fatalf("challenge without interactive approval: %v", err)
	}
	completed, err := endpoint.NewClaimCompletionService(pool, audit.NewPostgresAppender(), policy).Complete(ctx,
		completionRequest(candidate.claimID(), candidate.secretDigest(t), fixedDigest(0x61)),
		floorBoundEnrollmentCommitmentVerifier{authorityVersion: challenge.DeviceAuthorityVersion, policyEpoch: challenge.ExpectedPolicyKeyEpoch})
	if err != nil || completed.CredentialState != endpoint.CredentialIssued || completed.Receipt.Placement == nil || *completed.Receipt.Placement != placement {
		t.Fatalf("completion did not issue a credential with the configured placement: %v", err)
	}
	if _, err := owner.Revoke(ctx, fixture.session, token.ID); err != nil {
		t.Fatalf("revoke partially spent token: %v", err)
	}
	if _, err := service.InitiatePreauthorized(ctx, newReusableDevice(t, "second-workshop-mac", token.Capability).input); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
		t.Fatalf("initiation after revocation: %v", err)
	}
	if audits := reusableRefusalAudits(ctx, t, fixture, token.ID); audits["revoked"] != 1 || len(audits) != 1 {
		t.Fatalf("refusal audits: %v", audits)
	}
	var storedPlacement string
	if err := pool.QueryRow(ctx, `SELECT e.placement FROM managed_endpoints e
		JOIN device_group_memberships m ON m.endpoint_id=e.id
		JOIN device_groups g ON g.id=m.group_id AND g.current_revision=m.revision
		WHERE e.id=$1 AND g.id=$2`, completed.Receipt.DeviceID, fixture.groupID).Scan(&storedPlacement); err != nil || storedPlacement != placement {
		t.Fatalf("enrolled group member after token revocation: placement=%q, err=%v", storedPlacement, err)
	}
	var custody, custodyClass string
	if err := pool.QueryRow(ctx, `SELECT device_identity_custody,device_identity_custody_class FROM managed_endpoints WHERE id=$1`,
		completed.Receipt.DeviceID).Scan(&custody, &custodyClass); err != nil || custody != endpoint.PreauthorizedEnrollmentDeviceCustody || custodyClass != "software-unattested" {
		t.Fatalf("enrolled key custody=%q class=%q, err=%v", custody, custodyClass, err)
	}
}

// The claim an agent sends today names no platform and means macOS, so a token
// for Linux must not admit it. The same token as macOS admits the same claim.
func TestLinuxEnrollmentTokenIsRefusedForAClaimWithoutAPlatform(t *testing.T) {
	fixture := newPreauthorizedEnrollmentFixture(t)
	ctx := t.Context()
	service := newReusablePrepareService(t, fixture)
	token := mintReusable(ctx, t, fixture, 1, 2, 48*time.Hour)[0]
	setPlatform := func(platform, custody string) {
		t.Helper()
		if _, err := fixture.harness.MigrationPool().Exec(ctx, `UPDATE preauthorized_enrollment_authorizations
			SET platform=$2,device_identity_custody=$3 WHERE id=$1`, token.ID, platform, custody); err != nil {
			t.Fatalf("make the token a %s token: %v", platform, err)
		}
	}
	device := newReusableDevice(t, "no-platform-claim", token.Capability)
	setPlatform("linux", "root-key-file-root-signer/v1")
	if _, err := service.InitiatePreauthorized(ctx, device.input); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
		t.Fatalf("claim without a platform against a Linux token: %v", err)
	}
	var claims, uses int
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM device_enrollment_claims),
		(SELECT count(*) FROM preauthorized_enrollment_authorization_uses WHERE authorization_id=$1)`, token.ID).Scan(&claims, &uses); err != nil || claims != 0 || uses != 0 {
		t.Fatalf("refused claim left claims=%d uses=%d, err=%v", claims, uses, err)
	}
	setPlatform(endpoint.PreauthorizedEnrollmentPlatform, endpoint.PreauthorizedEnrollmentDeviceCustody)
	if created, err := service.InitiatePreauthorized(ctx, device.input); err != nil || !created.Created {
		t.Fatalf("claim without a platform against a macOS token = %#v, %v", created, err)
	}
}

func TestReusableEnrollmentTokenRefusalsHaveDistinctAudits(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	ctx := context.Background()
	service := newReusablePrepareService(t, fixture)
	owner, err := endpoint.NewPreauthorizedEnrollmentService(fixture.harness.ApplicationPool(), audit.NewPostgresAppender(), 7, fixture.lookupKey)
	if err != nil {
		t.Fatal(err)
	}
	tokens := mintReusable(ctx, t, fixture, 2, 5, 30*24*time.Hour)
	revoked, expired := tokens[0], tokens[1]

	// Revoked by an Owner after one device reserved but before its proof.
	pending := newReusableDevice(t, "revoked-pending", revoked.Capability)
	if pending.created, err = service.InitiatePreauthorized(ctx, pending.input); err != nil || !pending.created.Created {
		t.Fatalf("reserve before revoke = %#v, %v", pending.created, err)
	}
	if _, err := owner.Revoke(ctx, fixture.session, revoked.ID); err != nil {
		t.Fatalf("revoke reusable token: %v", err)
	}
	if !pending.prove(ctx, t, fixture) {
		t.Fatal("proof after revoke was not terminally refused")
	}
	if _, err := service.InitiatePreauthorized(ctx, newReusableDevice(t, "revoked-new", revoked.Capability).input); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
		t.Fatalf("revoked token initiation: %v", err)
	}

	// Expired by its own clock.
	if _, err := fixture.harness.MigrationPool().Exec(ctx, `UPDATE preauthorized_enrollment_authorizations
		SET created_at=clock_timestamp()-interval '2 hours',expires_at=clock_timestamp()-interval '1 hour' WHERE id=$1`, expired.ID); err != nil {
		t.Fatalf("seed past expiry: %v", err)
	}
	if _, err := service.InitiatePreauthorized(ctx, newReusableDevice(t, "expired-new", expired.Capability).input); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
		t.Fatalf("expired token initiation: %v", err)
	}

	// Exhausted by real enrolments: two proofs spend a two-use token.
	exhausted := mintReusable(ctx, t, fixture, 1, 2, 30*24*time.Hour)[0]
	for _, name := range []string{"exhausting-1", "exhausting-2"} {
		device := newReusableDevice(t, name, exhausted.Capability)
		if device.created, err = service.InitiatePreauthorized(ctx, device.input); err != nil || !device.created.Created {
			t.Fatalf("reserve %s = %#v, %v", name, device.created, err)
		}
		if device.prove(ctx, t, fixture) {
			t.Fatalf("proof for %s refused", name)
		}
	}
	if _, err := service.InitiatePreauthorized(ctx, newReusableDevice(t, "exhausted-new", exhausted.Capability).input); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
		t.Fatalf("exhausted token initiation: %v", err)
	}

	for _, want := range []struct {
		id, reason, state string
		useCount          int
	}{
		{revoked.ID, "revoked", "revoked", 0},
		{expired.ID, "expired", "expired", 0},
		{exhausted.ID, "exhausted", "consumed", 2},
	} {
		if audits := reusableRefusalAudits(ctx, t, fixture, want.id); audits[want.reason] != 1 || len(audits) != 1 {
			t.Fatalf("%s token refusal audits = %v", want.reason, audits)
		}
		var state string
		var useCount int
		if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT state,use_count FROM preauthorized_enrollment_authorizations WHERE id=$1`, want.id).Scan(&state, &useCount); err != nil {
			t.Fatal(err)
		}
		if state != want.state || useCount != want.useCount {
			t.Fatalf("%s token persisted state=%s uses=%d", want.reason, state, useCount)
		}
	}
	// The proof refused after revocation ends only that use, audited as such.
	var useState string
	var useAudits int
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT use_record.state,
		(SELECT count(*) FROM preauthorized_enrollment_prepare_audit_events WHERE authorization_use_id=use_record.id AND event_type='revoked')
		FROM preauthorized_enrollment_authorization_uses AS use_record WHERE use_record.claim_id=$1`, pending.claimID()).Scan(&useState, &useAudits); err != nil {
		t.Fatal(err)
	}
	if useState != "revoked" || useAudits != 1 {
		t.Fatalf("revoked pending use state=%s audits=%d", useState, useAudits)
	}
}

func TestReusableEnrollmentTokenMintBounds(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	ctx := context.Background()
	owner, err := endpoint.NewPreauthorizedEnrollmentService(fixture.harness.ApplicationPool(), audit.NewPostgresAppender(), 7, fixture.lookupKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, refused := range []struct {
		name     string
		uses     int
		lifetime time.Duration
	}{
		{"one-use beyond a day", 1, 48 * time.Hour},
		{"reusable beyond a year", 2, endpoint.PreauthorizedEnrollmentMaximumReusableLifetime + time.Hour},
		{"uses beyond the protocol limit", endpoint.PreauthorizedEnrollmentMaximumReusableUses + 1, time.Hour},
	} {
		request := preauthorizedMintRequest(fixture.groupID, 1)
		request.MaximumUses = refused.uses
		request.ExpiresAt = time.Now().UTC().Add(refused.lifetime)
		if _, err := owner.Mint(ctx, fixture.session, request); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentInvalid) {
			t.Fatalf("%s: mint error = %v", refused.name, err)
		}
	}
	mintReusable(ctx, t, fixture, 1, endpoint.PreauthorizedEnrollmentMaximumReusableUses, endpoint.PreauthorizedEnrollmentMaximumReusableLifetime-time.Hour)
}
