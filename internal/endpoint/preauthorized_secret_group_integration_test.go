package endpoint_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// No person chose the Mac an automatic rollout delivery enrols, so its token
// must not place the Mac in a group a secret starts to target mid-placement.
func TestManagedDeliveryCompletionRefusesASecretTargetCommittedDuringPlacement(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	mac := newManagedMac(t.Context(), t, fixture)
	candidate := mac.agent(t, "placement-race-mac")
	var err error
	if candidate.created, err = newReusablePrepareService(t, fixture).InitiatePreauthorized(t.Context(), candidate.input); err != nil || !candidate.created.Created {
		t.Fatalf("initiate = %#v, %v", candidate.created, err)
	}
	if candidate.prove(t.Context(), t, fixture) {
		t.Fatal("valid proof was refused")
	}
	secretDigest := candidate.secretDigest(t)
	claimID, deviceID := candidate.claimID(), candidate.created.Message["deviceId"].(string)
	pool := fixture.harness.ApplicationPool()
	policy := testEnrollmentPolicyRecorder()
	challenge, err := endpoint.NewClaimConsumptionChallengeService(pool, policy, nil).Issue(t.Context(), endpoint.ClaimConsumptionChallengeRequest{ClaimID: claimID, SecretDigest: secretDigest, UnsignedBody: platformPrefixProposalBody()})
	if err != nil {
		t.Fatalf("issue completion challenge: %v", err)
	}

	// Stage only target metadata, with no secret value or deliverable revision.
	// The foreign key holds a key-share lock on the placement group until commit.
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	targetTx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = targetTx.Rollback(t.Context()) }()
	var holder int32
	if err := targetTx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&holder); err != nil {
		t.Fatal(err)
	}
	secretID := uuid.New()
	if _, err := targetTx.Exec(ctx, `INSERT INTO endpoint_secrets(id,display_name,environment_variable_name,created_by_user_id,created_at) VALUES($1,'Placement','PLACEMENT_SECRET',$2,clock_timestamp())`, secretID, fixture.session.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := targetTx.Exec(ctx, `INSERT INTO endpoint_secret_group_targets(secret_id,group_id) VALUES($1,$2)`, secretID, mac.target); err != nil {
		t.Fatal(err)
	}

	var completed endpoint.ClaimCompletionResult
	var completeErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		completed, completeErr = endpoint.NewClaimCompletionService(pool, audit.NewPostgresAppender(), policy).Complete(ctx, completionRequest(claimID, secretDigest, fixedDigest(0x47)), floorBoundEnrollmentCommitmentVerifier{authorityVersion: challenge.DeviceAuthorityVersion, policyEpoch: challenge.ExpectedPolicyKeyEpoch})
	}()
	defer func() { cancel(); <-done }()

	observer := fixture.harness.AdminPool()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		if err := observer.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, holder).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case <-done:
			t.Fatalf("completion returned without waiting for the target add: %v", completeErr)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
	if err := targetTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	<-done
	if ctx.Err() != nil {
		t.Fatal(ctx.Err())
	}
	if !errors.Is(completeErr, endpoint.ErrPreauthorizedPlacementUnavailable) || completed.SessionToken != "" || completed.Receipt.DeviceID != "" {
		t.Fatalf("completion did not refuse without issuing credentials: %v", completeErr)
	}

	var revision int64
	var member, enrolled, session, receipt bool
	if err := observer.QueryRow(ctx, `SELECT current_revision,
		EXISTS(SELECT 1 FROM device_group_memberships WHERE group_id=$1 AND endpoint_id=$2),
		EXISTS(SELECT 1 FROM managed_endpoints WHERE id=$2),
		EXISTS(SELECT 1 FROM device_sessions WHERE device_id=$2),
		EXISTS(SELECT 1 FROM device_authority_receipts WHERE claim_id=$3)
		FROM device_groups WHERE id=$1`, mac.target, deviceID, claimID).Scan(&revision, &member, &enrolled, &session, &receipt); err != nil {
		t.Fatal(err)
	}
	if revision != 1 || member || enrolled || session || receipt {
		t.Fatalf("refusal changed state: revision=%d member=%t endpoint=%t session=%t receipt=%t", revision, member, enrolled, session, receipt)
	}
	mac.wantDelivery(t.Context(), t, "closed", "placement-refused")
}

type reusableSecretDEK struct{}

func (reusableSecretDEK) WithDEK(_ context.Context, fn func([]byte) error) error {
	key := bytes.Repeat([]byte{0x5a}, 32)
	defer clear(key)
	return fn(key)
}

func newReusableSecretService(t *testing.T, fixture *preauthorizedEnrollmentFixture) *endpointsecret.Service {
	t.Helper()
	cipher, err := endpointsecret.NewAESGCMCipher(reusableSecretDEK{}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service, err := endpointsecret.NewService(fixture.harness.ApplicationPool(), cipher, endpointsecret.PostgresSessionAuthorizer{})
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func seedFreshSecretOwner(ctx context.Context, t *testing.T, fixture *preauthorizedEnrollmentFixture) auth.Session {
	t.Helper()
	userID, sessionID := uuid.New(), uuid.New()
	tokenDigest := sha256.Sum256([]byte("reusable-secret-owner-session-" + sessionID.String()))
	csrfDigest := sha256.Sum256([]byte("reusable-secret-owner-csrf-" + sessionID.String()))
	if err := store.WithTx(ctx, fixture.harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
			INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, userID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, created_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, 'general', $3, $4, clock_timestamp(), clock_timestamp(), clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '2 hours')`, sessionID, userID, tokenDigest[:], csrfDigest[:])
		return err
	}); err != nil {
		t.Fatalf("seed fresh secret owner: %v", err)
	}
	testdb.SignIn(ctx, t, fixture.harness.ApplicationPool(), sessionID)
	return auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: auth.GeneralSession}
}

func seedReusableSecretOperation(ctx context.Context, t *testing.T, fixture *preauthorizedEnrollmentFixture, receipt endpoint.EnrollmentReceipt, digestByte byte) endpointsecret.DeliveryCorrelation {
	t.Helper()
	operationID, attemptID := uuid.New(), uuid.New()
	endpointID, keyID := uuid.MustParse(receipt.DeviceID), uuid.MustParse(receipt.KeyID)
	offerDigest := bytes.Repeat([]byte{digestByte}, sha256.Size)
	requestDigest := bytes.Repeat([]byte{digestByte + 0x40}, sha256.Size)
	tx, err := fixture.harness.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO operations (id,creator_kind,creator_user_id,command_kind,package_kind,package_identity,target_snapshot_digest,target_snapshot_json,request_digest,request_json,protocol_version,created_at,expires_at) VALUES ($1,'console-user',$2,'homebrew-install','formula','homebrew/core/synthetic',decode(repeat('11',32),'hex'),'{}',$3,'{}',1,clock_timestamp(),clock_timestamp()+interval '1 hour')`, operationID, fixture.session.UserID, requestDigest); err != nil {
		t.Fatalf("seed operation: %v", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO operation_targets (operation_id,endpoint_id,active_key_id,active_key_fingerprint,authority_version,policy_effective_revision,policy_envelope_digest,state,next_eligible_at,created_at) VALUES ($1,$2,$3,decode(repeat('22',32),'hex'),$4,0,decode(repeat('33',32),'hex'),'queued',clock_timestamp(),clock_timestamp())`, operationID, endpointID, keyID, receipt.DeviceAuthorityVersion); err != nil {
		t.Fatalf("seed operation target: %v", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO operation_delivery_attempts (id,operation_id,endpoint_id,attempt_number,offer_digest,offer_json,state,offered_at,lease_expires_at) VALUES ($1,$2,$3,1,$4,'{}','offered',clock_timestamp(),clock_timestamp()+interval '5 minutes')`, attemptID, operationID, endpointID, offerDigest); err != nil {
		t.Fatalf("seed delivery attempt: %v", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE operation_targets SET state='offered',current_delivery_attempt_id=$2 WHERE operation_id=$1 AND endpoint_id=$3`, operationID, attemptID, endpointID); err != nil {
		t.Fatalf("offer operation target: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return endpointsecret.DeliveryCorrelation{
		OperationID:       operationID.String(),
		DeliveryAttemptID: attemptID.String(),
		OfferDigest:       base64.RawURLEncoding.EncodeToString(offerDigest),
	}
}

// Reusable enrolment tokens follow ordinary group placement (#1547): choosing
// the group a secret targets requires a fresh endpoint-secrets.manage session,
// and devices enrolling with a reusable token for that group land in it without
// a fresh secrets session, receive the group's secrets, and record targeting
// and membership under their respective authorities.
func TestReusableEnrollmentTokenJoinsSecretTargetedGroupAndReceivesSecret(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	ctx := t.Context()
	pool := fixture.harness.ApplicationPool()
	secrets := newReusableSecretService(t, fixture)

	// A separate Owner chooses the secret's target group with fresh secrets
	// authority; fixture.session is the distinct Owner who mints the reusable
	// token after every session goes stale.
	targetSetter := seedFreshSecretOwner(ctx, t, fixture)
	markerValue := "synthetic-reusable-group-marker"
	createdSecret, err := secrets.Set(ctx, targetSetter, endpointsecret.SetInput{
		DisplayName:             "Reusable placement credential",
		EnvironmentVariableName: "BREWMDM_REUSABLE_PLACEMENT_MARKER",
		Value:                   markerValue,
		Targets:                 endpointsecret.Target{GroupIDs: []string{fixture.groupID.String()}},
	})
	if err != nil || createdSecret.RevisionID == nil {
		t.Fatalf("Set(group target) = %#v, %v", createdSecret, err)
	}

	// Make every session stale so neither minting nor enrolment completion can
	// lean on a fresh endpoint-secrets.manage session.
	if _, err := fixture.harness.MigrationPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day'`); err != nil {
		t.Fatal(err)
	}
	if _, err := secrets.Set(ctx, fixture.session, endpointsecret.SetInput{
		DisplayName:             "Stale refused credential",
		EnvironmentVariableName: "BREWMDM_STALE_REFUSED_MARKER",
		Value:                   "synthetic-stale-refused",
		Targets:                 endpointsecret.Target{GroupIDs: []string{fixture.groupID.String()}},
	}); !errors.Is(err, endpointsecret.ErrForbidden) {
		t.Fatalf("stale owner Set(group target) = %v, want forbidden", err)
	}

	token := mintReusable(ctx, t, fixture, 1, 2, 48*time.Hour)[0]
	prepare := newReusablePrepareService(t, fixture)
	policy := testEnrollmentPolicyRecorder()
	challengeService := endpoint.NewClaimConsumptionChallengeService(pool, policy, nil)
	completionService := endpoint.NewClaimCompletionService(pool, audit.NewPostgresAppender(), policy)

	devices := []reusableDevice{
		newReusableDevice(t, "reusable-secret-mac-1", token.Capability),
		newReusableDevice(t, "reusable-secret-mac-2", token.Capability),
	}
	receipts := make([]endpoint.EnrollmentReceipt, 0, len(devices))
	deviceIDs := make([]string, 0, len(devices))
	for index := range devices {
		device := &devices[index]
		created, err := prepare.InitiatePreauthorized(ctx, device.input)
		if err != nil || !created.Created {
			t.Fatalf("initiate %s = %#v, %v", device.input.ProposedName, created, err)
		}
		device.created = created
		if device.prove(ctx, t, fixture) {
			t.Fatalf("proof for %s was refused", device.input.ProposedName)
		}
		challenge, err := challengeService.Issue(ctx, endpoint.ClaimConsumptionChallengeRequest{
			ClaimID: device.claimID(), SecretDigest: device.secretDigest(t), UnsignedBody: platformPrefixProposalBody(),
		})
		if err != nil {
			t.Fatalf("completion challenge for %s: %v", device.input.ProposedName, err)
		}
		completed, err := completionService.Complete(
			ctx,
			completionRequest(device.claimID(), device.secretDigest(t), fixedDigest(byte(0x50+index))),
			floorBoundEnrollmentCommitmentVerifier{authorityVersion: challenge.DeviceAuthorityVersion, policyEpoch: challenge.ExpectedPolicyKeyEpoch},
		)
		if err != nil || completed.CredentialState != endpoint.CredentialIssued {
			t.Fatalf("complete %s = %#v, %v", device.input.ProposedName, completed, err)
		}
		receipts = append(receipts, completed.Receipt)
		deviceIDs = append(deviceIDs, completed.Receipt.DeviceID)
	}

	var tokenState string
	var useCount int
	var currentRevision int64
	var placedMembers, minterRevisions, recordedUses, mintAudits, completionAudits, targetAudits int
	if err := pool.QueryRow(ctx, `SELECT
		(SELECT state FROM preauthorized_enrollment_authorizations WHERE id=$1),
		(SELECT use_count FROM preauthorized_enrollment_authorizations WHERE id=$1),
		(SELECT current_revision FROM device_groups WHERE id=$2),
		(SELECT count(*) FROM device_group_memberships AS m JOIN device_groups AS g ON g.id=m.group_id AND g.current_revision=m.revision WHERE g.id=$2 AND m.endpoint_id::text=ANY($3)),
		(SELECT count(*) FROM device_group_revisions WHERE group_id=$2 AND revision>1 AND created_by_user_id=$4),
		(SELECT count(*) FROM preauthorized_enrollment_authorization_uses WHERE authorization_id=$1 AND state='consumed' AND target_group_id=$2 AND target_group_revision IS NOT NULL AND endpoint_id::text=ANY($3)),
		(SELECT count(*) FROM audit_events WHERE event_type='device.enrollment.preauthorization.minted' AND subject_id=$1 AND actor_user_id=$4),
		(SELECT count(*) FROM audit_events WHERE event_type='device.enrollment.completed' AND subject_id::text=ANY($3)),
		(SELECT count(*) FROM endpoint_secret_audit_events AS e JOIN endpoint_secret_group_targets AS target ON target.secret_id=e.secret_id WHERE e.action='set' AND e.secret_id=$5 AND target.group_id=$2 AND e.actor_user_id=$6)`,
		token.ID, fixture.groupID, deviceIDs, fixture.session.UserID, createdSecret.ID, targetSetter.UserID,
	).Scan(&tokenState, &useCount, &currentRevision, &placedMembers, &minterRevisions, &recordedUses, &mintAudits, &completionAudits, &targetAudits); err != nil {
		t.Fatal(err)
	}
	if tokenState != "consumed" || useCount != 2 || currentRevision != 3 || placedMembers != 2 || minterRevisions != 2 || recordedUses != 2 || mintAudits != 1 || completionAudits != 2 || targetAudits != 1 {
		t.Fatalf("unexpected persisted state: token=%s/%d rev=%d members=%d minterRevs=%d uses=%d mintAudits=%d completionAudits=%d targetAudits=%d",
			tokenState, useCount, currentRevision, placedMembers, minterRevisions, recordedUses, mintAudits, completionAudits, targetAudits)
	}

	// Both enrolled devices receive the group's secret on an offered operation,
	// with each delivery audited against its endpoint.
	for index, receipt := range receipts {
		correlation := seedReusableSecretOperation(ctx, t, fixture, receipt, byte(0x61+index))
		delivery, err := secrets.Deliver(ctx, receipt.DeviceID, correlation)
		if err != nil {
			t.Fatalf("Deliver(%s): %v", receipt.DeviceID, err)
		}
		if delivery == nil || len(delivery.Bindings) != 1 ||
			delivery.Bindings[0].SecretID != createdSecret.ID ||
			delivery.Bindings[0].RevisionID != *createdSecret.RevisionID ||
			delivery.Bindings[0].EnvironmentVariableName != "BREWMDM_REUSABLE_PLACEMENT_MARKER" ||
			delivery.Bindings[0].WrappedValue != markerValue {
			t.Fatalf("unexpected secret delivery for %s: %#v", receipt.DeviceID, delivery)
		}
	}
	var deliveryAudits int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM endpoint_secret_audit_events WHERE action='delivery' AND secret_id=$1 AND actor_endpoint_id::text=ANY($2)`, createdSecret.ID, deviceIDs).Scan(&deliveryAudits); err != nil {
		t.Fatal(err)
	}
	if deliveryAudits != 2 {
		t.Fatalf("secret delivery audits = %d, want 2", deliveryAudits)
	}
}

func TestReusableEnrollmentTokenCompletesAcrossConcurrentAndIndirectSecretTargets(t *testing.T) {
	t.Parallel()
	t.Run("secret target committed while placement waits on the group lock", func(t *testing.T) {
		fixture := newPreauthorizedEnrollmentFixture(t)
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		pool := fixture.harness.ApplicationPool()
		owner, err := endpoint.NewPreauthorizedEnrollmentService(pool, audit.NewPostgresAppender(), 7, fixture.lookupKey)
		if err != nil {
			t.Fatal(err)
		}
		token := mintReusable(ctx, t, fixture, 1, 2, 48*time.Hour)[0]
		prepare := newReusablePrepareService(t, fixture)
		policy := testEnrollmentPolicyRecorder()
		challengeService := endpoint.NewClaimConsumptionChallengeService(pool, policy, nil)

		first := newReusableDevice(t, "reusable-concurrent-1", token.Capability)
		first.created, err = prepare.InitiatePreauthorized(ctx, first.input)
		if err != nil || !first.created.Created {
			t.Fatalf("initiate first = %#v, %v", first.created, err)
		}
		if first.prove(ctx, t, fixture) {
			t.Fatal("proof for first was refused")
		}
		challenge, err := challengeService.Issue(ctx, endpoint.ClaimConsumptionChallengeRequest{
			ClaimID: first.claimID(), SecretDigest: first.secretDigest(t), UnsignedBody: platformPrefixProposalBody(),
		})
		if err != nil {
			t.Fatalf("issue completion challenge: %v", err)
		}

		// Hold a direct secret target insert open on the placement group so
		// completion must wait for the group row lock before committing.
		targetTx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = targetTx.Rollback(t.Context()) }()
		var holder int32
		if err := targetTx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&holder); err != nil {
			t.Fatal(err)
		}
		secretID := uuid.New()
		if _, err := targetTx.Exec(ctx, `INSERT INTO endpoint_secrets(id,display_name,environment_variable_name,created_by_user_id,created_at) VALUES($1,'Concurrent','CONCURRENT_REUSABLE_SECRET',$2,clock_timestamp())`, secretID, fixture.session.UserID); err != nil {
			t.Fatal(err)
		}
		if _, err := targetTx.Exec(ctx, `INSERT INTO endpoint_secret_group_targets(secret_id,group_id) VALUES($1,$2)`, secretID, fixture.groupID); err != nil {
			t.Fatal(err)
		}

		var completed endpoint.ClaimCompletionResult
		var completeErr error
		done := make(chan struct{})
		go func() {
			defer close(done)
			completed, completeErr = endpoint.NewClaimCompletionService(pool, audit.NewPostgresAppender(), policy).Complete(
				ctx,
				completionRequest(first.claimID(), first.secretDigest(t), fixedDigest(0x71)),
				floorBoundEnrollmentCommitmentVerifier{authorityVersion: challenge.DeviceAuthorityVersion, policyEpoch: challenge.ExpectedPolicyKeyEpoch},
			)
		}()
		defer func() { cancel(); <-done }()

		observer := fixture.harness.AdminPool()
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			var waiting bool
			if err := observer.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, holder).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting {
				break
			}
			select {
			case <-done:
				t.Fatalf("completion returned without waiting for the target add: %v", completeErr)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-ticker.C:
			}
		}
		if err := targetTx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		<-done
		if ctx.Err() != nil {
			t.Fatal(ctx.Err())
		}
		if completeErr != nil || completed.CredentialState != endpoint.CredentialIssued {
			t.Fatalf("reusable completion after concurrent secret target = %#v, %v; want issued", completed, completeErr)
		}

		var revision int64
		var placed, recordedAgainstMinter, secretTargeted bool
		if err := observer.QueryRow(ctx, `SELECT g.current_revision,
			EXISTS(SELECT 1 FROM device_group_memberships WHERE group_id=g.id AND revision=g.current_revision AND endpoint_id=$2),
			EXISTS(SELECT 1 FROM device_group_revisions WHERE group_id=g.id AND revision=g.current_revision AND created_by_user_id=$3),
			EXISTS(SELECT 1 FROM endpoint_secret_group_targets WHERE secret_id=$4 AND group_id=g.id)
			FROM device_groups AS g WHERE g.id=$1`, fixture.groupID, completed.Receipt.DeviceID, fixture.session.UserID, secretID).Scan(&revision, &placed, &recordedAgainstMinter, &secretTargeted); err != nil {
			t.Fatal(err)
		}
		if revision != 2 || !placed || !recordedAgainstMinter || !secretTargeted {
			t.Fatalf("post-commit state revision=%d placed=%t minter=%t secretTargeted=%t", revision, placed, recordedAgainstMinter, secretTargeted)
		}

		// Revoking the reusable token stops further enrolments while leaving
		// the already-placed device in the group.
		if _, err := owner.Revoke(ctx, fixture.session, token.ID); err != nil {
			t.Fatalf("revoke reusable token: %v", err)
		}
		second := newReusableDevice(t, "reusable-concurrent-2", token.Capability)
		if _, err := prepare.InitiatePreauthorized(ctx, second.input); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
			t.Fatalf("second device after token revoke = %v, want forbidden", err)
		}
		if audits := reusableRefusalAudits(ctx, t, fixture, token.ID); audits["revoked"] != 1 || len(audits) != 1 {
			t.Fatalf("revoked token refusal audits = %v", audits)
		}
		var stillMember bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM device_group_memberships AS m JOIN device_groups AS g ON g.id=m.group_id AND g.current_revision=m.revision WHERE g.id=$1 AND m.endpoint_id=$2)`, fixture.groupID, completed.Receipt.DeviceID).Scan(&stillMember); err != nil || !stillMember {
			t.Fatalf("revoking token removed enrolled member: stillMember=%t err=%v", stillMember, err)
		}
	})

	t.Run("indirect secret target via dependant dynamic group", func(t *testing.T) {
		fixture := newPreauthorizedEnrollmentFixture(t)
		ctx := t.Context()
		pool := fixture.harness.ApplicationPool()
		dependantGroupID := preauthorizedEnrollmentFixtureGroup(ctx, t, fixture)
		if _, err := fixture.harness.MigrationPool().Exec(ctx, `INSERT INTO device_group_rules(group_id,rule,created_by_user_id,created_at,updated_at) VALUES($1,jsonb_build_object('predicate',jsonb_build_object('fact','device_group','op','equals','value',$2::text)),$3,clock_timestamp(),clock_timestamp())`, dependantGroupID, fixture.groupID.String(), fixture.session.UserID); err != nil {
			t.Fatalf("seed dependant group rule: %v", err)
		}
		secretID := uuid.New()
		if _, err := fixture.harness.MigrationPool().Exec(ctx, `INSERT INTO endpoint_secrets(id,display_name,environment_variable_name,created_by_user_id,created_at) VALUES($1,'Dependant','DEPENDANT_REUSABLE_SECRET',$2,clock_timestamp())`, secretID, fixture.session.UserID); err != nil {
			t.Fatal(err)
		}
		if _, err := fixture.harness.MigrationPool().Exec(ctx, `INSERT INTO endpoint_secret_group_targets(secret_id,group_id) VALUES($1,$2)`, secretID, dependantGroupID); err != nil {
			t.Fatal(err)
		}

		token := mintReusable(ctx, t, fixture, 1, 2, 48*time.Hour)[0]
		prepare := newReusablePrepareService(t, fixture)
		policy := testEnrollmentPolicyRecorder()
		challengeService := endpoint.NewClaimConsumptionChallengeService(pool, policy, nil)
		completionService := endpoint.NewClaimCompletionService(pool, audit.NewPostgresAppender(), policy)

		device := newReusableDevice(t, "reusable-indirect-mac", token.Capability)
		created, err := prepare.InitiatePreauthorized(ctx, device.input)
		if err != nil || !created.Created {
			t.Fatalf("initiate indirect = %#v, %v", created, err)
		}
		device.created = created
		if device.prove(ctx, t, fixture) {
			t.Fatal("proof for indirect device was refused")
		}
		challenge, err := challengeService.Issue(ctx, endpoint.ClaimConsumptionChallengeRequest{
			ClaimID: device.claimID(), SecretDigest: device.secretDigest(t), UnsignedBody: platformPrefixProposalBody(),
		})
		if err != nil {
			t.Fatalf("issue indirect challenge: %v", err)
		}
		completed, err := completionService.Complete(
			ctx,
			completionRequest(device.claimID(), device.secretDigest(t), fixedDigest(0x73)),
			floorBoundEnrollmentCommitmentVerifier{authorityVersion: challenge.DeviceAuthorityVersion, policyEpoch: challenge.ExpectedPolicyKeyEpoch},
		)
		if err != nil || completed.CredentialState != endpoint.CredentialIssued {
			t.Fatalf("reusable completion with indirect secret target = %#v, %v; want issued", completed, err)
		}
		var placed bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM device_group_memberships AS m JOIN device_groups AS g ON g.id=m.group_id AND g.current_revision=m.revision WHERE g.id=$1 AND m.endpoint_id=$2)`, fixture.groupID, completed.Receipt.DeviceID).Scan(&placed); err != nil || !placed {
			t.Fatalf("indirect reusable device not placed in target group: placed=%t err=%v", placed, err)
		}
	})
}
