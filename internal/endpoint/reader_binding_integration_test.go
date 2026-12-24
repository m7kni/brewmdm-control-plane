package endpoint_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentcommitment"
)

// boundClaim is one proof-verified claim with the agent's side of it: its key,
// its claim secret and the proposal it would send for a given Mac.
type boundClaim struct {
	key        *ecdsa.PrivateKey
	credential []byte
	digest     []byte
	proposal   enrollmentcommitment.ReaderPairProposal
}

func seedBoundClaim(t *testing.T, f *preauthorizedEnrollmentFixture, one func(string, ...any), name string, enrol, generation uuid.UUID) boundClaim {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	credential := make([]byte, deviceauthv2.DeviceAuthenticationV2CredentialBytes)
	if _, err := rand.Read(credential); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(credential)
	claim := boundClaim{key: key, credential: credential, digest: digest[:], proposal: enrollmentcommitment.ReaderPairProposal{
		ClaimID: uuid.NewString(), DeviceID: uuid.NewString(), KeyID: uuid.NewString(), EnrolmentID: enrol.String(), AuthenticationGeneration: generation.String(),
	}}
	one(`INSERT INTO device_enrollment_claims(id,reserved_device_id,reserved_key_id,secret_digest,locator_digest,public_key,key_fingerprint,proposed_name,endpoint_update_variant,device_identity_custody,status,key_possession_verified_at,created_at,expires_at)
 VALUES($1,$2,$3,$4,sha256(uuid_send($1)),$5,sha256($5::bytea),$6,'test','system-keychain-root-helper/v1','proof_verified',now(),now()-interval '1 minute',now()+interval '1 hour')`, claim.proposal.ClaimID, claim.proposal.DeviceID, claim.proposal.KeyID, claim.digest, public, name)
	if err := f.harness.ApplicationPool().QueryRow(t.Context(), `SELECT instance_id::text FROM brewmdm_instance_identity`).Scan(&claim.proposal.InstanceID); err != nil {
		t.Fatal(err)
	}
	return claim
}

func pairedBody(t *testing.T, proposal enrollmentcommitment.ReaderPairProposal) []byte {
	t.Helper()
	raw, err := enrollmentcommitment.EncodePairedProposal(proposal)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// An Owner picks one of two enrolled Macs on the approval page. The claim binds
// to that Mac's exact enrolment, generation and applied declaration, and only a
// fresh signed completion that still matches activates it. Every refusal is
// followed by the same request succeeding once the change is reversed.
func TestInteractiveReaderBindsOwnerSelection(t *testing.T) {
	t.Parallel()
	f := newPreauthorizedEnrollmentFixture(t)
	ctx := t.Context()
	pool := f.harness.ApplicationPool()
	one := func(sql string, args ...any) {
		t.Helper()
		tag, err := pool.Exec(ctx, sql, args...)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("fixture: %s %v %v", sql, tag, err)
		}
	}
	policy := testEnrollmentPolicyRecorder()
	issuer := endpoint.NewClaimConsumptionChallengeService(pool, policy, nil)
	completer := endpoint.NewClaimCompletionService(pool, audit.NewPostgresAppender(), policy)
	late := func(context.Context, pgx.Tx) (time.Time, error) { return time.Now().Add(2 * time.Hour), nil }

	var enrols, generations [2]uuid.UUID
	for index := range enrols {
		enrols[index], generations[index] = uuid.New(), uuid.New()
		seedReaderInstallationAt(t, one, f.session.UserID, enrols[index], generations[index], index)
	}
	selectionOf := func(enrol uuid.UUID) string {
		t.Helper()
		page, _ := confirmationQueueRead(t, f, 50, nil, http.StatusOK)
		for _, raw := range page.ReaderChoices {
			var choice endpoint.ReaderChoice
			if err := json.Unmarshal(raw, &choice); err != nil {
				t.Fatal(err)
			}
			if choice.Enrolment == enrol.String() {
				return choice.Selection
			}
		}
		t.Fatalf("enrolled Mac was not offered among %d", len(page.ReaderChoices))
		return ""
	}
	approve := func(claim boundClaim, body string) {
		t.Helper()
		readerDecision(t, f, f.session, claim.proposal.ClaimID, uuid.NewString(), body, http.StatusOK)
	}
	issue := func(service *endpoint.ClaimConsumptionChallengeService, claim boundClaim, body []byte) (endpoint.ClaimConsumptionChallenge, error) {
		return service.Issue(ctx, endpoint.ClaimConsumptionChallengeRequest{ClaimID: claim.proposal.ClaimID, SecretDigest: claim.digest, UnsignedBody: body})
	}
	refuseIssue := func(what string, service *endpoint.ClaimConsumptionChallengeService, claim boundClaim, body []byte) {
		t.Helper()
		if _, err := issue(service, claim, body); !errors.Is(err, endpoint.ErrClaimUnavailable) {
			t.Fatalf("%s: challenge issued: %v", what, err)
		}
	}
	sign := func(claim boundClaim, body []byte) enrollmentcommitment.Submission {
		t.Helper()
		challenge, err := issue(issuer, claim, body)
		if err != nil {
			t.Fatal(err)
		}
		return signIssuedEnrollmentChallenge(t, claim.key, challenge)
	}
	complete := func(service *endpoint.ClaimCompletionService, claim boundClaim, submission enrollmentcommitment.Submission, receipt byte) error {
		t.Helper()
		raw, err := json.Marshal(submission)
		if err != nil {
			t.Fatal(err)
		}
		_, err = service.Complete(ctx, endpoint.ClaimCompletionRequest{ClaimID: claim.proposal.ClaimID, SecretDigest: claim.digest, IdempotencyDigest: fixedDigest(receipt), UnsignedBody: raw}, endpoint.NewEnrollmentCommitmentVerifier(submission))
		return err
	}
	refuseComplete := func(what string, service *endpoint.ClaimCompletionService, claim boundClaim, submission enrollmentcommitment.Submission, receipt byte) {
		t.Helper()
		if err := complete(service, claim, submission, receipt); !errors.Is(err, endpoint.ErrClaimUnavailable) {
			t.Fatalf("%s: signed completion was not refused: %v", what, err)
		}
		var created bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM managed_endpoints WHERE id=$1) OR EXISTS(SELECT 1 FROM mdm_agent_device_correlations WHERE agent_device_id=$1)`, claim.proposal.DeviceID).Scan(&created); err != nil || created {
			t.Fatalf("%s: refused completion left an endpoint or link: %v", what, err)
		}
	}
	read := func(claim boundClaim, want int) []byte {
		t.Helper()
		return readInteractiveSelection(t, f, claim.proposal.ClaimID, claim.credential, "{}", false, want)
	}

	picked := seedBoundClaim(t, f, one, "Picked fixture", enrols[0], generations[0])
	replaced := seedBoundClaim(t, f, one, "Replaced fixture", enrols[1], generations[1])
	withdrawn := seedBoundClaim(t, f, one, "Withdrawn fixture", enrols[1], generations[1])
	ordinary := seedBoundClaim(t, f, one, "Ordinary fixture", enrols[1], generations[1])
	approve(picked, `{"readerSelection":"`+selectionOf(enrols[0])+`"}`)
	approve(withdrawn, `{"readerSelection":"`+selectionOf(enrols[1])+`"}`)
	// A Mac takes one unfinished match at a time, and the refused claim stays open.
	readerDecision(t, f, f.session, replaced.proposal.ClaimID, uuid.NewString(), `{"readerSelection":"`+selectionOf(enrols[1])+`"}`, http.StatusConflict)
	read(replaced, http.StatusForbidden)

	// The agent cannot name another Mac, even one that is really enrolled.
	elsewhere := picked.proposal
	elsewhere.EnrolmentID, elsewhere.AuthenticationGeneration = enrols[1].String(), generations[1].String()
	refuseIssue("agent named another enrolled Mac", issuer, picked, pairedBody(t, elsewhere))
	refuseIssue("agent dropped the selection", issuer, picked, platformPrefixProposalBody())

	body := pairedBody(t, picked.proposal)
	revision := uuid.New()
	one(`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) SELECT $1::uuid,declaration_id,payload||'{"Replacement":true}'::jsonb FROM mdm_declaration_revisions WHERE id=(SELECT current_revision_id FROM mdm_declarations WHERE identifier='test.example.config')`, revision)
	var original uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT current_revision_id FROM mdm_declarations WHERE identifier='test.example.config'`).Scan(&original); err != nil {
		t.Fatal(err)
	}
	one(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES(gen_random_uuid(),'pair-test','uncorrelated','none','{}',sha256('{}'::bytea),now())`)
	const setRevision = `UPDATE mdm_declarations SET current_revision_id=$1 WHERE identifier='test.example.config'`
	// An enrolment that is off holds no push details (mdm_enrolments_check2), so they go and come back with it.
	const setEnabled = `UPDATE mdm_enrolments SET enabled=$1,token_update_tally=CASE WHEN $1 THEN 1 ELSE 0 END,topic=CASE WHEN $1 THEN 'topic' END,push_magic=CASE WHEN $1 THEN 'fixture' END,token_hex=CASE WHEN $1 THEN '00' END WHERE device_channel_id='pair-test'`
	one(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES(gen_random_uuid(),'Confirmed Mac','test','active',now(),$1,'macos','/opt/homebrew')`, f.session.UserID)
	const setLink = `UPDATE mdm_agent_device_correlations SET status=$1,confidence=CASE WHEN $1='verified' THEN 'verified' ELSE 'none' END,
 agent_device_id=CASE WHEN $1='verified' THEN (SELECT id FROM managed_endpoints WHERE name='Confirmed Mac') END WHERE device_channel_id='pair-test'`
	for _, change := range []struct {
		what, sql     string
		apply, revert any
	}{
		{"applied declaration replaced", setRevision, revision, original},
		{"enrolment turned off", setEnabled, false, true},
		{"Mac already linked", setLink, "verified", "uncorrelated"},
	} {
		submission := sign(picked, body)
		one(change.sql, change.apply)
		read(picked, http.StatusForbidden)
		refuseIssue(change.what, issuer, picked, body)
		refuseComplete(change.what, completer, picked, submission, 31)
		one(change.sql, change.revert)
		read(picked, http.StatusOK)
	}
	current := sign(picked, body)
	refuseIssue("claim expired", issuer.WithTransactionClockForTest(late), picked, body)
	refuseComplete("claim expired", completer.WithTransactionClockForTest(late), picked, current, 31)
	if err := complete(completer, picked, current, 31); err != nil {
		t.Fatalf("matching signed completion: %v", err)
	}
	var bound bool
	if err := pool.QueryRow(ctx, `SELECT reader_pair_matches($1,$2,$3)
 AND (SELECT count(*)=1 AND bool_and(device_channel_id='pair-test' AND status='verified') FROM mdm_agent_device_correlations WHERE agent_device_id=$1)
 AND (SELECT count(*)=1 FROM audit_events WHERE event_type='device.reader-pair.activated' AND data->>'deviceId'=$1::uuid::text AND data->>'enrolmentId'=$2::uuid::text AND data->>'authenticationGeneration'=$3::uuid::text)`, picked.proposal.DeviceID, enrols[0], generations[0]).Scan(&bound); err != nil || !bound {
		t.Fatalf("completion did not bind the picked Mac: %v", err)
	}

	// A withdrawn claim cannot fall back to ordinary enrolment.
	submission := sign(withdrawn, pairedBody(t, withdrawn.proposal))
	selection, err := enrollmentcommitment.DecodeReaderSelection(read(withdrawn, http.StatusOK))
	if err != nil {
		t.Fatal(err)
	}
	approve(withdrawn, `{"withdrawOccurrence":"`+selection.OccurrenceID+`"}`)
	read(withdrawn, http.StatusForbidden)
	refuseIssue("withdrawn selection", issuer, withdrawn, pairedBody(t, withdrawn.proposal))
	refuseIssue("withdrawn selection as ordinary", issuer, withdrawn, platformPrefixProposalBody())
	refuseComplete("withdrawn selection", completer, withdrawn, submission, 32)

	// The withdrawal frees the Mac for the claim refused above. Enrolling it
	// again starts a new generation, which the Owner did not pick.
	approve(replaced, `{"readerSelection":"`+selectionOf(enrols[1])+`"}`)
	read(replaced, http.StatusOK)
	submission = sign(replaced, pairedBody(t, replaced.proposal))
	next := uuid.New()
	one(`UPDATE mdm_devices SET authentication_generation=$1 WHERE device_channel_id='pair-test-1'`, next)
	read(replaced, http.StatusForbidden)
	renewed := replaced.proposal
	renewed.AuthenticationGeneration = next.String()
	refuseIssue("enrolment replaced", issuer, replaced, pairedBody(t, replaced.proposal))
	refuseIssue("agent named the new generation", issuer, replaced, pairedBody(t, renewed))
	refuseComplete("enrolment replaced", completer, replaced, submission, 33)

	// Approval without a selection still enrols, and links no Mac.
	approve(ordinary, "{}")
	read(ordinary, http.StatusNoContent)
	refuseIssue("selection the Owner never made", issuer, ordinary, pairedBody(t, ordinary.proposal))
	if err := complete(completer, ordinary, sign(ordinary, platformPrefixProposalBody()), 34); err != nil {
		t.Fatalf("ordinary completion: %v", err)
	}
	var unlinked bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM managed_endpoints WHERE id=$1 AND status='active') AND NOT EXISTS(SELECT 1 FROM mdm_agent_device_correlations WHERE agent_device_id=$1)`, ordinary.proposal.DeviceID).Scan(&unlinked); err != nil || !unlinked {
		t.Fatalf("ordinary enrolment changed: %v", err)
	}
}
