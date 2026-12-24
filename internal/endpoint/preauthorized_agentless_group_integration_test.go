package endpoint_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
)

// independentMembershipDigest is the documented group revision digest written
// out byte by byte, so the completion path is checked against the format and
// not against the function it calls.
func independentMembershipDigest(endpoints, enrolments []uuid.UUID) []byte {
	hash := sha256.New()
	hash.Write([]byte("brewmdm.device-group-membership/v1\x00"))
	for _, id := range endpoints {
		hash.Write([]byte(id.String()))
		hash.Write([]byte{0})
	}
	if len(enrolments) > 0 {
		hash.Write([]byte("brewmdm.device-group-agentless-enrolments/v1\x00"))
		for _, id := range enrolments {
			hash.Write([]byte(id.String()))
			hash.Write([]byte{0})
		}
	}
	return hash.Sum(nil)
}

func sortedUUIDs(values []uuid.UUID) []uuid.UUID {
	sorted := append([]uuid.UUID(nil), values...)
	sort.Slice(sorted, func(left, right int) bool { return bytes.Compare(sorted[left][:], sorted[right][:]) < 0 })
	return sorted
}

// completePreauthorizedEnrollmentIntoFixtureGroup runs one pre-authorised
// enrolment through completion and returns the placed endpoint id.
func completePreauthorizedEnrollmentIntoFixtureGroup(t *testing.T, seed func(fixture *preauthorizedEnrollmentFixture)) (*preauthorizedEnrollmentFixture, uuid.UUID) {
	t.Helper()
	fixture, _, prepareService, authorizations := newPreparedLifecycleEnvironment(t, 1)
	if seed != nil {
		seed(fixture)
	}
	ctx := context.Background()
	coordinate := lifecycleCoordinate(t, authorizations[0])
	claim := initiateLifecycleClaim(t, prepareService, coordinate)
	secretDigest := consumeLifecycleClaimProof(t, fixture, claim)
	policy := testEnrollmentPolicyRecorder()
	claimID := claim.Message["claimId"].(string)
	challenge, err := endpoint.NewClaimConsumptionChallengeService(fixture.harness.ApplicationPool(), policy, nil).Issue(ctx, endpoint.ClaimConsumptionChallengeRequest{ClaimID: claimID, SecretDigest: secretDigest, UnsignedBody: platformPrefixProposalBody()})
	if err != nil {
		t.Fatalf("issue completion challenge: %v", err)
	}
	completed, err := endpoint.NewClaimCompletionService(fixture.harness.ApplicationPool(), audit.NewPostgresAppender(), policy).Complete(ctx, completionRequest(claimID, secretDigest, fixedDigest(0x47)), floorBoundEnrollmentCommitmentVerifier{authorityVersion: challenge.DeviceAuthorityVersion, policyEpoch: challenge.ExpectedPolicyKeyEpoch})
	if err != nil || completed.CredentialState != endpoint.CredentialIssued {
		t.Fatalf("complete preauthorized enrollment = %#v, %v", completed, err)
	}
	endpointID, err := uuid.Parse(completed.Receipt.DeviceID)
	if err != nil {
		t.Fatalf("placed endpoint id: %v", err)
	}
	return fixture, endpointID
}

func seedAgentlessEnrolment(ctx context.Context, t *testing.T, fixture *preauthorizedEnrollmentFixture) uuid.UUID {
	t.Helper()
	enrolmentID, channelID := uuid.New(), "agentless-"+uuid.NewString()
	if _, err := fixture.harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES ($1,'ios','iPhone','iOS','26.0',gen_random_uuid())`, channelID); err != nil {
		t.Fatalf("seed agentless device: %v", err)
	}
	if _, err := fixture.harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES ($1,$2,$2,'device','com.example.test','push-magic','aa',true,1,true)`, enrolmentID, channelID); err != nil {
		t.Fatalf("seed agentless enrolment: %v", err)
	}
	return enrolmentID
}

func TestPreauthorizedCompletionKeepsAgentlessMembersOfADynamicTargetGroup(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var agentless []uuid.UUID
	fixture, endpointID := completePreauthorizedEnrollmentIntoFixtureGroup(t, func(fixture *preauthorizedEnrollmentFixture) {
		for range 2 {
			agentless = append(agentless, seedAgentlessEnrolment(ctx, t, fixture))
		}
		agentless = sortedUUIDs(agentless)
		if _, err := fixture.harness.MigrationPool().Exec(ctx, `INSERT INTO device_group_rules(group_id,rule,created_by_user_id,created_at,updated_at) VALUES ($1,'{}'::jsonb,$2,clock_timestamp(),clock_timestamp())`, fixture.groupID, fixture.session.UserID); err != nil {
			t.Fatalf("make the target group dynamic: %v", err)
		}
		for _, enrolmentID := range agentless {
			if _, err := fixture.harness.MigrationPool().Exec(ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES ($1,1,$2)`, fixture.groupID, enrolmentID); err != nil {
				t.Fatalf("seed agentless member: %v", err)
			}
		}
		if _, err := fixture.harness.MigrationPool().Exec(ctx, `UPDATE device_group_revisions SET membership_digest=$2 WHERE group_id=$1 AND revision=1`, fixture.groupID, independentMembershipDigest(nil, agentless)); err != nil {
			t.Fatalf("seed revision digest: %v", err)
		}
	})

	var current int64
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT current_revision FROM device_groups WHERE id=$1`, fixture.groupID).Scan(&current); err != nil || current != 2 {
		t.Fatalf("current revision = %d, %v; want 2", current, err)
	}
	var endpoints, members []uuid.UUID
	rows, err := fixture.harness.ApplicationPool().Query(ctx, `SELECT endpoint_id FROM device_group_memberships WHERE group_id=$1 AND revision=2 ORDER BY endpoint_id`, fixture.groupID)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		endpoints = append(endpoints, id)
	}
	rows.Close()
	if len(endpoints) != 1 || endpoints[0] != endpointID {
		t.Fatalf("revision 2 endpoint members = %v, want only %s", endpoints, endpointID)
	}
	rows, err = fixture.harness.ApplicationPool().Query(ctx, `SELECT enrolment_id FROM device_group_enrolment_memberships WHERE group_id=$1 AND revision=2 ORDER BY enrolment_id`, fixture.groupID)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		members = append(members, id)
	}
	rows.Close()
	if len(members) != len(agentless) || members[0] != agentless[0] || members[1] != agentless[1] {
		t.Fatalf("revision 2 lost agentless members: got %v, want %v", members, agentless)
	}
	var digest []byte
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT membership_digest FROM device_group_revisions WHERE group_id=$1 AND revision=2`, fixture.groupID).Scan(&digest); err != nil {
		t.Fatal(err)
	}
	if want := independentMembershipDigest([]uuid.UUID{endpointID}, agentless); !bytes.Equal(digest, want) {
		t.Fatalf("revision 2 digest = %x, want %x", digest, want)
	}
	var priorMembers int
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_group_enrolment_memberships WHERE group_id=$1 AND revision=1`, fixture.groupID).Scan(&priorMembers); err != nil || priorMembers != len(agentless) {
		t.Fatalf("revision 1 agentless members = %d, %v; history must be untouched", priorMembers, err)
	}
}

func TestPreauthorizedCompletionKeepsEndpointOnlyGroupDigestByteIdentical(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fixture, endpointID := completePreauthorizedEnrollmentIntoFixtureGroup(t, nil)
	var digest []byte
	var enrolmentRows int
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT membership_digest,(SELECT count(*) FROM device_group_enrolment_memberships WHERE group_id=$1) FROM device_group_revisions WHERE group_id=$1 AND revision=2`, fixture.groupID).Scan(&digest, &enrolmentRows); err != nil {
		t.Fatal(err)
	}
	if enrolmentRows != 0 {
		t.Fatalf("a static group gained %d agentless rows", enrolmentRows)
	}
	legacy := sha256.New()
	legacy.Write([]byte("brewmdm.device-group-membership/v1\x00" + endpointID.String() + "\x00"))
	if !bytes.Equal(digest, legacy.Sum(nil)) {
		t.Fatalf("endpoint-only digest = %x, want the historical %x", digest, legacy.Sum(nil))
	}
}

func TestPreauthorizedCompletionKeepsMDMMembersOfAStaticGroup(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var enrolmentID uuid.UUID
	fixture, endpointID := completePreauthorizedEnrollmentIntoFixtureGroup(t, func(fixture *preauthorizedEnrollmentFixture) {
		enrolmentID = seedAgentlessEnrolment(ctx, t, fixture)
		if _, err := fixture.harness.MigrationPool().Exec(ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES ($1,1,$2)`, fixture.groupID, enrolmentID); err != nil {
			t.Fatalf("seed static MDM member: %v", err)
		}
		if _, err := fixture.harness.MigrationPool().Exec(ctx, `UPDATE device_group_revisions SET membership_digest=$2 WHERE group_id=$1 AND revision=1`, fixture.groupID, independentMembershipDigest(nil, []uuid.UUID{enrolmentID})); err != nil {
			t.Fatalf("seed static revision digest: %v", err)
		}
	})
	var digest []byte
	var carried uuid.UUID
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT revision.membership_digest,member.enrolment_id FROM device_group_revisions revision JOIN device_group_enrolment_memberships member ON member.group_id=revision.group_id AND member.revision=revision.revision WHERE revision.group_id=$1 AND revision.revision=2`, fixture.groupID).Scan(&digest, &carried); err != nil {
		t.Fatalf("static member missing from revision 2: %v", err)
	}
	if carried != enrolmentID || !bytes.Equal(digest, independentMembershipDigest([]uuid.UUID{endpointID}, []uuid.UUID{enrolmentID})) {
		t.Fatalf("static group carried %s, want %s; digest %x", carried, enrolmentID, digest)
	}
}

func TestGroupMembershipDigestFrozenForEndpointOnlyRevisions(t *testing.T) {
	endpointID := uuid.MustParse("00000000-0000-4000-8000-000000000001")
	enrolmentID := uuid.MustParse("00000000-0000-4000-8000-000000000002")
	// Frozen from sha256("brewmdm.device-group-membership/v1\x00" + id + "\x00"), the digest
	// every revision had before agentless members existed. Completion writes through this function.
	const historical = "3235a549ac396c6fdbc4abd2cce0059d47f018c890be69ff28db39473fb9cb17"
	if got := hex.EncodeToString(groups.MembershipDigest([]uuid.UUID{endpointID}, nil)); got != historical {
		t.Fatalf("endpoint-only digest = %s, want the frozen %s", got, historical)
	}
	with := groups.MembershipDigest([]uuid.UUID{endpointID}, []uuid.UUID{enrolmentID})
	if hex.EncodeToString(with) == historical || !bytes.Equal(with, independentMembershipDigest([]uuid.UUID{endpointID}, []uuid.UUID{enrolmentID})) {
		t.Fatalf("agentless digest = %x does not match the documented format", with)
	}
}
