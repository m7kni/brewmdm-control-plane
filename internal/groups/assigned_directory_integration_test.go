package groups

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceassignment"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/scim"
)

func TestAssignedDirectoryRulesPublishOnlyOrdinaryRosters(t *testing.T) {
	t.Parallel()
	f, service, _ := startInventory(t)
	owner := seedFreshOwner(f.ctx, t, f.h)
	// The connection the Owner signed in on; there is only ever one active.
	const issuer = "https://issuer.testdb.invalid"
	const groupFact = "assigned_directory_group"
	const departmentFact = "assigned_directory_department"
	const titleFact = "assigned_directory_title"
	credential := uuid.NewString()
	f.exec(`INSERT INTO scim_bearer_credentials (id,token_digest,state,created_at) VALUES ($1,sha256('directory-test'),'active',clock_timestamp())`, credential)
	directory, err := scim.NewService(f.h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	actor := scim.Actor{CredentialID: credential}
	department, title := "Engineering", "Build engineer"
	user, err := directory.UpsertUser(f.ctx, actor, scim.User{ExternalID: "fixture-user", UserName: "fixture-user@example.test", Active: true, Department: &department, Title: &title})
	if err != nil {
		t.Fatal(err)
	}
	push := func(label string, members ...string) {
		t.Helper()
		if _, err := directory.ReplaceGroup(f.ctx, actor, scim.Group{ID: "fixture-group", DisplayName: label, Members: members}); err != nil {
			t.Fatal(err)
		}
	}
	push("Engineering", user.ID)
	var groupPush time.Time
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT updated_at FROM scim_groups WHERE external_group_id='fixture-group'`).Scan(&groupPush); err != nil {
		t.Fatal(err)
	}
	readChoice := func(label string) string {
		t.Helper()
		options, err := service.RuleOptions(f.ctx, owner.UserID, owner.ID, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, option := range options {
			if option.Fact == groupFact && len(option.Choices) == 1 && option.Choices[0].Label == label {
				return option.Choices[0].Value
			}
		}
		t.Fatalf("SCIM group %q not offered by the rule editor", label)
		return ""
	}
	key := readChoice("Engineering")
	endpoint := seedGroupEndpoint(f.ctx, t, f.h, owner.UserID, "Assigned Mac")
	legacy := seedGroupEndpoint(f.ctx, t, f.h, owner.UserID, "Historical Mac")
	assign, err := deviceassignment.NewService(f.h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	if result, err := assign.Assign(f.ctx, deviceassignment.Input{DeviceID: endpoint, Source: deviceassignment.SourceManual, ActorUserID: owner.UserID, UserName: user.UserName}); err != nil || result.Outcome != deviceassignment.OutcomeRecorded {
		t.Fatalf("assign = %#v, %v", result, err)
	}
	// A pre-pin link is not guessed, even with an issuer and subject that
	// happen to exist now. Native assignment uses the same exact SCIM identity.
	f.exec(`INSERT INTO device_directory_assignments(id,device_id,kind,provider,subject_id,source,verified,assigned_by_user_id,started_at)
		VALUES (gen_random_uuid(),$1,'user',$2,$3,'manual',true,$4,clock_timestamp())`, legacy, issuer, user.ExternalID, owner.UserID)
	native := newAgentlessFixture(f.ctx, t, f.h).device("ios", "iPhone", "iOS").enrolment
	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if _, _, err := deviceassignment.SetNativeManualTx(f.ctx, tx, native, uuid.MustParse(owner.UserID), user.UserName, false, false, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	create := func(name string) string {
		t.Helper()
		out, err := service.Create(f.ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: name, IdempotencyDigest: testDigest(name), RequestFingerprint: testDigest(name + " body")})
		if err != nil {
			t.Fatal(err)
		}
		return out.Group.ID
	}
	set := func(id string, rule Rule) {
		t.Helper()
		if err := service.SetRule(f.ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: id, Rule: rule}); err != nil {
			t.Fatal(err)
		}
	}
	evaluate := func(id string, members bool) {
		t.Helper()
		r, changed, err := service.Evaluate(f.ctx, EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: id, TriggerKind: "on-demand"})
		if err != nil || !changed {
			t.Fatalf("evaluate %s = changed %t, %v", id, changed, err)
		}
		if members && (!slices.Equal(r.EndpointIDs, []string{endpoint}) || !slices.Equal(r.AgentlessEnrolmentIDs, []string{native.String()})) ||
			!members && (len(r.EndpointIDs) != 0 || len(r.AgentlessEnrolmentIDs) != 0) {
			t.Fatalf("evaluate %s = endpoints %v, native %v, want members %t", id, r.EndpointIDs, r.AgentlessEnrolmentIDs, members)
		}
		assertPublishedRosterEligibility(t, f, id, false)
	}
	source, dependent := create("Directory devices"), create("Directory dependency")
	member := predicateRule(groupFact, "present", key)
	rule := Rule{All: []Rule{member, predicateRule(departmentFact, "equals", department), predicateRule(titleFact, "contains", "engineer")}}
	set(source, rule)
	set(dependent, predicateRule("device_group", "present", source))
	scoped := seedGroupSession(f.ctx, t, f.h, "operator")
	f.exec(`UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, scoped.UserID, owner.UserID)
	f.exec(`INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$2 FROM access_assignments WHERE user_id=$1`, scoped.UserID, source)
	if _, _, err := service.Evaluate(f.ctx, EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: source, TriggerKind: "on-demand"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("publication into an existing device scope = %v, want conflict", err)
	}
	assertPublishedRosterEligibility(t, f, source, true)
	f.exec(`WITH cleared AS (UPDATE access_assignments SET limited=false,set_by_user_id=NULL,set_at=NULL WHERE user_id=$1 RETURNING id)
		DELETE FROM access_assignment_groups USING cleared WHERE assignment_id=cleared.id`, scoped.UserID)
	evaluate(source, true)
	evaluate(dependent, true)
	wantOps := map[string]string{groupFact: "present", departmentFact: "equals", titleFact: "contains"}
	checkDetail := func(userID, sessionID string, want bool) {
		t.Helper()
		detail, err := service.Read(f.ctx, userID, sessionID, source)
		if err != nil {
			t.Fatal(err)
		}
		// Decode the actual response shape so the test can be replayed on the base.
		encoded, err := json.Marshal(detail)
		if err != nil {
			t.Fatal(err)
		}
		var result struct {
			DirectoryMembers []struct {
				ID, Kind string
				Terms    []struct {
					Fact, Op, Expected, Verdict string
					ObservedAt                  *time.Time
				}
			}
		}
		if err := json.Unmarshal(encoded, &result); err != nil {
			t.Fatal(err)
		}
		if !want {
			if len(result.DirectoryMembers) != 0 {
				t.Fatal("directory data disclosed without metadata read")
			}
			return
		}
		if len(result.DirectoryMembers) != 2 {
			t.Fatalf("member evidence = %#v", result.DirectoryMembers)
		}
		for _, row := range result.DirectoryMembers {
			matchesMember := (row.Kind == "endpoint" && row.ID == endpoint) || (row.Kind == "mdm" && row.ID == native.String())
			if !matchesMember || len(row.Terms) != 3 {
				t.Fatalf("unexpected member evidence: %#v", row)
			}
			for _, term := range row.Terms {
				if wantOp, known := wantOps[term.Fact]; !known || term.Op != wantOp {
					t.Fatalf("evidence op for %q = %q, want %q", term.Fact, term.Op, wantOp)
				}
				if term.Verdict != "true" || term.ObservedAt == nil || (term.Fact == groupFact && (term.Expected != "Engineering" || !term.ObservedAt.Equal(groupPush))) {
					t.Fatalf("evidence = %#v", term)
				}
			}
		}
	}
	checkDetail(owner.UserID, owner.ID, true)
	reader := f.customRole(authz.DeviceGroupsRead, authz.FleetRead)
	checkDetail(reader.UserID, reader.ID, false)
	if _, err := service.ReadRule(f.ctx, reader.UserID, reader.ID, source); !errors.Is(err, ErrForbidden) {
		t.Fatalf("rule read without metadata = %v", err)
	}
	secrets := newSecretTargetService(t, f.h)
	if _, err := secrets.Set(f.ctx, owner, endpointsecret.SetInput{DisplayName: "Directory-derived target", EnvironmentVariableName: "DIRECTORY_TEST", Value: "fixture-value", Targets: endpointsecret.Target{GroupIDs: []string{dependent}}}); !errors.Is(err, endpointsecret.ErrForbidden) {
		t.Fatalf("protected target accepts directory-dependent roster: %v", err)
	}
	if _, ready, err := PreviewVerdictsTx(f.ctx, f.harnessTx(t), Rule{Any: []Rule{member, predicateRule("platform", "equals", "macos")}}, time.Now()); err != nil || ready {
		t.Fatalf("unfenced live preview ready=%t err=%v", ready, err)
	}
	push("Renamed Engineering", user.ID)
	if got := readChoice("Renamed Engineering"); got != key {
		t.Fatalf("group key changed on rename: %s != %s", got, key)
	}
	if err := directory.DeactivateUser(f.ctx, actor, user.ID); err != nil {
		t.Fatal(err)
	}
	evaluate(source, false)
	evaluate(dependent, false)
}

func (f inventoryFixture) harnessTx(t *testing.T) pgx.Tx {
	t.Helper()
	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(f.ctx) })
	return tx
}
