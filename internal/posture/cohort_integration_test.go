package posture

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
)

// group seeds a device group whose current revision is the last of revisions;
// each revision lists its agentless enrolment members.
func (p postureHarness) group(name string, revisions ...[]uuid.UUID) uuid.UUID {
	p.t.Helper()
	ctx := context.Background()
	id := uuid.New()
	tx, err := p.h.ApplicationPool().Begin(ctx)
	if err != nil {
		p.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,0,$3,clock_timestamp(),clock_timestamp())`, id, name, p.owner.UserID); err != nil {
		p.t.Fatal(err)
	}
	for index, members := range revisions {
		revision := index + 1
		digest := sha256.Sum256([]byte(name + string(rune('a'+index))))
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,previous_revision) VALUES($1,$2,$3,$4,$5,clock_timestamp(),NULLIF($2::bigint-1,0))`, id, revision, name, digest[:], p.owner.UserID); err != nil {
			p.t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `SELECT end_device_group_memberships($1,$2,NULL,NULL)`, id, revision); err != nil {
			p.t.Fatal(err)
		}
		for _, member := range members {
			if _, err := tx.Exec(ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,$2,$3)`, id, revision, member); err != nil {
				p.t.Fatal(err)
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE device_groups SET current_revision=$2 WHERE id=$1`, id, revision); err != nil {
			p.t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		p.t.Fatal(err)
	}
	return id
}

// revise appends a revision to a group and makes it current; endpoints are
// agent endpoint members, enrolments agentless ones.
func (p postureHarness) revise(group uuid.UUID, enrolments, endpoints []uuid.UUID) int64 {
	p.t.Helper()
	ctx := context.Background()
	tx, err := p.h.ApplicationPool().Begin(ctx)
	if err != nil {
		p.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var revision int64
	if err := tx.QueryRow(ctx, `SELECT current_revision + 1 FROM device_groups WHERE id = $1`, group).Scan(&revision); err != nil {
		p.t.Fatal(err)
	}
	digest := sha256.Sum256(fmt.Appendf(nil, "%s-%d", group, revision))
	if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,previous_revision) SELECT id,$2,name,$3,$4,clock_timestamp(),current_revision FROM device_groups WHERE id=$1`, group, revision, digest[:], p.owner.UserID); err != nil {
		p.t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT end_device_group_memberships($1,$2,NULL,NULL)`, group, revision); err != nil {
		p.t.Fatal(err)
	}
	for _, member := range enrolments {
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,$2,$3)`, group, revision, member); err != nil {
			p.t.Fatal(err)
		}
	}
	for _, member := range endpoints {
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,$2,$3)`, group, revision, member); err != nil {
			p.t.Fatal(err)
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE device_groups SET current_revision=$2 WHERE id=$1`, group, revision); err != nil {
		p.t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		p.t.Fatal(err)
	}
	return revision
}

// endpoint seeds an active agent endpoint and correlates it to the enrolment's
// device channel with status (verified, high or conflict).
func (p postureHarness) endpoint(enrolment uuid.UUID, status string) uuid.UUID {
	p.t.Helper()
	id := uuid.New()
	p.exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,$3,'production','active',$2,clock_timestamp(),'macos','/opt/homebrew')`, id, uuid.MustParse(p.owner.UserID), "agent-"+id.String())
	p.correlate(enrolment, id, status)
	return id
}

func (p postureHarness) correlate(enrolment, endpoint uuid.UUID, status string) {
	p.t.Helper()
	confidence := map[string]string{"verified": "verified", "high": "high"}[status]
	p.exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
 SELECT gen_random_uuid(),device_channel_id,$2,$3,$4,'{}'::jsonb,sha256(convert_to($5,'UTF8')),clock_timestamp() FROM mdm_enrolments WHERE id=$1`, enrolment, endpoint, status, confidence, endpoint.String())
}

// A cohort exception sets one rule aside for each member of a device group's
// current revision, and for nobody else; it is Owner-only, bounded, audited,
// one-way and expires.
func TestPostureCohortExceptionsCoverCurrentMembersOnlyAndAreAuditedAndOneWay(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	server := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour, factAge: time.Hour, facts: goodMacFacts("false")})
	former := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour, factAge: time.Hour, facts: goodMacFacts("false")})
	laptop := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour, factAge: time.Hour, facts: goodMacFacts("false")})
	phone := p.device(deviceSeed{platform: "ios", family: "iPhone", lastSeen: time.Hour})
	// former was a member of an earlier revision only.
	servers := p.group("Servers", []uuid.UUID{server, former}, []uuid.UUID{server, phone})
	now := time.Now().UTC().Truncate(time.Second)
	request := CohortGrantRequest{GroupID: servers.String(), GroupRevision: 2, PolicyID: "macos", RuleID: "storage-encryption", ExpiresAt: now.Add(30 * 24 * time.Hour)}

	if _, err := p.service.GrantCohort(ctx, p.reader, request); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a non-Owner cohort grant = %v, want forbidden", err)
	}
	for name, bad := range map[string]CohortGrantRequest{
		"unknown policy":    {GroupID: servers.String(), GroupRevision: 2, PolicyID: "windows", RuleID: "storage-encryption", ExpiresAt: request.ExpiresAt},
		"foreign rule":      {GroupID: servers.String(), GroupRevision: 2, PolicyID: "macos", RuleID: "passcode-required", ExpiresAt: request.ExpiresAt},
		"past expiry":       {GroupID: servers.String(), GroupRevision: 2, PolicyID: "macos", RuleID: "storage-encryption", ExpiresAt: now.Add(-time.Minute)},
		"beyond maximum":    {GroupID: servers.String(), GroupRevision: 2, PolicyID: "macos", RuleID: "storage-encryption", ExpiresAt: now.Add(p.service.limits.ExceptionMaximum + time.Hour)},
		"fractional expiry": {GroupID: servers.String(), GroupRevision: 2, PolicyID: "macos", RuleID: "storage-encryption", ExpiresAt: request.ExpiresAt.Add(time.Millisecond)},
		"bad group":         {GroupID: "servers", GroupRevision: 2, PolicyID: "macos", RuleID: "storage-encryption", ExpiresAt: request.ExpiresAt},
	} {
		if _, err := p.service.GrantCohort(ctx, p.owner, bad); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s cohort grant = %v, want invalid", name, err)
		}
	}
	if _, err := p.service.GrantCohort(ctx, p.owner, CohortGrantRequest{GroupID: uuid.NewString(), GroupRevision: 1, PolicyID: "macos", RuleID: "storage-encryption", ExpiresAt: request.ExpiresAt}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a cohort grant on a missing group = %v, want not found", err)
	}
	if n := p.count(`SELECT count(*) FROM posture_cohort_exceptions`) + p.count(`SELECT count(*) FROM audit_events WHERE event_type LIKE 'posture.exception.%'`); n != 0 {
		t.Fatalf("refused grants left %d rows", n)
	}

	granted, err := p.service.GrantCohort(ctx, p.owner, request)
	if err != nil || granted.State != "active" || granted.GroupID != servers.String() || granted.GroupName != "Servers" || granted.PolicyID != "macos" || !granted.ExpiresAt.Equal(request.ExpiresAt) || granted.GrantedBy != p.owner.UserID {
		t.Fatalf("cohort grant = %+v, %v", granted, err)
	}
	if _, err := p.service.GrantCohort(ctx, p.owner, request); !errors.Is(err, ErrConflict) {
		t.Fatalf("a second live cohort grant = %v, want conflict", err)
	}
	var data string
	if err := p.h.MigrationPool().QueryRow(ctx, `SELECT data::text FROM audit_events WHERE event_type='posture.exception.granted' AND actor_user_id=$1 AND subject_id=$2`, p.owner.UserID, servers).Scan(&data); err != nil {
		t.Fatal(err)
	}
	if want := `{"scope": "cohort", "ruleId": "storage-encryption", "policyId": "macos", "expiresAt": "` + request.ExpiresAt.Format("2006-01-02T15:04:05Z") + `", "exceptionId": "` + granted.ID + `", "schemaVersion": 1}`; data != want {
		t.Fatalf("grant audit = %s, want %s", data, want)
	}

	view, err := p.service.Fleet(ctx, p.reader)
	if err != nil {
		t.Fatal(err)
	}
	rule := ruleOf(t, fleetDevice(t, view, server), "storage-encryption")
	if rule.State != RuleExcepted || rule.Exception == nil || rule.Exception.ID != granted.ID || rule.Exception.Scope != ScopeCohort || rule.Exception.GroupID == nil || *rule.Exception.GroupID != servers.String() {
		t.Fatalf("member rule = %+v", rule)
	}
	if len(rule.Evidence) != 1 || rule.Evidence[0].Observed == nil || *rule.Evidence[0].Observed {
		t.Fatalf("a cohort exception hid the observed state: %+v", rule.Evidence)
	}
	for _, outsider := range []uuid.UUID{former, laptop} {
		if got := ruleOf(t, fleetDevice(t, view, outsider), "storage-encryption"); got.State != RuleNonCompliant || got.Exception != nil {
			t.Fatalf("non-member %s rule = %+v", outsider, got)
		}
	}
	// The iPhone is a member, but the exception names the macOS policy.
	for _, got := range fleetDevice(t, view, phone).Verdict.Rules {
		if got.Exception != nil {
			t.Fatalf("a macOS cohort exception applied to an iPhone rule: %+v", got)
		}
	}
	if len(view.CohortExceptions) != 1 || view.CohortExceptions[0].ID != granted.ID || view.CohortExceptions[0].State != "active" {
		t.Fatalf("cohort history = %+v", view.CohortExceptions)
	}

	if _, err := p.service.RevokeCohort(ctx, p.reader, granted.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a non-Owner cohort revoke = %v, want forbidden", err)
	}
	if _, err := p.service.RevokeCohort(ctx, p.owner, uuid.NewString()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoking a missing cohort exception = %v, want not found", err)
	}
	revoked, err := p.service.RevokeCohort(ctx, p.owner, granted.ID)
	if err != nil || revoked.State != "revoked" || revoked.RevokedBy == nil || *revoked.RevokedBy != p.owner.UserID || revoked.GroupID != servers.String() {
		t.Fatalf("cohort revoke = %+v, %v", revoked, err)
	}
	if _, err := p.service.RevokeCohort(ctx, p.owner, granted.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("a second revoke = %v, want conflict", err)
	}
	if err := p.h.MigrationPool().QueryRow(ctx, `SELECT data::text FROM audit_events WHERE event_type='posture.exception.revoked' AND subject_id=$1`, servers).Scan(&data); err != nil {
		t.Fatal(err)
	}
	if want := `{"scope": "cohort", "ruleId": "storage-encryption", "policyId": "macos", "exceptionId": "` + granted.ID + `", "schemaVersion": 1}`; data != want {
		t.Fatalf("revoke audit = %s, want %s", data, want)
	}
	view, err = p.service.Fleet(ctx, p.reader)
	if err != nil {
		t.Fatal(err)
	}
	if got := ruleOf(t, fleetDevice(t, view, server), "storage-encryption"); got.State != RuleNonCompliant || got.Exception != nil {
		t.Fatalf("a revoked cohort exception still applies: %+v", got)
	}

	// A new grant after revocation is allowed; once it expires it no longer
	// applies and reads as expired.
	again, err := p.service.GrantCohort(ctx, p.owner, request)
	if err != nil {
		t.Fatal(err)
	}
	p.exec(`ALTER TABLE posture_cohort_exceptions DISABLE TRIGGER posture_cohort_exceptions_revoke_once`)
	p.exec(`UPDATE posture_cohort_exceptions SET granted_at = clock_timestamp() - interval '2 days', expires_at = clock_timestamp() - interval '1 second' WHERE id=$1`, uuid.MustParse(again.ID))
	p.exec(`ALTER TABLE posture_cohort_exceptions ENABLE TRIGGER posture_cohort_exceptions_revoke_once`)
	view, err = p.service.Fleet(ctx, p.reader)
	if err != nil {
		t.Fatal(err)
	}
	if got := ruleOf(t, fleetDevice(t, view, server), "storage-encryption"); got.State != RuleNonCompliant || got.Exception != nil {
		t.Fatalf("an expired cohort exception still applies: %+v", got)
	}
	// Newest grant first: the expired one was backdated before the revoked one.
	if len(view.CohortExceptions) != 2 || view.CohortExceptions[0].ID != granted.ID || view.CohortExceptions[0].State != "revoked" || view.CohortExceptions[1].ID != again.ID || view.CohortExceptions[1].State != "expired" {
		t.Fatalf("cohort history = %+v", view.CohortExceptions)
	}
	if _, err := p.service.RevokeCohort(ctx, p.owner, again.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("revoking an expired cohort exception = %v, want conflict", err)
	}
	// The database refuses a second revocation and any other column change.
	if _, err := p.h.ApplicationPool().Exec(ctx, `UPDATE posture_cohort_exceptions SET revoked_by=$2, revoked_at=clock_timestamp() WHERE id=$1`, uuid.MustParse(granted.ID), p.owner.UserID); err == nil {
		t.Fatal("a revoked cohort exception was revoked again")
	}
	if _, err := p.h.ApplicationPool().Exec(ctx, `UPDATE posture_cohort_exceptions SET expires_at=clock_timestamp() WHERE id=$1`, uuid.MustParse(again.ID)); err == nil {
		t.Fatal("the application role changed a cohort exception's expiry")
	}
}

// The audit check refuses a cohort-shaped fact with any other scope or key.
func TestPostureExceptionAuditCheckAdmitsOnlyTheClosedCohortScope(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	exception := uuid.NewString()
	insert := func(data string) error {
		_, err := p.h.ApplicationPool().Exec(ctx, `INSERT INTO audit_events(id,event_type,actor_user_id,subject_id,data,occurred_at) VALUES($1,'posture.exception.revoked',$2,$3,$4::jsonb,clock_timestamp())`, uuid.New(), p.owner.UserID, uuid.New(), data)
		return err
	}
	// The control: the closed cohort shape and the unchanged device shape are admitted.
	for _, data := range []string{
		`{"schemaVersion":1,"scope":"cohort","exceptionId":"` + exception + `","policyId":"macos","ruleId":"firewall"}`,
		`{"schemaVersion":1,"exceptionId":"` + exception + `","policyId":"macos","ruleId":"firewall"}`,
	} {
		if err := insert(data); err != nil {
			t.Fatalf("the audit check refused %s: %v", data, err)
		}
	}
	for name, data := range map[string]string{
		"other scope": `{"schemaVersion":1,"scope":"fleet","exceptionId":"` + exception + `","policyId":"macos","ruleId":"firewall"}`,
		"extra key":   `{"schemaVersion":1,"scope":"cohort","note":"x","exceptionId":"` + exception + `","policyId":"macos","ruleId":"firewall"}`,
	} {
		if err := insert(data); err == nil {
			t.Errorf("%s: the audit check admitted %s", name, data)
		}
	}
}

// A cohort exception is pinned to the group revision current at grant. A later
// revision ends its effect (the console says the group changed); a dynamic
// group is refused; only verified agent correlations, one channel per agent,
// count as membership.
func TestPostureCohortExceptionIsPinnedToItsGroupRevisionAndVerifiedMembers(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	mac := func() uuid.UUID {
		return p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Hour, factAge: time.Hour, facts: goodMacFacts("false")})
	}
	agentless, verified, high, shared, sharedOther, later := mac(), mac(), mac(), mac(), mac(), mac()
	verifiedAgent := p.endpoint(verified, "verified")
	highAgent := p.endpoint(high, "high")
	// One agent correlated to two channels proves neither.
	sharedAgent := p.endpoint(shared, "verified")
	p.correlate(sharedOther, sharedAgent, "high")
	servers := p.group("Servers", nil)
	pinned := p.revise(servers, []uuid.UUID{agentless, verified}, []uuid.UUID{verifiedAgent, highAgent, sharedAgent})
	// Verified occurs both directly and via its agent, but counts once. High
	// and ambiguous correlations do not contribute to the coverage count.
	preview, err := p.service.PreviewCohort(ctx, p.owner, servers.String())
	if err != nil || preview.GroupRevision != pinned || preview.MemberCount != 2 {
		t.Fatalf("initial grant preview = %+v, %v", preview, err)
	}
	expires := time.Now().UTC().Add(30 * 24 * time.Hour).Truncate(time.Second)
	request := CohortGrantRequest{GroupID: servers.String(), GroupRevision: pinned, PolicyID: "macos", RuleID: "storage-encryption", ExpiresAt: expires}
	granted, err := p.service.GrantCohort(ctx, p.owner, request)
	if err != nil || granted.GroupRevision != pinned || granted.GroupChanged {
		t.Fatalf("grant = %+v, %v", granted, err)
	}
	excepted := func(view FleetView, enrolment uuid.UUID) bool {
		return ruleOf(t, fleetDevice(t, view, enrolment), "storage-encryption").State == RuleExcepted
	}
	view, err := p.service.Fleet(ctx, p.reader)
	if err != nil {
		t.Fatal(err)
	}
	for enrolment, want := range map[uuid.UUID]bool{agentless: true, verified: true, high: false, shared: false, sharedOther: false, later: false} {
		if got := excepted(view, enrolment); got != want {
			t.Errorf("%s excepted = %v, want %v", enrolment, got, want)
		}
	}

	// A later revision ends the exception's effect, even for devices still in
	// the group, and the history says the group changed.
	current := p.revise(servers, []uuid.UUID{agentless, later}, []uuid.UUID{verifiedAgent})
	view, err = p.service.Fleet(ctx, p.reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, enrolment := range []uuid.UUID{agentless, verified, later} {
		if excepted(view, enrolment) {
			t.Fatalf("%s is still excepted after the group changed", enrolment)
		}
	}
	if len(view.CohortExceptions) != 1 || !view.CohortExceptions[0].GroupChanged || view.CohortExceptions[0].State != "active" || view.CohortExceptions[0].GroupRevision != pinned {
		t.Fatalf("history after the change = %+v", view.CohortExceptions)
	}
	// A stale preview must not silently grant coverage to the added device.
	if _, err := p.service.GrantCohort(ctx, p.owner, request); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale revision grant = %v, want conflict", err)
	}
	preview, err = p.service.PreviewCohort(ctx, p.owner, servers.String())
	if err != nil || preview.GroupRevision != current || preview.MemberCount != 3 {
		t.Fatalf("re-grant preview = %+v, %v", preview, err)
	}
	// The stale exception does not block an explicitly reviewed re-grant.
	request.GroupRevision = preview.GroupRevision
	again, err := p.service.GrantCohort(ctx, p.owner, request)
	if err != nil || again.GroupRevision != current {
		t.Fatalf("re-grant = %+v, %v", again, err)
	}
	if _, err := p.service.GrantCohort(ctx, p.owner, request); !errors.Is(err, ErrConflict) {
		t.Fatalf("a second live grant on the same revision = %v, want conflict", err)
	}
	view, err = p.service.Fleet(ctx, p.reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, enrolment := range []uuid.UUID{agentless, later, verified} {
		if !excepted(view, enrolment) {
			t.Fatalf("%s is not excepted by the re-grant", enrolment)
		}
	}

	// A group that becomes dynamic ends every exception on it, and a dynamic
	// group is refused at grant with the closed conflict.
	p.exec(`INSERT INTO device_group_rules(group_id,rule,created_by_user_id,created_at,updated_at) VALUES($1,'{"all":[]}'::jsonb,$2,clock_timestamp(),clock_timestamp())`, servers, uuid.MustParse(p.owner.UserID))
	view, err = p.service.Fleet(ctx, p.reader)
	if err != nil {
		t.Fatal(err)
	}
	if excepted(view, agentless) {
		t.Fatal("an exception on a group that became dynamic still applies")
	}
	if _, err := p.service.GrantCohort(ctx, p.owner, CohortGrantRequest{GroupID: servers.String(), GroupRevision: current, PolicyID: "macos", RuleID: "firewall", ExpiresAt: expires}); !errors.Is(err, ErrCohortGroupNotStatic) || !errors.Is(err, ErrConflict) {
		t.Fatalf("a grant on a dynamic group = %v, want the closed not-static conflict", err)
	}
}
