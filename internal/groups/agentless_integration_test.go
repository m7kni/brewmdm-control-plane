package groups

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"sort"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// agentlessFixture seeds MDM device-channel enrolments with real typed status
// reports through the declarative engine. Device records are synthetic.
type agentlessFixture struct {
	ctx    context.Context
	t      *testing.T
	h      *testdb.Harness
	engine *declarative.PostgresEngine
}

type agentlessDevice struct {
	enrolment uuid.UUID
	channel   string
	signer    []byte
}

func newAgentlessFixture(ctx context.Context, t *testing.T, h *testdb.Harness) *agentlessFixture {
	return &agentlessFixture{ctx: ctx, t: t, h: h, engine: declarative.NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)}
}

func (f *agentlessFixture) device(platform, family, system string) agentlessDevice {
	f.t.Helper()
	d := agentlessDevice{enrolment: uuid.New(), channel: "agentless-" + uuid.NewString()}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,$2,$3,$4,'26.0',gen_random_uuid())`, d.channel, platform, family, system); err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,true,'com.example.test','magic','aa',1)`, d.enrolment, d.channel); err != nil {
		f.t.Fatal(err)
	}
	if err := f.engine.Enable(f.ctx, d.enrolment, "agentless-group-test"); err != nil {
		f.t.Fatal(err)
	}
	d.signer = seedCanonicalStatusSigner(f.ctx, f.t, f.h, d.channel)
	return d
}

func (f *agentlessFixture) report(d agentlessDevice, raw string) {
	f.t.Helper()
	if _, err := f.engine.Serve(f.ctx, declarative.Request{EnrolmentID: d.enrolment, Channel: mdmboundary.EnrolmentChannel{NormalisedID: d.channel, DeviceChannelID: d.channel, Type: "device"}, SignerCertificateDER: d.signer, Endpoint: "status", Data: []byte(raw)}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *agentlessFixture) osVersion(d agentlessDevice, version string) {
	f.t.Helper()
	f.report(d, `{"StatusItems":{"device.operating-system.version":"`+version+`"},"Errors":[]}`)
}

func (f *agentlessFixture) correlate(d agentlessDevice, status string, endpoint *string) {
	f.t.Helper()
	evidence, err := json.Marshal(deviceread.CorrelationEvidence{Basis: "complete-current-tuple", Tuple: "complete"})
	if err != nil {
		f.t.Fatal(err)
	}
	digest := sha256.Sum256(evidence)
	confidence := status
	if status == "conflict" || status == "uncorrelated" {
		confidence = "none"
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,$4,$5,$6::jsonb,$7,clock_timestamp())`, uuid.New(), d.channel, endpoint, status, confidence, evidence, digest[:]); err != nil {
		f.t.Fatal(err)
	}
}

func sortedStrings(values []string) []string {
	out := append([]string{}, values...)
	sort.Strings(out)
	return out
}

func TestDynamicGroupsSelectAgentlessEnrolmentsWithoutDoubleCountingCorrelatedMacs(t *testing.T) {
	t.Parallel()
	h := startGroupSchema(t)
	ctx := context.Background()
	owner := seedGroupSession(ctx, t, h, "owner")
	service := newGroupService(h)
	f := newAgentlessFixture(ctx, t, h)

	// A Mac with an agent and a verified correlation is one endpoint, not also an enrolment.
	verifiedEndpoint := seedGroupEndpoint(ctx, t, h, owner.UserID, "Verified Mac agent")
	verifiedMac := f.device("macos", "Mac", "macOS")
	f.correlate(verifiedMac, "verified", &verifiedEndpoint)
	f.osVersion(verifiedMac, "26.0")
	highEndpoint := seedGroupEndpoint(ctx, t, h, owner.UserID, "High Mac agent")
	highMac := f.device("macos", "Mac", "macOS")
	f.correlate(highMac, "high", &highEndpoint)
	f.osVersion(highMac, "26.0")
	// Agentless: Macs with an explicit uncorrelated row, with none, and whose agent
	// endpoint was revoked. An iPhone's typed facts hold only its subscription
	// (the passcode items), never an operating-system version, so agentless iPhone
	// selection is proved on the passcode facts in agentless_passcode_integration_test.go.
	plainMac := f.device("macos", "Mac", "macOS")
	f.correlate(plainMac, "uncorrelated", nil)
	f.osVersion(plainMac, "26.0")
	oldMac := f.device("macos", "Mac", "macOS")
	f.osVersion(oldMac, "25.0")
	silentMac := f.device("macos", "Mac", "macOS")
	uncorrelatedMac := f.device("macos", "Mac", "macOS")
	f.osVersion(uncorrelatedMac, "26.0")
	revokedEndpoint := seedGroupEndpoint(ctx, t, h, owner.UserID, "Revoked Mac agent")
	revokedMac := f.device("macos", "Mac", "macOS")
	f.correlate(revokedMac, "verified", &revokedEndpoint)
	f.osVersion(revokedMac, "26.0")
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE managed_endpoints SET status='revoked' WHERE id=$1`, revokedEndpoint); err != nil {
		t.Fatal(err)
	}
	// A conflict cannot stand for the Mac. Its enrolment still reports facts.
	conflictMac := f.device("macos", "Mac", "macOS")
	f.correlate(conflictMac, "conflict", nil)
	f.osVersion(conflictMac, "26.0")

	equals := func(version string) Rule {
		return Rule{Predicate: &Predicate{Fact: "ddm.device.operating-system.version", Op: "equals", Value: version}}
	}
	preview := func(rule Rule) PreviewResult {
		t.Helper()
		result, err := service.Preview(ctx, PreviewInput{UserID: owner.UserID, SessionID: owner.ID, Rule: rule})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	want := func(ids ...uuid.UUID) []string {
		out := []string{}
		for _, id := range ids {
			out = append(out, id.String())
		}
		return sortedStrings(out)
	}

	selected := preview(equals("26.0"))
	if got, expected := sortedStrings(selected.EndpointIDs), sortedStrings([]string{verifiedEndpoint}); !reflect.DeepEqual(got, expected) {
		t.Fatalf("endpoints=%v want=%v", got, expected)
	}
	if got, expected := sortedStrings(selected.AgentlessEnrolmentIDs), want(plainMac.enrolment, uncorrelatedMac.enrolment, revokedMac.enrolment, highMac.enrolment, conflictMac.enrolment); !reflect.DeepEqual(got, expected) {
		t.Fatalf("agentless=%v want=%v (only a confirmed Mac counts as its endpoint)", got, expected)
	}
	// A negated rule selects only a device that reported a different value.
	// A device that reported nothing is unknown.
	negated := Rule{Not: &Rule{Predicate: equals("26.0").Predicate}}
	if got := preview(negated).AgentlessEnrolmentIDs; !reflect.DeepEqual(got, want(oldMac.enrolment)) {
		t.Fatalf("negated agentless=%v want only the device that reported 25.0 (silent=%s)", got, silentMac.enrolment)
	}
	// Agent-only facts still do not exist for an agentless subject. The
	// MDM platform and check-in now have their own positive preview test.
	for _, rule := range []Rule{
		{Predicate: &Predicate{Fact: "enrolment_age", Op: "greater_than_or_equal", Value: "0"}},
		{Predicate: &Predicate{Fact: "installed_package", Op: "absent", Value: "git"}},
	} {
		if got := preview(rule).AgentlessEnrolmentIDs; len(got) != 0 {
			t.Fatalf("agent-derived rule %+v selected agentless %v", rule, got)
		}
	}

	created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Agentless iPhones", IdempotencyDigest: testDigest("agentless-group"), RequestFingerprint: testDigest("agentless-group-request")})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Rule: equals("26.0")}); err != nil {
		t.Fatal(err)
	}
	revision, changed, err := service.Evaluate(ctx, EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, TriggerKind: "on-demand"})
	if err != nil || !changed {
		t.Fatalf("evaluate changed=%v err=%v", changed, err)
	}
	if got := sortedStrings(revision.AgentlessEnrolmentIDs); !reflect.DeepEqual(got, want(plainMac.enrolment, uncorrelatedMac.enrolment, revokedMac.enrolment, highMac.enrolment, conflictMac.enrolment)) {
		t.Fatalf("revision agentless=%v", got)
	}
	if got := sortedStrings(revision.EndpointIDs); !reflect.DeepEqual(got, sortedStrings([]string{verifiedEndpoint})) {
		t.Fatalf("revision endpoints=%v", got)
	}
	again, changed, err := service.Evaluate(ctx, EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, TriggerKind: "on-demand"})
	if err != nil || changed || again.Revision != revision.Revision || again.MembershipDigest != revision.MembershipDigest {
		t.Fatalf("an unchanged membership must not mint a revision: %+v changed=%v err=%v", again, changed, err)
	}
	var evaluated int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT matched_count FROM device_group_rule_evaluations WHERE group_id=$1 ORDER BY evaluated_at DESC LIMIT 1`, created.Group.ID).Scan(&evaluated); err != nil || evaluated != 6 {
		t.Fatalf("matched_count=%d err=%v", evaluated, err)
	}

	// Explicit ignore: endpoint-keyed membership, frozen operation targets and the
	// owner wire shape never carry an enrolment id.
	var endpointRows int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_group_memberships WHERE group_id=$1 AND revision=$2`, created.Group.ID, revision.Revision).Scan(&endpointRows); err != nil || endpointRows != 1 {
		t.Fatalf("endpoint membership rows=%d err=%v", endpointRows, err)
	}
	var frozen FrozenRevision
	if err := store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		var e error
		frozen, e = service.ResolveRevisionTx(ctx, tx, created.Group.ID, revision.Revision)
		return e
	}); err != nil || len(frozen.EndpointIDs) != 1 {
		t.Fatalf("frozen=%+v err=%v", frozen, err)
	}
	for _, wire := range []any{revision, selected} {
		raw, err := json.Marshal(wire)
		if err != nil {
			t.Fatal(err)
		}
		var keys map[string]json.RawMessage
		if err := json.Unmarshal(raw, &keys); err != nil {
			t.Fatal(err)
		}
		for key := range keys {
			if key == "agentlessEnrolmentIds" || key == "AgentlessEnrolmentIDs" {
				t.Fatalf("owner wire shape gained %s", key)
			}
		}
	}

	// A rename (declarative revision of a dynamic group) keeps evaluated members.
	var carried uint64
	if err := store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		next, e := service.ReviseTx(ctx, tx, uuid.MustParse(created.Group.ID), DefinitionTx{ActorUserID: uuid.MustParse(owner.UserID), Name: "Agentless iPhones renamed", EndpointIDs: revision.EndpointIDs})
		carried = next
		return e
	}); err != nil {
		t.Fatal(err)
	}
	renamed, err := service.ReadRevision(ctx, owner.UserID, owner.ID, created.Group.ID, carried)
	if err != nil || !reflect.DeepEqual(sortedStrings(renamed.AgentlessEnrolmentIDs), sortedStrings(revision.AgentlessEnrolmentIDs)) || renamed.MembershipDigest != revision.MembershipDigest {
		t.Fatalf("rename dropped agentless members: %+v err=%v", renamed, err)
	}

	// A device that later reports the value joins; one that stops matching leaves.
	f.osVersion(oldMac, "26.0")
	f.osVersion(plainMac, "27.0")
	updated, changed, err := service.Evaluate(ctx, EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, TriggerKind: "on-demand"})
	if err != nil || !changed || updated.Revision != carried+1 {
		t.Fatalf("evaluate after change: %+v changed=%v err=%v", updated, changed, err)
	}
	if got := sortedStrings(updated.AgentlessEnrolmentIDs); !reflect.DeepEqual(got, want(oldMac.enrolment, uncorrelatedMac.enrolment, revokedMac.enrolment, highMac.enrolment, conflictMac.enrolment)) {
		t.Fatalf("agentless after change=%v", got)
	}
	if updated.MembershipDigest == revision.MembershipDigest {
		t.Fatal("membership digest ignored the agentless change")
	}

	// Declarative deletion removes a group's revisions; the agentless members go with them.
	var held int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_group_enrolment_memberships WHERE group_id=$1`, created.Group.ID).Scan(&held); err != nil || held == 0 {
		t.Fatalf("expected retained agentless members before deletion, got %d err=%v", held, err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `SELECT fleet_config_delete_resource('group',$1)`, created.Group.ID); err != nil {
		t.Fatalf("deleting a group that selected agentless enrolments: %v", err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_group_enrolment_memberships WHERE group_id=$1`, created.Group.ID).Scan(&held); err != nil || held != 0 {
		t.Fatalf("agentless members outlived their group: %d err=%v", held, err)
	}
}

func TestStaticGroupPersistsMixedRosterAndRejectsIneligibleEnrolments(t *testing.T) {
	t.Parallel()
	h := startGroupSchema(t)
	ctx := t.Context()
	owner := seedGroupSession(ctx, t, h, "owner")
	service := newGroupService(h)
	fixture := newAgentlessFixture(ctx, t, h)
	endpoint := seedGroupEndpoint(ctx, t, h, owner.UserID, "Pilot Mac")
	phone := fixture.device("ios", "iPhone", "iOS")
	tablet := fixture.device("ios", "iPad", "iPadOS")
	mac := fixture.device("macos", "Mac", "macOS")
	dual := fixture.device("macos", "Mac", "macOS")
	fixture.correlate(dual, "verified", &endpoint)
	wanted := sortedStrings([]string{phone.enrolment.String(), tablet.enrolment.String(), mac.enrolment.String()})
	input := CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Mixed pilot", EndpointIDs: []string{endpoint}, EnrolmentIDs: wanted, IdempotencyDigest: testDigest("mixed-create"), RequestFingerprint: testDigest("mixed-create-request")}
	created, err := service.Create(ctx, input)
	if err != nil || created.Group.Kind != KindStatic || created.Group.MemberCount != 4 || !slices.Equal(created.Revision.AgentlessEnrolmentIDs, wanted) || !slices.Equal(created.Revision.EndpointIDs, input.EndpointIDs) || created.Revision.CreatedByUserID != owner.UserID {
		t.Fatalf("create static roster: %+v, %v", created, err)
	}
	for _, forbidden := range []string{dual.enrolment.String(), uuid.NewString()} {
		input.IdempotencyDigest = testDigest(forbidden)
		input.Name = "Invalid pilot"
		input.EnrolmentIDs = []string{forbidden}
		if _, err := service.Create(ctx, input); !errors.Is(err, ErrConflict) {
			t.Fatalf("admitted enrolment without an eligible distinct identity: %v", err)
		}
	}
	change := ReviseInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Name: "Renamed pilot", EndpointIDs: []string{endpoint}, IdempotencyDigest: testDigest("mixed-rename"), RequestFingerprint: testDigest("mixed-rename-request")}
	renamed, err := service.ReviseAt(ctx, change, 1)
	if err != nil || !slices.Equal(renamed.Revision.AgentlessEnrolmentIDs, wanted) || renamed.Revision.MembershipDigest != created.Revision.MembershipDigest {
		t.Fatalf("omitted roster did not carry existing enrolments: %+v, %v", renamed, err)
	}
	change.EnrolmentIDs = []string{}
	change.IdempotencyDigest = testDigest("mixed-clear")
	change.RequestFingerprint = testDigest("mixed-clear-request")
	if _, err := service.ReviseAt(ctx, change, 1); !errors.Is(err, ErrStaleRevision) {
		t.Fatalf("stale clear was not refused: %v", err)
	}
	cleared, err := service.ReviseAt(ctx, change, 2)
	if err != nil || len(cleared.Revision.MDMMembers) != 0 || !slices.Equal(cleared.Revision.EndpointIDs, input.EndpointIDs) || cleared.Revision.MembershipDigest == created.Revision.MembershipDigest {
		t.Fatalf("clear static enrolments: %+v, %v", cleared, err)
	}
	replayed, err := service.ReviseAt(ctx, change, 2)
	if err != nil || !replayed.Replayed || replayed.Revision.Revision != cleared.Revision.Revision || replayed.Revision.CreatedByUserID != owner.UserID || len(replayed.Revision.MDMMembers) != 0 {
		t.Fatalf("exact replay did not return the original clear: %+v, %v", replayed, err)
	}
	prior, err := service.ReadRevision(ctx, owner.UserID, owner.ID, created.Group.ID, 1)
	if err != nil || !slices.Equal(prior.AgentlessEnrolmentIDs, wanted) {
		t.Fatalf("historical roster changed: %+v, %v", prior, err)
	}
}

func TestMembershipDigestKeepsHistoricalValueWithoutAgentlessMembers(t *testing.T) {
	t.Parallel()
	endpoint := uuid.MustParse("00000000-0000-4000-8000-000000000001")
	enrolment := uuid.MustParse("00000000-0000-4000-8000-000000000002")
	// Frozen from the digest function before agentless members existed:
	// sha256("brewmdm.device-group-membership/v1\x00" + id + "\x00").
	const historical = "3235a549ac396c6fdbc4abd2cce0059d47f018c890be69ff28db39473fb9cb17"
	if got := hex.EncodeToString(membershipDigest([]uuid.UUID{endpoint})); got != historical {
		t.Fatalf("an endpoint-only revision changed its membership digest: %s", got)
	}
	if got := hex.EncodeToString(membershipDigest([]uuid.UUID{endpoint}, []uuid.UUID{}...)); got != historical {
		t.Fatalf("an empty agentless set changed the digest: %s", got)
	}
	with := membershipDigest([]uuid.UUID{endpoint}, enrolment)
	if hex.EncodeToString(with) == historical {
		t.Fatal("agentless member did not change the digest")
	}
	if reflect.DeepEqual(membershipDigest(nil, enrolment), membershipDigest([]uuid.UUID{enrolment})) {
		t.Fatal("an enrolment id and an endpoint id with the same value must not collide")
	}
}

func TestSerialRosterPrefersEnrolmentUntilConfirmed(t *testing.T) {
	t.Parallel()
	ctx, h := t.Context(), startGroupSchema(t)
	owner := seedGroupSession(ctx, t, h, "owner")
	f := newAgentlessFixture(ctx, t, h)
	inventory := inventoryFixture{ctx, t, h, owner.UserID}
	report := func(name, serial string) string {
		id := seedGroupEndpoint(ctx, t, h, owner.UserID, name)
		inventory.deviceFacts(id, serial, 1, 2)
		return id
	}
	mac := f.device("macos", "Mac", "macOS")
	inventory.exec(`UPDATE mdm_devices SET serial_number='EXAMPLE' WHERE device_channel_id=$1`, mac.channel)
	agent := report("Suggested", "example")
	f.correlate(mac, "high", &agent)
	only := report("Agent only", "ALONE")
	report("First", "DUP")
	report("Second", "dup")
	read := func() SerialRoster {
		t.Helper()
		roster, err := ReadSerialRoster(ctx, h.ApplicationPool(), uuid.Nil, []string{"ALONE", "DUP", "EXAMPLE"})
		if err != nil {
			t.Fatal(err)
		}
		return roster
	}
	if got := read(); !slices.Equal(got.Endpoints, []string{only}) || !slices.Equal(got.Enrolments, []string{mac.enrolment.String()}) || !slices.Equal(got.Ambiguous, []string{"DUP"}) {
		t.Errorf("suggested link selected the wrong members: %+v", got)
	}
	preview, err := newGroupService(h).Preview(ctx, PreviewInput{UserID: owner.UserID, SessionID: owner.ID, Rule: predicateRule("serial_number", "equals", "EXAMPLE")})
	if err != nil || len(preview.EndpointIDs) != 0 || !slices.Equal(preview.AgentlessEnrolmentIDs, []string{mac.enrolment.String()}) {
		t.Errorf("serial rule selected the wrong member: %+v, %v", preview, err)
	}
	inventory.exec(`UPDATE mdm_agent_device_correlations SET status='verified',confidence='verified' WHERE device_channel_id=$1`, mac.channel)
	report("Other report", "EXAMPLE")
	preview, err = newGroupService(h).Preview(ctx, PreviewInput{UserID: owner.UserID, SessionID: owner.ID, Rule: predicateRule("serial_number", "equals", "EXAMPLE")})
	if err != nil || !slices.Equal(preview.EndpointIDs, []string{agent}) || len(preview.AgentlessEnrolmentIDs) != 0 {
		t.Errorf("verified serial rule selected the wrong member: %+v, %v", preview, err)
	}
	if got := read(); !slices.Equal(sortedStrings(got.Endpoints), sortedStrings([]string{agent, only})) || len(got.Enrolments) != 0 || !slices.Equal(got.Ambiguous, []string{"DUP"}) {
		t.Errorf("verified link did not take precedence: %+v", got)
	}
}

func TestDuplicateAgentSerialKeepsPriorMember(t *testing.T) {
	t.Parallel()
	ctx, h := t.Context(), startGroupSchema(t)
	owner := seedGroupSession(ctx, t, h, "owner")
	service := newGroupService(h)
	inventory := inventoryFixture{ctx, t, h, owner.UserID}
	first := seedGroupEndpoint(ctx, t, h, owner.UserID, "First")
	inventory.deviceFacts(first, "ALONE", 1, 2)
	created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Serial", IdempotencyDigest: testDigest("serial"), RequestFingerprint: testDigest("serial body")})
	if err != nil {
		t.Fatal(err)
	}
	group := created.Group.ID
	rule := predicateRule("serial_number", "equals", "ALONE")
	if err := service.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: group, Rule: rule}); err != nil {
		t.Fatal(err)
	}
	evaluate := func() {
		t.Helper()
		result, _, err := service.Evaluate(ctx, EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: group, TriggerKind: "on-demand"})
		if err != nil || !slices.Equal(result.EndpointIDs, []string{first}) {
			t.Errorf("serial group should retain its first member: %+v, %v", result, err)
		}
	}
	evaluate()
	inventory.deviceFacts(seedGroupEndpoint(ctx, t, h, owner.UserID, "Other"), "alone", 1, 2)
	roster, err := ReadSerialRoster(ctx, h.ApplicationPool(), uuid.MustParse(group), []string{"ALONE"})
	if err != nil || !roster.InSync || !slices.Equal(roster.Endpoints, []string{first}) || !slices.Equal(roster.Ambiguous, []string{"ALONE"}) {
		t.Errorf("Git plan should leave the existing member in place: %+v, %v", roster, err)
	}
	evaluate()
	preview, err := service.Preview(ctx, PreviewInput{UserID: owner.UserID, SessionID: owner.ID, Rule: rule})
	if err != nil || len(preview.EndpointIDs) != 0 {
		t.Errorf("a new group should select neither report: %+v, %v", preview, err)
	}
}

func TestBoundSerialDuringUpdateAndCheckout(t *testing.T) {
	t.Parallel()
	ctx, h := t.Context(), startGroupSchema(t)
	owner := seedGroupSession(ctx, t, h, "owner")
	f := newAgentlessFixture(ctx, t, h)
	inventory := inventoryFixture{ctx, t, h, owner.UserID}
	mac := f.device("macos", "Mac", "macOS")
	inventory.exec(`UPDATE mdm_devices SET serial_number='BOUND',model_identifier='Mac15,6', os_version='15.6' WHERE device_channel_id=$1`, mac.channel)
	agent := seedGroupEndpoint(ctx, t, h, owner.UserID, "Bound")
	inventory.deviceFacts(agent, "BOUND", 1, 2)
	activity := func(stale bool) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, `UPDATE managed_endpoints SET
 created_at=now()-interval '90 days',first_authoritative_activity_at=now()-interval '89 days',
 last_seen_at=CASE WHEN $2 THEN now()-interval '60 days' ELSE now() END WHERE id=$1`, agent, stale); err != nil {
			t.Fatal(err)
		}
	}
	activity(false)
	links, err := deviceread.NewService(h.ApplicationPool(), deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	wave := uuid.NewString()
	inventory.exec(`INSERT INTO mdm_migration_waves(id,name,created_by_user_id,created_at,updated_at) VALUES($1,'Update',$2,now(),now())`, wave, owner.UserID)
	inventory.exec(`INSERT INTO mdm_migration_wave_devices(wave_id,serial_number,added_by_user_id,added_at) VALUES($1,'BOUND',$2,now())`, wave, owner.UserID)
	id := uuid.MustParse(agent)
	if bound, err := links.ResolveCorrelation(ctx, owner, mac.channel, &id, "bind-serial-during-update"); err != nil || bound.Status != "verified" {
		t.Fatalf("bind: %+v, %v", bound, err)
	}
	check := func() {
		t.Helper()
		roster, err := ReadSerialRoster(ctx, h.ApplicationPool(), uuid.Nil, []string{"BOUND"})
		if err != nil || !slices.Equal(roster.Endpoints, []string{agent}) || len(roster.Enrolments) != 0 {
			t.Errorf("Git plan should keep the bound agent: %+v, %v", roster, err)
		}
		for _, rule := range []Rule{predicateRule("serial_number", "equals", "BOUND"), predicateRule("migration_wave", "equals", wave)} {
			preview, err := newGroupService(h).Preview(ctx, PreviewInput{UserID: owner.UserID, SessionID: owner.ID, Rule: rule})
			if err != nil || !slices.Equal(preview.EndpointIDs, []string{agent}) || len(preview.AgentlessEnrolmentIDs) != 0 {
				t.Errorf("%s should count the bound agent once: %+v, %v", rule.Predicate.Fact, preview, err)
			}
		}
	}
	check()
	inventory.exec(`UPDATE mdm_devices SET os_version='15.7' WHERE device_channel_id=$1`, mac.channel)
	if err := links.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	check()
	activity(true)
	if roster, err := ReadSerialRoster(ctx, h.ApplicationPool(), uuid.Nil, []string{"BOUND"}); err != nil || !slices.Equal(roster.Enrolments, []string{mac.enrolment.String()}) || len(roster.Endpoints) != 0 {
		t.Errorf("stale bound agent should leave the serial with MDM: %+v, %v", roster, err)
	}
	for _, rule := range []Rule{predicateRule("serial_number", "equals", "BOUND"), predicateRule("migration_wave", "equals", wave)} {
		preview, err := newGroupService(h).Preview(ctx, PreviewInput{UserID: owner.UserID, SessionID: owner.ID, Rule: rule})
		if err != nil || len(preview.EndpointIDs) != 0 || !slices.Equal(preview.AgentlessEnrolmentIDs, []string{mac.enrolment.String()}) {
			t.Errorf("%s should select only MDM after the agent goes stale: %+v, %v", rule.Predicate.Fact, preview, err)
		}
	}
	activity(false)
	inventory.exec(`UPDATE mdm_enrolments SET enabled=false, checked_out=true, token_hex=NULL,push_magic=NULL,topic=NULL,token_update_tally=0 WHERE id=$1`, mac.enrolment)
	check()
	if _, err := links.ResolveCorrelation(ctx, owner, mac.channel, nil, "unbind-serial-after-checkout"); err != nil {
		t.Fatal(err)
	}
	if roster, err := ReadSerialRoster(ctx, h.ApplicationPool(), uuid.Nil, []string{"BOUND"}); err != nil || len(roster.Endpoints) != 0 {
		t.Errorf("old binding should no longer count: %+v, %v", roster, err)
	}
}

func TestConformancePreviewUsesSavedSerialMembership(t *testing.T) {
	t.Parallel()
	ctx, h := t.Context(), startGroupSchema(t)
	owner := seedGroupSession(ctx, t, h, "owner")
	service := newGroupService(h)
	inventory := inventoryFixture{ctx, t, h, owner.UserID}
	first := seedGroupEndpoint(ctx, t, h, owner.UserID, "First")
	inventory.deviceFacts(first, "SHARED", 1, 2)
	created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Serial and compliance", EndpointIDs: []string{first}, IdempotencyDigest: testDigest("serial conformance"), RequestFingerprint: testDigest("serial conformance body")})
	if err != nil {
		t.Fatal(err)
	}
	group := created.Group.ID
	rule := Rule{All: []Rule{predicateRule("serial_number", "equals", "SHARED"), predicateRule("policy_conformance", "equals", "compliant")}}
	if err := service.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: group, Rule: rule}); err != nil {
		t.Fatal(err)
	}
	second := seedGroupEndpoint(ctx, t, h, owner.UserID, "Second")
	inventory.deviceFacts(second, "shared", 1, 2)
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := tx.Rollback(ctx); err != nil && !errors.Is(err, pgx.ErrTxClosed) {
			t.Error(err)
		}
	}()
	for _, id := range []string{first, second} {
		changes, err := service.PreviewHomebrewConformance(ctx, tx, owner, uuid.MustParse(id), "compliant", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if id == first && (len(changes) != 1 || changes[0].GroupID != group || changes[0].Change != "join") {
			t.Fatalf("saved serial should change the rule result: %+v", changes)
		}
		if id == second && len(changes) != 0 {
			t.Fatal("duplicate claimant was given the saved member's serial")
		}
	}
}
