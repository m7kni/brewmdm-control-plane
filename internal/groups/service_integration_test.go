package groups

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Extended existing unique-correlation saved-rule test; all original assertions remain.
func TestDDMSoftwareUpdateRulesUseVersionedEvidence(t *testing.T) {
	t.Parallel()
	h := startGroupSchema(t)
	ctx := context.Background()
	owner := seedGroupSession(ctx, t, h, "owner")
	endpoint := seedGroupEndpoint(ctx, t, h, owner.UserID, "DDM endpoint")
	service := newGroupService(h)
	channel := "ddm-groups-device"
	enrolment := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES ($1,'macos','Mac','macOS','27.0',gen_random_uuid())`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES ($1,$2,$2,'device',true,true,'com.example.test','magic','aa',1)`, enrolment, channel); err != nil {
		t.Fatal(err)
	}
	evidence, err := json.Marshal(deviceread.CorrelationEvidence{Basis: "complete-current-tuple", Tuple: "complete"})
	if err != nil {
		t.Fatal(err)
	}
	evidenceDigest := sha256.Sum256(evidence)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES ($1,$2,$3,'verified','verified',$4::jsonb,$5,clock_timestamp())`, uuid.New(), channel, endpoint, evidence, evidenceDigest[:]); err != nil {
		t.Fatal(err)
	}
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	if err := engine.Enable(ctx, enrolment, "group-test"); err != nil {
		t.Fatal(err)
	}
	signerDER := seedCanonicalStatusSigner(ctx, t, h, channel)
	report := func(raw string) {
		t.Helper()
		if _, err := engine.Serve(ctx, declarative.Request{EnrolmentID: enrolment, Channel: mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, SignerCertificateDER: signerDER, Endpoint: "status", Data: []byte(raw)}); err != nil {
			t.Fatal(err)
		}
	}
	// Constructed from pinned Apple scalar/package status YAML, not a device recording.
	report(`{"StatusItems":{"diskmanagement.filevault.enabled":true,"device.operating-system.version":"27.0","package.list":[{"identifier":"A","state":"installed"}]},"Errors":[]}`)
	// Construct a stored base-format v1 row without downgrading a v2 row.
	// This disposable fixture's new insertion retains every legacy item byte.
	var rawV1 []byte
	var cursor uuid.UUID
	var appliedAt time.Time
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_facts,last_applied_report_id,updated_at FROM mdm_enrolment_device_facts WHERE enrolment_id=$1`, enrolment).Scan(&rawV1, &cursor, &appliedAt); err != nil {
		t.Fatal(err)
	}
	var legacy statusfacts.DeviceFacts
	if err := json.Unmarshal(rawV1, &legacy); err != nil {
		t.Fatal(err)
	}
	legacy.SchemaVersion = 1
	legacyItems := []statusfacts.Item{}
	v1Definitions, err := statusfacts.DefinitionsForVersion(1)
	if err != nil {
		t.Fatal(err)
	}
	v1Names := map[string]bool{}
	for _, definition := range v1Definitions {
		v1Names[definition.Name] = true
	}
	for _, item := range legacy.Items {
		if v1Names[item.StatusItem] {
			legacyItems = append(legacyItems, item)
		}
	}
	legacy.Items = legacyItems
	rawV1, err = json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `DELETE FROM mdm_enrolment_device_facts WHERE enrolment_id=$1`, enrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_device_facts(enrolment_id,projection_version,device_facts,last_applied_report_id,updated_at,authentication_generation) SELECT $1,1,$2,$3,$4,authentication_generation FROM mdm_declaration_status_reports WHERE id=$3`, enrolment, rawV1, cursor, appliedAt); err != nil {
		t.Fatal(err)
	}
	created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "DDM facts", IdempotencyDigest: testDigest("ddm-group"), RequestFingerprint: testDigest("ddm-group-request")})
	if err != nil {
		t.Fatal(err)
	}
	rule := Rule{Predicate: &Predicate{Fact: "ddm.diskmanagement.filevault.enabled", Op: "equals", Value: "true"}}
	if err := service.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Rule: rule}); err != nil {
		t.Fatalf("typed DDM saved rule refused: %v", err)
	}
	check := func(r Rule, want int) {
		t.Helper()
		preview, err := service.Preview(ctx, PreviewInput{UserID: owner.UserID, SessionID: owner.ID, Rule: r})
		if err != nil || len(preview.EndpointIDs) != want {
			t.Fatalf("preview=%+v want=%d err=%v", preview, want, err)
		}
	}
	check(rule, 1)
	report(`{"StatusItems":{"softwareupdate.install-state":"prepared","softwareupdate.pending-version":{"os-version":"26.1","build-version":"25B"}},"Errors":[]}`)
	softwareRule := Rule{Predicate: &Predicate{Fact: "ddm.softwareupdate.install-state", Op: "equals", Value: "prepared"}}
	if err := service.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Rule: softwareRule}); err != nil {
		t.Fatal(err)
	}
	check(softwareRule, 1)
	check(Rule{Predicate: &Predicate{Fact: "ddm.softwareupdate.pending-version", Op: "age_less_than", Value: "60"}}, 1)
	if _, err := service.Preview(ctx, PreviewInput{UserID: owner.UserID, SessionID: owner.ID, Rule: Rule{Predicate: &Predicate{Fact: "ddm.softwareupdate.pending-version", Op: "equals", Value: "26.1"}}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("dictionary equality accepted: %v", err)
	}
	unknownSoftware := Rule{Predicate: &Predicate{Fact: "ddm.softwareupdate.failure-reason", Op: "age_less_than", Value: "60"}}
	check(Rule{Not: &unknownSoftware}, 0)
	if err := service.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Rule: rule}); err != nil {
		t.Fatal(err)
	}
	revision, changed, err := service.Evaluate(ctx, EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, TriggerKind: "on-demand"})
	if err != nil || !changed || len(revision.EndpointIDs) != 1 || revision.EndpointIDs[0] != endpoint {
		t.Fatalf("evaluated=%+v changed=%v err=%v", revision, changed, err)
	}
	check(Rule{Predicate: &Predicate{Fact: "ddm.device.operating-system.version", Op: "equals", Value: "27.0"}}, 1)
	presence := Rule{Predicate: &Predicate{Fact: "ddm.package.list", Op: "contains_identifier", Value: "A"}}
	check(presence, 1)
	missingPresence := Rule{Predicate: &Predicate{Fact: "ddm.package.list", Op: "contains_identifier", Value: "B"}}
	check(missingPresence, 0)
	check(Rule{Not: &missingPresence}, 0)
	absence := Rule{Predicate: &Predicate{Fact: "ddm.package.list", Op: "lacks_identifier", Value: "B"}}
	check(absence, 0)
	check(Rule{Not: &absence}, 0)
	check(Rule{Predicate: &Predicate{Fact: "ddm.diskmanagement.filevault.enabled", Op: "age_less_than", Value: "60"}}, 1)
	report(`{"StatusItems":{"diskmanagement.filevault.enabled":true,"device.operating-system.version":"27.0","package.list":[]},"Errors":[],"FullReport":true}`)
	check(absence, 1)
	// Constructed from immutable declarative/protocol/statusreport.yaml. An
	// explicit item error is evidence of unavailability, not ordinary omission.
	ownerReader, err := deviceread.NewService(h.ApplicationPool(), deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	ownerFact := func(name string) statusfacts.Item {
		t.Helper()
		view, err := ownerReader.Device(ctx, owner, endpoint)
		if err != nil {
			t.Fatal(err)
		}
		for _, observed := range view.MDM.Declarative.Channels {
			if observed.EnrolmentID == enrolment.String() {
				for _, item := range observed.DeviceFacts.Items {
					if item.StatusItem == name {
						return item
					}
				}
			}
		}
		t.Fatalf("owner typed item %s absent", name)
		return statusfacts.Item{}
	}
	osBefore := ownerFact("device.operating-system.version")
	errorReport := `{"StatusItems":{},"Errors":[{"StatusItem":"diskmanagement.filevault.enabled","Reasons":[{"Code":"unavailable","Description":"I2-private-description","Details":{"private":"I2-private-details"}}]},{"StatusItem":"package.list","Reasons":[{"Code":"unavailable"}]},{"StatusItem":"not.a.shipped.item"}]}`
	report(errorReport)
	var errored []byte
	var erroredAt time.Time
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_facts,updated_at FROM mdm_enrolment_device_facts WHERE enrolment_id=$1`, enrolment).Scan(&errored, &erroredAt); err != nil {
		t.Fatal(err)
	}
	var rawScalar bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT value='true'::jsonb FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='diskmanagement.filevault.enabled'`, enrolment).Scan(&rawScalar); err != nil || !rawScalar {
		t.Fatalf("error handling rewrote retained raw fact: %v", err)
	}
	for _, name := range []string{"diskmanagement.filevault.enabled", "package.list"} {
		if field := ownerFact(name); field.State != "invalid" || field.ReportID == nil || field.ObservedAt == nil {
			t.Fatalf("explicit status error left owner fact usable: %+v", field)
		}
	}
	if bytes.Contains(errored, []byte("I2-private")) || bytes.Contains(errored, []byte("unavailable")) {
		t.Fatal("raw reason text/code leaked into closed typed document")
	}
	osAfter := ownerFact("device.operating-system.version")
	if !bytes.Equal(osBefore.Value, osAfter.Value) || *osBefore.ReportID != *osAfter.ReportID || !osBefore.ObservedAt.Equal(*osAfter.ObservedAt) {
		t.Fatal("item error/unknown item wrecked unrelated OS provenance")
	}
	check(rule, 0)
	check(Rule{Not: &rule}, 0)
	check(absence, 0)
	check(Rule{Not: &absence}, 0)
	check(Rule{Not: &missingPresence}, 0)
	failedRevision, changed, err := service.Evaluate(ctx, EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, TriggerKind: "on-demand"})
	if err != nil || !changed || len(failedRevision.EndpointIDs) != 0 {
		t.Fatalf("saved rule retained error-reported device: %+v %v %v", failedRevision, changed, err)
	}
	report(errorReport)
	var replayed []byte
	var replayedAt time.Time
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_facts,updated_at FROM mdm_enrolment_device_facts WHERE enrolment_id=$1`, enrolment).Scan(&replayed, &replayedAt); err != nil || !bytes.Equal(errored, replayed) || !erroredAt.Equal(replayedAt) {
		t.Fatalf("error replay changed typed provenance: %v", err)
	}
	// A contradictory value cannot defeat an explicit full-report error.
	report(`{"StatusItems":{"diskmanagement.filevault.enabled":true,"package.list":[]},"Errors":[{"StatusItem":"diskmanagement.filevault.enabled"},{"StatusItem":"package.list"}],"FullReport":true}`)
	check(rule, 0)
	check(absence, 0)
	report(`{"StatusItems":{"diskmanagement.filevault.enabled":true,"package.list":[]},"Errors":[]}`)
	check(rule, 1)
	check(absence, 0)
	check(Rule{Not: &missingPresence}, 0)
	report(`{"StatusItems":{"diskmanagement.filevault.enabled":true,"package.list":[]},"Errors":[],"FullReport":true}`)
	check(rule, 1)
	check(absence, 1)
	_, changed, err = service.Evaluate(ctx, EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, TriggerKind: "on-demand"})
	if err != nil || !changed {
		t.Fatalf("valid facts did not recover saved membership: %v %v", changed, err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id) VALUES ('ddm-ambiguous')`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES ($1,'ddm-ambiguous',$2,'verified','verified','{}',$3,clock_timestamp())`, uuid.New(), endpoint, testDigest("ambiguous")); err != nil {
		t.Fatal(err)
	}
	check(rule, 0)
	check(Rule{Not: &rule}, 0)
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_agent_device_correlations SET agent_device_id=NULL,status='uncorrelated',confidence='none' WHERE device_channel_id='ddm-ambiguous'`); err != nil {
		t.Fatal(err)
	}
	check(rule, 1)
	// SCHEMA-EXCLUDED: a second device enrolment for this channel cannot
	// satisfy the existing canonical normalised_id CHECK and UNIQUE together.
	// Keep the defensive cardinality query; do not claim runtime branch proof.
	_, duplicateErr := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES ($1,$2,$2,'device',true,true,'com.example.test','magic','aa',1)`, uuid.New(), channel)
	var duplicatePGErr *pgconn.PgError
	if !errors.As(duplicateErr, &duplicatePGErr) || duplicatePGErr.Code != "23505" {
		t.Fatalf("duplicate canonical device enrolment not refused: %v", duplicateErr)
	}
	check(rule, 1)
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET enabled=false,topic=NULL,push_magic=NULL,token_hex=NULL,token_update_tally=0 WHERE device_channel_id=$1`, channel); err != nil {
		t.Fatal(err)
	}
	check(rule, 0)
	check(Rule{Not: &rule}, 0)
	// Prior full reports withdrew the physical version. The separate user-channel
	// fixture needs a complete current target before enabling its subscriptions.
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='27.0' WHERE device_channel_id=$1`, channel); err != nil {
		t.Fatal(err)
	}
	user := uuid.New()
	userChannel := "ddm-group-user"
	userNormalised := channel + ":" + userChannel
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_users(user_channel_id,device_channel_id) VALUES ($1,$2)`, userChannel, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,user_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES ($1,$2,$3,$4,'user',true,true,'com.example.test','magic','aa',1)`, user, userNormalised, channel, userChannel); err != nil {
		t.Fatal(err)
	}
	if err := engine.Enable(ctx, user, "user-channel-facts"); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Serve(ctx, declarative.Request{EnrolmentID: user, Channel: mdmboundary.EnrolmentChannel{NormalisedID: userNormalised, DeviceChannelID: channel, UserChannelID: userChannel, Type: "user"}, SignerCertificateDER: signerDER, Endpoint: "status", Data: []byte(`{"StatusItems":{"diskmanagement.filevault.enabled":true},"Errors":[],"FullReport":true}`)}); err != nil {
		t.Fatal(err)
	}
	check(rule, 0)
	check(Rule{Not: &rule}, 0)
	// Exercise the software-update saved rule through real evaluation after
	// all pre-existing list, error, ambiguity and channel assertions above.
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET enabled=true,topic='com.example.test',push_magic='magic',token_hex='aa',token_update_tally=1 WHERE id=$1`, enrolment); err != nil {
		t.Fatal(err)
	}
	report(`{"StatusItems":{"softwareupdate.install-state":"prepared","softwareupdate.pending-version":{"os-version":"26.1","build-version":"25B"}},"Errors":[]}`)
	if err := service.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Rule: softwareRule}); err != nil {
		t.Fatal(err)
	}
	softwareRevision, _, err := service.Evaluate(ctx, EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, TriggerKind: "on-demand"})
	if err != nil || len(softwareRevision.EndpointIDs) != 1 || softwareRevision.EndpointIDs[0] != endpoint {
		t.Fatalf("saved software-update evaluation: %+v %v", softwareRevision, err)
	}
}

type membershipInsertTrace struct {
	mu    sync.Mutex
	count int
}

func (trace *membershipInsertTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, "INSERT INTO device_group_membership_spans ") {
		trace.mu.Lock()
		trace.count++
		trace.mu.Unlock()
	}
	return ctx
}

func (*membershipInsertTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func (trace *membershipInsertTrace) take() int {
	trace.mu.Lock()
	defer trace.mu.Unlock()
	n := trace.count
	trace.count = 0
	return n
}

func TestRevisionMembersAreInsertedInOneStatement(t *testing.T) {
	t.Parallel()
	h := startGroupSchema(t)
	ctx := context.Background()
	owner := seedGroupSession(ctx, t, h, "owner")
	ids := make([]string, 50)
	for i := range ids {
		ids[i] = seedGroupEndpoint(ctx, t, h, owner.UserID, uuid.NewString())
	}
	trace := &membershipInsertTrace{}
	config := h.ApplicationPool().Config().Copy()
	config.ConnConfig.Tracer = trace
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	service := NewService(pool, Limits{PageItems: 2, CursorUTF8Bytes: 1024, ResponseBytes: 4096, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 100})
	input := CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "batch", EndpointIDs: ids, IdempotencyDigest: testDigest("batch"), RequestFingerprint: testDigest("batch-request")}
	created, err := service.Create(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	if n := trace.take(); n != 1 {
		t.Errorf("membership insert statements = %d, want 1", n)
	}
	sort.Strings(ids)
	if !reflect.DeepEqual(created.Revision.EndpointIDs, ids) {
		t.Fatalf("stored endpoints = %v, want %v", created.Revision.EndpointIDs, ids)
	}
	hash := sha256.New()
	_, _ = hash.Write([]byte("brewmdm.device-group-membership/v1\x00"))
	for _, id := range ids {
		_, _ = hash.Write([]byte(id))
		_, _ = hash.Write([]byte{0})
	}
	if want := base64.RawURLEncoding.EncodeToString(hash.Sum(nil)); created.Revision.MembershipDigest != want {
		t.Fatalf("digest = %s, want %s", created.Revision.MembershipDigest, want)
	}
	input.Name = "unknown"
	input.EndpointIDs = []string{ids[0], uuid.NewString()}
	input.IdempotencyDigest = testDigest("unknown")
	input.RequestFingerprint = testDigest("unknown-request")
	if _, err := service.Create(ctx, input); !errors.Is(err, ErrConflict) {
		t.Fatalf("unknown endpoint error = %v, want conflict", err)
	}
	var count int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_groups WHERE name='unknown'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("unknown group count = %d, err = %v", count, err)
	}
	trace.take()
	input.Name = "empty"
	input.EndpointIDs = nil
	input.IdempotencyDigest = testDigest("empty")
	input.RequestFingerprint = testDigest("empty-request")
	empty, err := service.Create(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	if n := trace.take(); n != 0 {
		t.Fatalf("empty membership inserts = %d", n)
	}
	if empty.Revision.Revision != 1 || len(empty.Revision.EndpointIDs) != 0 {
		t.Fatalf("empty revision = %+v", empty.Revision)
	}
}

func TestGroupSchemaProvidesImmutableRevisionAndMembershipRelations(t *testing.T) {
	t.Parallel()
	harness := startGroupSchema(t)
	ctx := context.Background()
	for _, relation := range []string{"device_groups", "device_group_revisions", "device_group_memberships", "device_group_mutation_receipts"} {
		var exists bool
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, relation).Scan(&exists); err != nil {
			t.Fatalf("check %s: %v", relation, err)
		}
		if !exists {
			t.Fatalf("required group relation %q is absent", relation)
		}
	}
}

func TestCreateReplaysOnlyTheExactGroupRequest(t *testing.T) {
	t.Parallel()
	harness := startGroupSchema(t)
	ctx := context.Background()
	owner := seedGroupSession(ctx, t, harness, "owner")
	firstEndpoint := seedGroupEndpoint(ctx, t, harness, owner.UserID, "first")
	secondEndpoint := seedGroupEndpoint(ctx, t, harness, owner.UserID, "second")
	service := newGroupService(harness)
	input := CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Desktop Macs", EndpointIDs: []string{secondEndpoint, firstEndpoint}, IdempotencyDigest: testDigest("create-key"), RequestFingerprint: testDigest("create-request")}

	created, err := service.Create(ctx, input)
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	if created.Replayed || created.Revision.Revision != 1 || !sort.StringsAreSorted(created.Revision.EndpointIDs) {
		t.Fatalf("create result = %+v, want a sorted first revision", created)
	}
	replayed, err := service.Create(ctx, input)
	if err != nil {
		t.Fatalf("exact replay: %v", err)
	}
	if !replayed.Replayed || replayed.Group.ID != created.Group.ID || !reflect.DeepEqual(replayed.Revision, created.Revision) {
		t.Fatalf("replay = %+v, want exact created result %+v", replayed, created)
	}
	changed := input
	changed.Name = "Changed name"
	changed.RequestFingerprint = testDigest("changed-request")
	if _, err := service.Create(ctx, changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed idempotency replay error = %v, want conflict", err)
	}
}

func TestGroupNamesAreCaseFoldedUnique(t *testing.T) {
	t.Parallel()
	harness := startGroupSchema(t)
	ctx := context.Background()
	owner := seedGroupSession(ctx, t, harness, "owner")
	service := newGroupService(harness)
	if _, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Operations", IdempotencyDigest: testDigest("name-first"), RequestFingerprint: testDigest("name-first-request")}); err != nil {
		t.Fatalf("create first name: %v", err)
	}
	if _, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "operations", IdempotencyDigest: testDigest("name-second"), RequestFingerprint: testDigest("name-second-request")}); !errors.Is(err, ErrConflict) {
		t.Fatalf("case-folded duplicate error = %v, want conflict", err)
	}
}

func TestConcurrentGroupRevisionsAllocateDistinctMonotonicRevisions(t *testing.T) {
	t.Parallel()
	harness := startGroupSchema(t)
	ctx := context.Background()
	owner := seedGroupSession(ctx, t, harness, "admin")
	firstEndpoint := seedGroupEndpoint(ctx, t, harness, owner.UserID, "first")
	secondEndpoint := seedGroupEndpoint(ctx, t, harness, owner.UserID, "second")
	service := newGroupService(harness)
	created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Operations", EndpointIDs: []string{firstEndpoint}, IdempotencyDigest: testDigest("initial"), RequestFingerprint: testDigest("initial-request")})
	if err != nil {
		t.Fatalf("create group: %v", err)
	}

	inputs := []ReviseInput{
		{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Name: "Operations A", EndpointIDs: []string{firstEndpoint}, IdempotencyDigest: testDigest("revision-a"), RequestFingerprint: testDigest("revision-a-request")},
		{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Name: "Operations B", EndpointIDs: []string{secondEndpoint}, IdempotencyDigest: testDigest("revision-b"), RequestFingerprint: testDigest("revision-b-request")},
	}
	results := make(chan MutationResult, len(inputs))
	errs := make(chan error, len(inputs))
	var started sync.WaitGroup
	started.Add(len(inputs))
	for _, input := range inputs {
		input := input
		go func() {
			started.Done()
			result, err := service.Revise(ctx, input)
			if err != nil {
				errs <- err
				return
			}
			results <- result
		}()
	}
	started.Wait()
	completed := make([]MutationResult, 0, len(inputs))
	for range inputs {
		select {
		case err := <-errs:
			t.Fatalf("concurrent revision: %v", err)
		case result := <-results:
			completed = append(completed, result)
		}
	}
	first, second := completed[0], completed[1]
	if first.Revision.Revision == second.Revision.Revision || first.Revision.Revision+second.Revision.Revision != 5 {
		t.Fatalf("concurrent revisions = %d, %d, want 2 and 3", first.Revision.Revision, second.Revision.Revision)
	}
}

func TestDeviceGroupReviseRefusesStaleExpectedRevision(t *testing.T) {
	t.Parallel()
	harness := startGroupSchema(t)
	ctx := context.Background()
	owner := seedGroupSession(ctx, t, harness, "admin")
	first := seedGroupEndpoint(ctx, t, harness, owner.UserID, "stale-first")
	second := seedGroupEndpoint(ctx, t, harness, owner.UserID, "stale-second")
	service := newGroupService(harness)
	created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Stale", EndpointIDs: []string{first}, IdempotencyDigest: testDigest("stale-create"), RequestFingerprint: testDigest("stale-create-request")})
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	revise := func(label string, endpoints []string) ReviseInput {
		return ReviseInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Name: "Stale", EndpointIDs: endpoints, IdempotencyDigest: testDigest("stale-" + label), RequestFingerprint: testDigest("stale-request-" + label)}
	}
	if _, err := service.Revise(ctx, revise("unconditional", []string{second})); err != nil {
		t.Fatalf("unconditional revise: %v", err)
	}
	_, err = service.ReviseAt(ctx, revise("stale", []string{first}), 1)
	if !errors.Is(err, ErrStaleRevision) || !errors.Is(err, ErrConflict) {
		t.Fatalf("stale revise error = %v, want ErrStaleRevision wrapping ErrConflict", err)
	}
	current, err := service.Read(ctx, owner.UserID, owner.ID, created.Group.ID)
	if err != nil {
		t.Fatalf("read after refusal: %v", err)
	}
	if current.Group.CurrentRevision != 2 || len(current.Revision.EndpointIDs) != 1 || current.Revision.EndpointIDs[0] != second {
		t.Fatalf("after refusal revision=%d members=%v, want revision 2 holding only the second endpoint", current.Group.CurrentRevision, current.Revision.EndpointIDs)
	}
	if _, err := service.ReadRevision(ctx, owner.UserID, owner.ID, created.Group.ID, 3); !errors.Is(err, ErrNotFound) {
		t.Fatalf("read of a revision the refusal must not write: %v, want ErrNotFound", err)
	}
	matched, err := service.ReviseAt(ctx, revise("current", []string{first, second}), 2)
	if err != nil {
		t.Fatalf("revise at current revision: %v", err)
	}
	if matched.Revision.Revision != 3 {
		t.Fatalf("revision = %d, want 3", matched.Revision.Revision)
	}
}

func TestDeviceGroupReviseReplayReturnsOriginalAfterGroupMoves(t *testing.T) {
	t.Parallel()
	harness := startGroupSchema(t)
	ctx := context.Background()
	owner := seedGroupSession(ctx, t, harness, "admin")
	first := seedGroupEndpoint(ctx, t, harness, owner.UserID, "replay-first")
	second := seedGroupEndpoint(ctx, t, harness, owner.UserID, "replay-second")
	service := newGroupService(harness)
	created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Replay", EndpointIDs: []string{first}, IdempotencyDigest: testDigest("replay-create"), RequestFingerprint: testDigest("replay-create-request")})
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	original := ReviseInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Name: "Replay", EndpointIDs: []string{second}, IdempotencyDigest: testDigest("replay-key"), RequestFingerprint: testDigest("replay-request")}
	saved, err := service.ReviseAt(ctx, original, 1)
	if err != nil || saved.Revision.Revision != 2 {
		t.Fatalf("original revise = %+v, %v", saved.Revision, err)
	}
	if _, err := service.Revise(ctx, ReviseInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Name: "Replay", EndpointIDs: []string{first}, IdempotencyDigest: testDigest("replay-later"), RequestFingerprint: testDigest("replay-later-request")}); err != nil {
		t.Fatalf("later revise: %v", err)
	}
	replayed, err := service.ReviseAt(ctx, original, 1)
	if err != nil {
		t.Fatalf("replay after the group moved: %v", err)
	}
	if !replayed.Replayed || replayed.Revision.Revision != 2 || len(replayed.Revision.EndpointIDs) != 1 || replayed.Revision.EndpointIDs[0] != second {
		t.Fatalf("replay = %+v, want the original revision 2", replayed)
	}
}

func TestGroupRolesAreReestablishedInsideTransactions(t *testing.T) {
	t.Parallel()
	harness := startGroupSchema(t)
	ctx := context.Background()
	owner := seedGroupSession(ctx, t, harness, "owner")
	endpoint := seedGroupEndpoint(ctx, t, harness, owner.UserID, "fleet")
	service := newGroupService(harness)
	created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Read group", EndpointIDs: []string{endpoint}, IdempotencyDigest: testDigest("role-create"), RequestFingerprint: testDigest("role-create-request")})
	if err != nil {
		t.Fatalf("create as owner: %v", err)
	}
	for _, role := range []string{"admin", "operator", "auditor"} {
		role := role
		t.Run(role, func(t *testing.T) {
			session := seedGroupSession(ctx, t, harness, role)
			if _, err := service.List(ctx, ListInput{UserID: session.UserID, SessionID: session.ID}); err != nil {
				t.Fatalf("list as %s: %v", role, err)
			}
			_, err := service.Revise(ctx, ReviseInput{UserID: session.UserID, SessionID: session.ID, GroupID: created.Group.ID, Name: "Blocked", EndpointIDs: []string{endpoint}, IdempotencyDigest: testDigest("role-" + role), RequestFingerprint: testDigest("role-request-" + role)})
			if role == "admin" {
				if err != nil {
					t.Fatalf("revise as admin: %v", err)
				}
			} else if !errors.Is(err, ErrForbidden) {
				t.Fatalf("revise as %s error = %v, want forbidden", role, err)
			}
		})
	}
}

func TestResolveRevisionReturnsImmutableSortedEndpointSnapshot(t *testing.T) {
	t.Parallel()
	harness := startGroupSchema(t)
	ctx := context.Background()
	owner := seedGroupSession(ctx, t, harness, "owner")
	firstEndpoint := seedGroupEndpoint(ctx, t, harness, owner.UserID, "first")
	secondEndpoint := seedGroupEndpoint(ctx, t, harness, owner.UserID, "second")
	service := newGroupService(harness)
	created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Frozen", EndpointIDs: []string{secondEndpoint, firstEndpoint}, IdempotencyDigest: testDigest("freeze-create"), RequestFingerprint: testDigest("freeze-create-request")})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := service.Revise(ctx, ReviseInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Name: "Frozen newer", EndpointIDs: nil, IdempotencyDigest: testDigest("freeze-revise"), RequestFingerprint: testDigest("freeze-revise-request")}); err != nil {
		t.Fatalf("empty revision: %v", err)
	}
	tx, err := harness.ApplicationPool().BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		t.Fatalf("begin resolve transaction: %v", err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	frozen, err := service.ResolveRevisionTx(ctx, tx, created.Group.ID, 1)
	if err != nil {
		t.Fatalf("resolve exact first revision: %v", err)
	}
	if frozen.Name != "Frozen" || frozen.Revision != 1 || !sort.StringsAreSorted(frozen.EndpointIDs) || len(frozen.EndpointIDs) != 2 {
		t.Fatalf("frozen revision = %+v, want first immutable sorted snapshot", frozen)
	}
	if _, err := service.ResolveRevisionTx(ctx, tx, created.Group.ID, 0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("moving revision resolution error = %v, want invalid", err)
	}
}

// startGroupSchema returns a harness holding groupSchemaSource, every
// db/schema fragment built without the migration ledger, on its own clone of
// the binary's template.
func startGroupSchema(t testing.TB) *testdb.Harness {
	t.Helper()
	return testdb.StartWithSchema(t, groupSchemaSource(t))
}

func newGroupService(harness *testdb.Harness) *Service {
	return NewService(harness.ApplicationPool(), Limits{PageItems: 2, CursorUTF8Bytes: 1024, ResponseBytes: 4096, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 8})
}

func seedGroupSession(ctx context.Context, t testing.TB, harness *testdb.Harness, role string) auth.Session {
	t.Helper()
	userID, sessionID := uuid.NewString(), uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		t.Fatalf("seed %s user: %v", role, err)
	}
	token, csrf := testDigest("token-"+sessionID), testDigest("csrf-"+sessionID)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, last_seen_at, idle_expires_at, absolute_expires_at)
		VALUES ($1, $2, 'general', $3, $4, clock_timestamp(), clock_timestamp(), 'infinity'::timestamptz, 'infinity'::timestamptz)`, sessionID, userID, token, csrf); err != nil {
		t.Fatalf("seed %s session: %v", role, err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	return auth.Session{ID: sessionID, UserID: userID, Scope: authz.GeneralSession}
}

func seedGroupEndpoint(ctx context.Context, t *testing.T, harness *testdb.Harness, approverID, name string) string {
	t.Helper()
	id := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, authority_version, created_at, platform, homebrew_prefix)
		VALUES ($1, $2, 'test', 'active', $3, 1, clock_timestamp(), 'macos', '/opt/homebrew')`, id, name, approverID); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	return id
}

func testDigest(value string) []byte {
	digest := sha256.Sum256([]byte(value))
	return digest[:]
}

var (
	groupSchemaOnce   sync.Once
	groupSchemaCached appschema.Source
	groupSchemaErr    error
)

func groupSchemaSource(t testing.TB) appschema.Source {
	t.Helper()
	groupSchemaOnce.Do(func() {
		entries, err := os.ReadDir("../../db/schema")
		if err != nil {
			groupSchemaErr = fmt.Errorf("read schema directory: %w", err)
			return
		}
		files := fstest.MapFS{}
		for _, entry := range entries {
			if entry.IsDir() || filepath.Ext(entry.Name()) != ".sql" {
				continue
			}
			content, err := fs.ReadFile(os.DirFS("../../db/schema"), entry.Name())
			if err != nil {
				groupSchemaErr = fmt.Errorf("read schema fragment %s: %w", entry.Name(), err)
				return
			}
			files[entry.Name()] = &fstest.MapFile{Data: content}
		}
		if fragment, ok := files["PLACEHOLDER_mdm_device_facts_v2.sql"]; ok {
			if _, exists := files["999_mdm_device_facts_v2.sql"]; exists {
				groupSchemaErr = errors.New("duplicate virtual schema key")
				return
			}
			files["999_mdm_device_facts_v2.sql"] = fragment
			delete(files, "PLACEHOLDER_mdm_device_facts_v2.sql")
		}
		groupSchemaCached, groupSchemaErr = appschema.Build(files)
		if groupSchemaErr != nil {
			groupSchemaErr = fmt.Errorf("build group schema: %w", groupSchemaErr)
		}
	})
	if groupSchemaErr != nil {
		t.Fatal(groupSchemaErr)
	}
	return groupSchemaCached
}

// Construct a parseable channel-associated signer, not device-recorded evidence.
func seedCanonicalStatusSigner(ctx context.Context, t *testing.T, h *testdb.Harness, channel string) []byte {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, public, private)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(der)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, channel, digest[:]); err != nil {
		t.Fatal(err)
	}
	return der
}
