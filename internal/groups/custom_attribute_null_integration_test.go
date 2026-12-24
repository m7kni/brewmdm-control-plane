package groups

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

const (
	managedID  = "2d9e3a4c-5f6b-4c7d-8e9f-0a1b2c3d4e5f"
	warrantyID = "3eaf4b5d-6a7c-4d8e-9fa0-1b2c3d4e5f60"
)

// deliverySlot offers the endpoint one operation, so a secret delivery for it
// resolves the endpoint's current group memberships.
func (f inventoryFixture) deliverySlot(endpoint string) endpointsecret.DeliveryCorrelation {
	f.t.Helper()
	var key string
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT id::text FROM device_keys WHERE device_id=$1 AND status='active'`, endpoint).Scan(&key); err != nil {
		f.t.Fatalf("read device key: %v", err)
	}
	operation, attempt := uuid.NewString(), uuid.NewString()
	digest := sha256.Sum256([]byte(operation))
	request := sha256.Sum256([]byte("request-" + operation))
	tx, err := f.h.MigrationPool().Begin(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO operations (id,creator_kind,creator_user_id,command_kind,package_kind,package_identity,target_snapshot_digest,target_snapshot_json,request_digest,request_json,protocol_version,created_at,expires_at) VALUES ($1,'console-user',$2,'homebrew-install','formula','homebrew/core/synthetic',decode(repeat('11',32),'hex'),'{}',$3,'{}',1,clock_timestamp(),clock_timestamp()+interval '1 hour')`, []any{operation, f.owner, request[:]}},
		{`INSERT INTO operation_targets (operation_id,endpoint_id,active_key_id,active_key_fingerprint,authority_version,policy_effective_revision,policy_envelope_digest,state,next_eligible_at,created_at) VALUES ($1,$2,$3,decode(repeat('22',32),'hex'),1,0,decode(repeat('33',32),'hex'),'queued',clock_timestamp(),clock_timestamp())`, []any{operation, endpoint, key}},
		{`INSERT INTO operation_delivery_attempts (id,operation_id,endpoint_id,attempt_number,offer_digest,offer_json,state,offered_at,lease_expires_at) VALUES ($1,$2,$3,1,$4,'{}','offered',clock_timestamp(),clock_timestamp()+interval '5 minutes')`, []any{attempt, operation, endpoint, digest[:]}},
		{`UPDATE operation_targets SET state='offered',current_delivery_attempt_id=$2 WHERE operation_id=$1 AND endpoint_id=$3`, []any{operation, attempt, endpoint}},
	} {
		if _, err := tx.Exec(f.ctx, statement.sql, statement.args...); err != nil {
			f.t.Fatalf("seed delivery slot: %v", err)
		}
	}
	if err := tx.Commit(f.ctx); err != nil {
		f.t.Fatal(err)
	}
	return endpointsecret.DeliveryCorrelation{OperationID: operation, DeliveryAttemptID: attempt, OfferDigest: base64.RawURLEncoding.EncodeToString(digest[:])}
}

// A Mac that reports null for an attribute has given no value, so it must not
// be a member of a group whose rule reads the attribute, nor be sent the
// endpoint secret the group targets. This goes through the real report,
// evaluation and delivery paths. The Mac starts as a member of every group, as
// an evaluation that read null as a value left it: the next scheduled
// evaluation must remove it although nothing it reports has changed.
func TestCustomAttributeReportedNullNeitherJoinsNorKeepsASecretTargetedGroup(t *testing.T) {
	t.Parallel()
	h := startGroupSchema(t)
	ctx := context.Background()
	owner := seedFreshOwner(ctx, t, h)
	f := inventoryFixture{ctx: ctx, t: t, h: h, owner: owner.UserID}
	silent := seedGroupEndpoint(ctx, t, h, owner.UserID, "Silent Mac")
	newcomer := seedGroupEndpoint(ctx, t, h, owner.UserID, "Silent newcomer")
	reporting := seedGroupEndpoint(ctx, t, h, owner.UserID, "Reporting Mac")
	for _, endpoint := range []string{silent, newcomer, reporting} {
		if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO device_keys (id,device_id,generation,public_key,status,created_at) VALUES ($1,$2,1,'synthetic-public-key','active',clock_timestamp())`, uuid.New(), endpoint); err != nil {
			t.Fatal(err)
		}
	}
	published := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	document, err := json.Marshal(protocol.CustomAttributeDefinitionsV1{HashRevision: "brewmdm.custom-attribute-definitions/v1", Revision: 1, IssuedAt: published.Format(time.RFC3339), Definitions: []protocol.CustomAttributeDefinitionV1{
		{DefinitionID: departmentID, Name: "Department", ValueType: "string"},
		{DefinitionID: cyclesID, Name: "Battery cycles", ValueType: "integer"},
		{DefinitionID: managedID, Name: "Managed elsewhere", ValueType: "boolean"},
		{DefinitionID: warrantyID, Name: "Warranty end", ValueType: "date-time"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`INSERT INTO custom_attribute_definition_sets (id,revision,canonical_document,created_by_user_id,created_at) VALUES ($1,1,$2,$3,$4)`, uuid.New(), document, f.owner, published)
	attributes := customattribute.NewService(h.ApplicationPool())
	report := func(endpoint string, minute int, department, cycles, managed, warranty any) {
		t.Helper()
		if err := attributes.Report(ctx, endpoint, attributeReport(t, published.Add(time.Duration(minute)*time.Minute),
			protocol.CustomAttributeValueV1{DefinitionID: departmentID, ValueType: "string", Value: department},
			protocol.CustomAttributeValueV1{DefinitionID: cyclesID, ValueType: "integer", Value: cycles},
			protocol.CustomAttributeValueV1{DefinitionID: managedID, ValueType: "boolean", Value: managed},
			protocol.CustomAttributeValueV1{DefinitionID: warrantyID, ValueType: "date-time", Value: warranty},
		)); err != nil {
			t.Fatalf("report: %v", err)
		}
	}
	reportValues := func(endpoint string, minute int) {
		t.Helper()
		report(endpoint, minute, "Engineering", 7, false, "2027-01-01T00:00:00Z")
	}
	reportNulls := func(endpoint string, minute int) {
		t.Helper()
		report(endpoint, minute, nil, nil, nil, nil)
	}
	reportNulls(silent, 1)
	reportNulls(newcomer, 1)
	reportValues(reporting, 1)

	// Every other reader keeps the null: the list the console and the API show
	// has it as null, never as a zero value.
	_, values, err := attributes.List(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	nulls := 0
	for _, value := range values {
		if (value.DeviceID == reporting) == (value.Value == nil) {
			t.Fatalf("listed value = %+v", value)
		}
		if value.Value == nil {
			nulls++
		}
	}
	if len(values) != 12 || nulls != 8 {
		t.Fatalf("listed %d values, %d null; want 12 and 8", len(values), nulls)
	}

	predicate := func(id, op, value string) Rule { return predicateRule(CustomAttributeFactPrefix+id, op, value) }
	not := func(rule Rule) Rule { return Rule{Not: &rule} }
	service := newGroupService(h)
	// matches says whether the rule holds for the Mac that reports values.
	groups := []struct {
		id, name string
		rule     Rule
		matches  bool
	}{
		{name: "equals false", rule: predicate(managedID, "equals", "false"), matches: true},
		{name: "not equals true", rule: not(predicate(managedID, "equals", "true")), matches: true},
		{name: "string is set", rule: predicate(departmentID, "present", ""), matches: true},
		{name: "date is set", rule: predicate(warrantyID, "present", ""), matches: true},
		{name: "not unset", rule: not(predicate(cyclesID, "absent", "")), matches: true},
		{name: "unset", rule: predicate(cyclesID, "absent", "")},
		{name: "not set", rule: not(predicate(departmentID, "present", ""))},
		{name: "not equal", rule: predicate(departmentID, "not_equals", "sales"), matches: true},
	}
	ids := []string{}
	for i := range groups {
		group := &groups[i]
		created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: group.name, EndpointIDs: []string{silent}, IdempotencyDigest: testDigest("create-" + group.name), RequestFingerprint: testDigest("request-" + group.name)})
		if err != nil {
			t.Fatal(err)
		}
		group.id = created.Group.ID
		if err := service.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: group.id, Rule: group.rule}); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, group.id)
	}
	secrets := newSecretTargetService(t, h)
	secretID := targetSecretAt(ctx, t, secrets, owner, "NULL_POOL_SECRET", ids...)
	// receives reports whether a fresh operation on the endpoint is sent the secret.
	receives := func(endpoint string) bool {
		t.Helper()
		delivery, err := secrets.Deliver(ctx, endpoint, f.deliverySlot(endpoint))
		if err != nil {
			t.Fatalf("deliver: %v", err)
		}
		return delivery != nil && len(delivery.Bindings) == 1 && delivery.Bindings[0].SecretID == secretID
	}
	// evaluated runs the schedule, then checks every group's members: the Macs
	// in reportingValues when the group's rule holds for a reporting Mac.
	evaluated := func(stage string, reportingValues ...string) {
		t.Helper()
		if _, err := service.EvaluateScheduled(ctx); err != nil {
			t.Fatalf("%s: %v", stage, err)
		}
		for _, group := range groups {
			want := []string{}
			if group.matches {
				want = append(want, reportingValues...)
			}
			if got := currentMembers(ctx, t, h, group.id); fmt.Sprint(got) != fmt.Sprint(sortedStrings(want)) {
				t.Errorf("%s: group %q members = %v, want %v", stage, group.name, got, want)
			}
			preview, err := service.Preview(ctx, PreviewInput{UserID: owner.UserID, SessionID: owner.ID, Rule: group.rule})
			if err != nil {
				t.Fatalf("%s: preview %q: %v", stage, group.name, err)
			}
			if got := sortedStrings(preview.EndpointIDs); !reflect.DeepEqual(got, sortedStrings(want)) || preview.Counts.Unknown != 3-len(reportingValues) {
				t.Errorf("%s: group %q preview = %v %+v, want %v and %d unknown", stage, group.name, got, preview.Counts, want, 3-len(reportingValues))
			}
		}
		for _, endpoint := range []string{silent, newcomer, reporting} {
			want := false
			for _, member := range reportingValues {
				want = want || member == endpoint
			}
			if got := receives(endpoint); got != want {
				t.Errorf("%s: secret sent to %s = %t, want %t", stage, endpoint, got, want)
			}
		}
	}

	// A membership left by an earlier evaluation is what delivery follows.
	if !receives(silent) || receives(newcomer) {
		t.Fatal("fixture: the secret must go to current members only")
	}
	evaluated("nothing reported has changed", reporting)
	evaluated("evaluated again", reporting)
	reportValues(silent, 2)
	evaluated("a Mac starts to report values", reporting, silent)
	reportNulls(silent, 3)
	evaluated("the Mac reports null again", reporting)
}
