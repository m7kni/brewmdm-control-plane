package groups

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"

	"github.com/google/uuid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
)

func TestPasscodeComplianceIsInTheDynamicRuleVocabulary(t *testing.T) {
	t.Parallel()
	want := map[string][]string{
		"ddm.passcode.is-compliant": {"equals", "not_equals", "age_less_than", "age_greater_than_or_equal"},
		"ddm.passcode.is-present":   {"equals", "not_equals", "age_less_than", "age_greater_than_or_equal"},
	}
	for _, option := range PredicateOptions() {
		if operators, ok := want[option.Fact]; ok {
			if len(operators) != len(option.Operators) {
				t.Fatalf("%s operators = %v", option.Fact, option.Operators)
			}
			for index := range operators {
				if operators[index] != option.Operators[index] {
					t.Fatalf("%s operators = %v", option.Fact, option.Operators)
				}
			}
			delete(want, option.Fact)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing from the rule vocabulary: %v", want)
	}
	for _, predicate := range []Predicate{
		{Fact: "ddm.passcode.is-compliant", Op: "equals", Value: "true"},
		{Fact: "ddm.passcode.is-present", Op: "not_equals", Value: "false"},
		{Fact: "ddm.passcode.is-compliant", Op: "age_less_than", Value: "3600"},
	} {
		if !validPredicate(predicate) {
			t.Errorf("%+v refused", predicate)
		}
	}
	for _, predicate := range []Predicate{
		{Fact: "ddm.passcode.is-compliant", Op: "equals", Value: "yes"},
		{Fact: "ddm.passcode.is-compliant", Op: "contains_identifier", Value: "true"},
		{Fact: "ddm.passcode.is-present", Op: "equals", Value: ""},
	} {
		if validPredicate(predicate) {
			t.Errorf("%+v accepted", predicate)
		}
	}
}

// A rule on passcode compliance selects exactly the current-generation devices
// whose accepted report says so. Anything the engine cannot prove, an item
// error or a report from an earlier authentication generation, is unknown and
// is never turned into a match by negation.
func TestPasscodeCompliancePredicateSelectsOnCurrentGenerationEvidenceOnly(t *testing.T) {
	t.Parallel()
	h := startGroupSchema(t)
	ctx := context.Background()
	owner := seedGroupSession(ctx, t, h, "owner")
	endpoint := seedGroupEndpoint(ctx, t, h, owner.UserID, "iOS predicate endpoint")
	service := newGroupService(h)
	channel := "ios-groups-device"
	enrolment := uuid.New()
	// The engine evaluates managed endpoints, which a phone is not; the
	// correlation row only lets this fixture exercise the shared evidence reader.
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES ($1,'ios','iPhone','iOS','27.0',gen_random_uuid())`, channel); err != nil {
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
	if err := engine.Enable(ctx, enrolment, "ios-group-test"); err != nil {
		t.Fatal(err)
	}
	signerDER := seedCanonicalStatusSigner(ctx, t, h, channel)
	report := func(raw string) {
		t.Helper()
		if _, err := engine.Serve(ctx, declarative.Request{EnrolmentID: enrolment, Channel: mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, SignerCertificateDER: signerDER, Endpoint: "status", Data: []byte(raw)}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(label string, rule Rule, want int) {
		t.Helper()
		preview, err := service.Preview(ctx, PreviewInput{UserID: owner.UserID, SessionID: owner.ID, Rule: rule})
		if err != nil || len(preview.EndpointIDs) != want {
			t.Fatalf("%s: preview=%+v want=%d err=%v", label, preview, want, err)
		}
	}
	compliant := Rule{Predicate: &Predicate{Fact: "ddm.passcode.is-compliant", Op: "equals", Value: "true"}}
	nonCompliant := Rule{Predicate: &Predicate{Fact: "ddm.passcode.is-compliant", Op: "equals", Value: "false"}}
	notCompliant := Rule{Not: &compliant}
	present := Rule{Predicate: &Predicate{Fact: "ddm.passcode.is-present", Op: "equals", Value: "true"}}
	fresh := Rule{Predicate: &Predicate{Fact: "ddm.passcode.is-compliant", Op: "age_less_than", Value: "3600"}}
	created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Passcode compliant", IdempotencyDigest: testDigest("ios-passcode-group"), RequestFingerprint: testDigest("ios-passcode-group-request")})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Rule: compliant}); err != nil {
		t.Fatalf("passcode rule refused: %v", err)
	}
	if _, err := service.Preview(ctx, PreviewInput{UserID: owner.UserID, SessionID: owner.ID, Rule: Rule{Predicate: &Predicate{Fact: "ddm.passcode.is-compliant", Op: "equals", Value: "yes"}}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("non-boolean passcode value: %v", err)
	}

	check("no report yet", compliant, 0)
	check("no report yet, negated", notCompliant, 0)
	report(`{"StatusItems":{"passcode.is-compliant":false,"passcode.is-present":true},"Errors":[]}`)
	check("reported non-compliant", compliant, 0)
	check("reported non-compliant", nonCompliant, 1)
	check("reported non-compliant, negated", notCompliant, 1)
	check("passcode present", present, 1)
	report(`{"StatusItems":{"passcode.is-compliant":true},"Errors":[]}`)
	check("reported compliant", compliant, 1)
	check("reported compliant", nonCompliant, 0)
	check("reported compliant, negated", notCompliant, 0)
	check("reported moments ago", fresh, 1)

	// An item the device could not answer is unknown, and a negation of an
	// unknown does not manufacture a member.
	report(`{"StatusItems":{},"Errors":[{"StatusItem":"passcode.is-compliant","Reasons":[{"Code":"Error.ItemUnavailable"}]}]}`)
	check("item error", compliant, 0)
	check("item error", nonCompliant, 0)
	check("item error, negated", notCompliant, 0)
	report(`{"StatusItems":{"passcode.is-compliant":true},"Errors":[]}`)
	check("answered again", compliant, 1)

	// Reauthentication moves the generation. The compliant report predates it,
	// so it is unknown: neither the rule nor its negation selects the device.
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, channel); err != nil {
		t.Fatal(err)
	}
	check("stale generation", compliant, 0)
	check("stale generation", nonCompliant, 0)
	check("stale generation, negated", notCompliant, 0)
	check("stale generation", present, 0)
	check("stale generation", fresh, 0)
	report(`{"StatusItems":{"passcode.is-compliant":false,"passcode.is-present":true},"Errors":[],"FullReport":true}`)
	check("new generation", nonCompliant, 1)
	check("new generation", compliant, 0)
}
