package posture

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// iosSecurityInfo is the SecurityInfo passcode inventory an iPhone or iPad
// stores once its reply is projected (inventory.ProjectForTarget).
func iosSecurityInfo(present, compliant string) map[string]string {
	return map[string]string{
		"SecurityInfo/SecurityInfo/PasscodePresent":   present,
		"SecurityInfo/SecurityInfo/PasscodeCompliant": compliant,
	}
}

// acknowledge records each SecurityInfo command behind the enrolment's
// inventory rows as acknowledged on its current queue, as ReportAndNext leaves
// a reply it projected.
func (p postureHarness) acknowledge(enrolment uuid.UUID) {
	p.t.Helper()
	if _, err := p.h.ApplicationPool().Exec(context.Background(), `WITH commands AS (SELECT DISTINCT command_id FROM mdm_inventory_facts WHERE enrolment_id=$1),
 queued AS (INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state)
  SELECT gen_random_uuid(),$1,command_id,row_number() OVER (),'acknowledged' FROM commands RETURNING id,command_id)
 INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload) SELECT id,$1,command_id,'Acknowledged','result' FROM queued`, enrolment); err != nil {
		p.t.Fatal(err)
	}
}

// reauthenticate does to the device what Authenticate does to its evidence:
// it rotates the authentication generation and clears the channel's queue
// (ClearMDMQueueForAuthenticate), which keeps the enrolment and its inventory
// rows. The enrolment is left enabled, as after the next TokenUpdate.
func (p postureHarness) reauthenticate(enrolment uuid.UUID) {
	p.t.Helper()
	ctx := context.Background()
	pool := p.h.ApplicationPool()
	if _, err := pool.Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolment); err != nil {
		p.t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM mdm_enrolment_queue queue_entry USING mdm_enrolments enrolment WHERE queue_entry.enrolment_id=enrolment.id AND enrolment.device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolment); err != nil {
		p.t.Fatal(err)
	}
}

// The query fills a gap when the declarative passcode status is missing or
// stale. A positive query never undoes a fresh status report of a removal.
func TestIOSPasscodeReadsSecurityInfoAsFallbackWithoutRescuingAFreshStatusFailure(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := context.Background()
	phone := func(age time.Duration, facts map[string]string) uuid.UUID {
		enrolment := p.device(deviceSeed{platform: "ios", family: "iPhone", lastSeen: time.Hour, factAge: age, facts: facts})
		p.acknowledge(enrolment)
		return enrolment
	}
	queryOnly := phone(time.Hour, iosSecurityInfo("true", "true"))
	weakQueryOnly := phone(time.Hour, iosSecurityInfo("true", "false"))
	unreadable := phone(time.Hour, iosSecurityInfo(`"yes"`, "true"))
	staleQuery := phone(30*time.Hour, iosSecurityInfo("true", "true"))
	freshStatus := phone(30*time.Minute, iosSecurityInfo("true", "true"))
	p.passcode(freshStatus, time.Hour, flag(false), flag(true))
	staleStatus := phone(time.Hour, iosSecurityInfo("false", "true"))
	p.passcode(staleStatus, 30*time.Hour, flag(true), flag(true))
	// A reply from before the device last authenticated proves nothing about
	// the device now, however fresh: it no longer has an acknowledged command
	// on the current queue. So does a row whose command was never acknowledged.
	reauthenticated := phone(time.Hour, iosSecurityInfo("true", "true"))
	p.reauthenticate(reauthenticated)
	unacknowledged := p.device(deviceSeed{platform: "ios", family: "iPhone", lastSeen: time.Hour, factAge: time.Hour, facts: iosSecurityInfo("true", "true")})

	view, err := p.service.Fleet(ctx, p.reader)
	if err != nil {
		t.Fatal(err)
	}
	type want struct {
		state   RuleState
		reason  Reason
		sources []string
	}
	check := func(name string, enrolment uuid.UUID, rule string, expected want) {
		t.Helper()
		got := ruleOf(t, fleetDevice(t, view, enrolment), rule)
		if got.State != expected.state || got.Reason != expected.reason {
			t.Errorf("%s %s = %s/%s, want %s/%s", name, rule, got.State, got.Reason, expected.state, expected.reason)
		}
		sources := make([]string, 0, len(got.Evidence))
		for _, evidence := range got.Evidence {
			sources = append(sources, evidence.Source)
		}
		if len(sources) != len(expected.sources) {
			t.Errorf("%s %s evidence sources = %v, want %v", name, rule, sources, expected.sources)
			return
		}
		for i := range sources {
			if sources[i] != expected.sources[i] {
				t.Errorf("%s %s evidence sources = %v, want %v", name, rule, sources, expected.sources)
			}
		}
	}
	query := []string{SourceSecurityInfo}
	status := []string{SourceDDMStatus}
	both := []string{SourceDDMStatus, SourceSecurityInfo}

	// No status report: the query decides, both ways.
	check("query only", queryOnly, "passcode-required", want{RuleCompliant, ReasonSatisfied, query})
	check("query only", queryOnly, "passcode-compliance", want{RuleCompliant, ReasonSatisfied, query})
	check("weak query only", weakQueryOnly, "passcode-required", want{RuleCompliant, ReasonSatisfied, query})
	check("weak query only", weakQueryOnly, "passcode-compliance", want{RuleNonCompliant, ReasonValueMismatch, query})
	if got := fleetDevice(t, view, weakQueryOnly).Verdict; got.State != StateNonCompliant || got.Reason != ReasonValueMismatch {
		t.Errorf("weak query only device = %s/%s, want non-compliant/value-mismatch", got.State, got.Reason)
	}
	// A value of the wrong type is an unreadable report, never a pass or a gap.
	check("unreadable query", unreadable, "passcode-required", want{RuleUnknown, ReasonFactInvalid, query})
	// The query ages like any other fact.
	check("stale query", staleQuery, "passcode-required", want{RuleStale, ReasonFactStale, query})
	// A passcode removal from fresh status stays non-compliant even when a
	// newer query reports a pass.
	check("fresh status", freshStatus, "passcode-required", want{RuleNonCompliant, ReasonValueMismatch, status})
	check("fresh status", freshStatus, "passcode-compliance", want{RuleCompliant, ReasonSatisfied, status})
	// A stale status report lets a fresh query decide; both are shown.
	check("stale status", staleStatus, "passcode-required", want{RuleNonCompliant, ReasonValueMismatch, both})
	check("stale status", staleStatus, "passcode-compliance", want{RuleCompliant, ReasonSatisfied, both})

	for name, enrolment := range map[string]uuid.UUID{"reauthenticated": reauthenticated, "unacknowledged": unacknowledged} {
		check(name, enrolment, "passcode-required", want{RuleUnknown, ReasonFactMissing, nil})
		check(name, enrolment, "passcode-compliance", want{RuleUnknown, ReasonFactMissing, nil})
	}

	// The single-device read gives the same verdict as the fleet read.
	device, err := p.service.Device(ctx, p.reader, weakQueryOnly.String())
	if err != nil {
		t.Fatal(err)
	}
	if got := ruleResult(t, device.Device.Verdict, "passcode-compliance"); got.State != RuleNonCompliant || len(got.Evidence) != 1 || got.Evidence[0].Source != SourceSecurityInfo {
		t.Fatalf("device read passcode-compliance = %+v", got)
	}
	device, err = p.service.Device(ctx, p.reader, reauthenticated.String())
	if err != nil {
		t.Fatal(err)
	}
	if got := ruleResult(t, device.Device.Verdict, "passcode-required"); got.State != RuleUnknown || got.Reason != ReasonFactMissing || len(got.Evidence) != 0 {
		t.Fatalf("device read of a reauthenticated phone passcode-required = %+v", got)
	}
}

func TestIOSOlderStatusPassDoesNotMaskNewerUnfavourableSecurityInfo(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := t.Context()
	cases := []struct {
		name      string
		value     string
		queryAge  time.Duration
		statusAge time.Duration
		state     RuleState
		reason    Reason
		wantReply bool
	}{
		{"newer failure", "false", 30 * time.Minute, time.Hour, RuleUnknown, ReasonSourceConflict, true},
		{"newer unreadable", `"yes"`, 30 * time.Minute, time.Hour, RuleUnknown, ReasonFactInvalid, true},
		{"older failure", "false", time.Hour, 30 * time.Minute, RuleCompliant, ReasonSatisfied, false},
	}
	enrolments := make([]uuid.UUID, 0, len(cases))
	for _, tc := range cases {
		enrolment := p.device(deviceSeed{platform: "ios", family: "iPhone", lastSeen: time.Hour, factAge: tc.queryAge, facts: iosSecurityInfo("true", tc.value)})
		p.acknowledge(enrolment)
		p.passcode(enrolment, tc.statusAge, flag(true), flag(true))
		enrolments = append(enrolments, enrolment)
	}
	fleet, err := p.service.Fleet(ctx, p.reader)
	if err != nil {
		t.Fatal(err)
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			enrolment := enrolments[i]
			detail, err := p.service.Device(ctx, p.reader, enrolment.String())
			if err != nil {
				t.Fatal(err)
			}
			for _, read := range []struct {
				name   string
				device Device
			}{{"fleet", fleetDevice(t, fleet, enrolment)}, {"detail", detail.Device}} {
				got := ruleOf(t, read.device, "passcode-compliance")
				var hasReply bool
				for _, evidence := range got.Evidence {
					hasReply = hasReply || evidence.Source == SourceSecurityInfo
				}
				if got.State != tc.state || got.Reason != tc.reason || hasReply != tc.wantReply {
					t.Errorf("%s passcode-compliance = %+v, want %s/%s with SecurityInfo=%t", read.name, got, tc.state, tc.reason, tc.wantReply)
				}
			}
		})
	}
}
