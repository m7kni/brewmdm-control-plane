package posture

import (
	"reflect"
	"testing"
	"time"
)

// The sweep records rule results beside the verdict (#1570), from the same
// evaluation, so device groups can target a rule result. A result's changed_at
// moves only when its state changes. A check with no collector has no result
// for device groups to act on.
func TestSweepRecordsEachRuleResultBesideTheVerdict(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := t.Context()
	mac := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: time.Minute, factAge: time.Hour, facts: goodMacFacts("false")})
	recorded := func() map[string]string {
		t.Helper()
		rows, err := p.h.ApplicationPool().Query(ctx, `SELECT rule_id,state FROM posture_rule_result_states WHERE enrolment_id=$1`, mac)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		result := map[string]string{}
		for rows.Next() {
			var rule, state string
			if err := rows.Scan(&rule, &state); err != nil {
				t.Fatal(err)
			}
			result[rule] = state
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return result
	}
	evaluated := func() map[string]string {
		t.Helper()
		view, err := p.service.Device(ctx, p.reader, mac.String())
		if err != nil {
			t.Fatal(err)
		}
		result := map[string]string{}
		for _, rule := range view.Device.Verdict.Rules {
			if rule.State != "unsupported" {
				result[rule.RuleID] = string(rule.State)
			}
		}
		return result
	}
	changedAt := func(rule string) time.Time {
		t.Helper()
		var at time.Time
		if err := p.h.ApplicationPool().QueryRow(ctx, `SELECT changed_at FROM posture_rule_result_states WHERE enrolment_id=$1 AND rule_id=$2`, mac, rule).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	// Simulate a stored Unknown for a now retired check. The next sweep
	// must stop offering it as a group-rule fact.
	p.exec(`INSERT INTO posture_verdict_states (enrolment_id,policy_id,state,changed_at) VALUES ($1,'macos','unknown',clock_timestamp())`, mac)
	p.exec(`INSERT INTO posture_rule_result_states (enrolment_id,rule_id,state,changed_at) VALUES ($1,'password-required','unknown',clock_timestamp())`, mac)
	if _, err := p.service.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	first := recorded()
	if _, left := first["password-required"]; left {
		t.Fatal("a check with no collector was kept as a device-group rule result")
	}
	if first["storage-encryption"] != "non-compliant" || !reflect.DeepEqual(first, evaluated()) {
		t.Fatalf("recorded rule results = %v, evaluated = %v", first, evaluated())
	}
	firewallAt, encryptionAt := changedAt("firewall"), changedAt("storage-encryption")
	p.exec(`UPDATE mdm_inventory_facts SET value='true'::jsonb WHERE enrolment_id=$1 AND path='SecurityInfo/SecurityInfo/FDE_Enabled'`, mac)
	if _, err := p.service.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	second := recorded()
	if second["storage-encryption"] != "compliant" || !reflect.DeepEqual(second, evaluated()) {
		t.Fatalf("recorded rule results after FileVault turned on = %v, evaluated = %v", second, evaluated())
	}
	if !changedAt("firewall").Equal(firewallAt) || !changedAt("storage-encryption").After(encryptionAt) {
		t.Fatal("changed_at must move for the changed rule only")
	}
	// Every sweep renews the verdict, changed or not, for the enrolment's
	// current authentication generation.
	renewed := func() (time.Time, bool) {
		t.Helper()
		var at time.Time
		var current bool
		if err := p.h.ApplicationPool().QueryRow(ctx, `SELECT verdict.evaluated_at, verdict.authentication_generation = device.authentication_generation
			FROM posture_verdict_states AS verdict JOIN mdm_enrolments AS enrolment ON enrolment.id = verdict.enrolment_id
			JOIN mdm_devices AS device USING (device_channel_id) WHERE verdict.enrolment_id = $1`, mac).Scan(&at, &current); err != nil {
			t.Fatal(err)
		}
		return at, current
	}
	before, current := renewed()
	if !current {
		t.Fatal("the verdict does not carry the enrolment's authentication generation")
	}
	p.exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, mac)
	if _, current := renewed(); current {
		t.Fatal("a new authentication generation must leave the old verdict behind")
	}
	if _, err := p.service.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if after, current := renewed(); !current || !after.After(before) {
		t.Fatalf("the next sweep renewed the verdict at %s (before %s), current generation %v", after, before, current)
	}
	// A rule the verdict no longer carries is not left behind.
	p.exec(`INSERT INTO posture_rule_result_states (enrolment_id,rule_id,state,changed_at) VALUES ($1,'retired-rule','compliant',clock_timestamp())`, mac)
	if _, err := p.service.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if _, left := recorded()["retired-rule"]; left {
		t.Fatal("a rule outside the verdict was kept")
	}
}
